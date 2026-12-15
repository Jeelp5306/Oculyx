package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

const agentVersion = "1.0.0"

// ChannelPoller abstracts Windows Event Log reading for unit tests.
type ChannelPoller interface {
	LatestID(channel string) (uint64, error)
	Poll(channel string, afterRecordID uint64, maxEvents int) ([]WindowsEventRecord, error)
}

type winEventLogPoller struct{}

func (winEventLogPoller) LatestID(channel string) (uint64, error) {
	return latestChannelRecordID(channel)
}

func (winEventLogPoller) Poll(channel string, afterRecordID uint64, maxEvents int) ([]WindowsEventRecord, error) {
	return pollWindowsChannel(channel, afterRecordID, maxEvents)
}

type Forwarder struct {
	cfg    Config
	state  *ForwarderState
	poller ChannelPoller
}

func newForwarder(cfg Config, state *ForwarderState, poller ChannelPoller) *Forwarder {
	if poller == nil {
		poller = winEventLogPoller{}
	}
	return &Forwarder{cfg: cfg, state: state, poller: poller}
}

func (f *Forwarder) SendHeartbeat() error {
	client, certHeader, err := buildHTTPClient(f.cfg, true)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal([]map[string]string{{
		"type":          "heartbeat",
		"agent_version": agentVersion,
	}})
	req, err := http.NewRequest(http.MethodPost, f.cfg.ServerURL+"/v1/heartbeat", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if certHeader != "" {
		req.Header.Set("X-Client-Cert", certHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("heartbeat failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (f *Forwarder) SendBatch(records []WindowsEventRecord) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	rawJSON, err := json.Marshal(records)
	if err != nil {
		return 0, err
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(rawJSON); err != nil {
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}

	client, certHeader, err := buildHTTPClient(f.cfg, true)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPost, f.cfg.ServerURL+"/v1/ingest", &compressed)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("X-SIEM-Source", "windows.eventlog")
	if certHeader != "" {
		req.Header.Set("X-Client-Cert", certHeader)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("ingest request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("ingest rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Accepted int `json:"accepted"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return len(records), nil
	}
	return out.Accepted, nil
}

func (f *Forwarder) PollAndShipOnce() (int, error) {
	if err := maybeRenewCertificate(f.cfg); err != nil {
		log.Printf("[warn] certificate renewal check failed: %v", err)
	}

	totalAccepted := 0
	var dirtyBookmarks bool

	for _, ch := range f.cfg.Channels {
		bookmark, seen := f.state.getBookmark(ch)
		if !seen && f.cfg.StartAtEnd {
			latest, err := f.poller.LatestID(ch)
			if err != nil {
				log.Printf("[warn] skipping channel %q (run elevated for Security): %v", ch, err)
				continue
			}
			f.state.setBookmark(ch, latest)
			dirtyBookmarks = true
			continue
		}

		records, err := f.poller.Poll(ch, bookmark, f.cfg.MaxEventsPerPoll)
		if err != nil {
			log.Printf("[warn] poll channel %q: %v", ch, err)
			continue
		}
		if len(records) == 0 {
			continue
		}

		for start := 0; start < len(records); start += f.cfg.BatchSize {
			end := start + f.cfg.BatchSize
			if end > len(records) {
				end = len(records)
			}
			chunk := records[start:end]
			accepted, err := f.SendBatch(chunk)
			if err != nil {
				if dirtyBookmarks {
					_ = f.state.save()
				}
				return totalAccepted, err
			}
			totalAccepted += accepted
			var maxID uint64
			for _, rec := range chunk {
				if rec.System.EventRecordID > maxID {
					maxID = rec.System.EventRecordID
				}
			}
			if maxID > 0 {
				f.state.setBookmark(ch, maxID)
				dirtyBookmarks = true
			}
		}
	}

	if dirtyBookmarks {
		if err := f.state.save(); err != nil {
			return totalAccepted, fmt.Errorf("save bookmarks: %w", err)
		}
	}
	return totalAccepted, nil
}

func (f *Forwarder) RunLoop(ctx context.Context) error {
	if err := f.SendHeartbeat(); err != nil {
		log.Printf("[warn] initial heartbeat: %v", err)
	}
	flushTicker := time.NewTicker(time.Duration(f.cfg.FlushIntervalSeconds) * time.Second)
	hbTicker := time.NewTicker(time.Duration(f.cfg.HeartbeatIntervalSeconds) * time.Second)
	defer flushTicker.Stop()
	defer hbTicker.Stop()

	if sent, err := f.PollAndShipOnce(); err != nil {
		log.Printf("[warn] initial poll: %v", err)
	} else if sent > 0 {
		log.Printf("[info] shipped %d Windows events", sent)
	}

	for {
		select {
		case <-ctx.Done():
			log.Printf("[info] forwarder shutting down cleanly")
			return nil
		case <-flushTicker.C:
			sent, err := f.PollAndShipOnce()
			if err != nil {
				log.Printf("[warn] ship failed: %v", err)
			} else if sent > 0 {
				log.Printf("[info] shipped %d Windows events", sent)
			}
		case <-hbTicker.C:
			if err := f.SendHeartbeat(); err != nil {
				log.Printf("[warn] heartbeat failed: %v", err)
			}
		}
	}
}

func stateFilePath(cfg Config) string {
	return filepath.Join(cfg.AgentDir, "state.json")
}
