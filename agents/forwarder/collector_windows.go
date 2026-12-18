//go:build windows

package main

import (
	"fmt"
	"log"
)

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
	warned map[string]bool
}

func newDefaultForwarder(cfg Config, state *ForwarderState) *Forwarder {
	return newForwarder(cfg, state, nil)
}

func newForwarder(cfg Config, state *ForwarderState, poller ChannelPoller) *Forwarder {
	if poller == nil {
		poller = winEventLogPoller{}
	}
	return &Forwarder{cfg: cfg, state: state, poller: poller, warned: make(map[string]bool)}
}

// warnOnce avoids repeating the same channel problem on every poll.
func (f *Forwarder) warnOnce(channel, msg string, err error) {
	if !f.warned[channel] {
		f.warned[channel] = true
		log.Printf("[warn] %s: %v", msg, err)
	}
}

func (f *Forwarder) SourceLabel() string {
	return "windows.eventlog"
}

func (f *Forwarder) SendBatch(records []WindowsEventRecord) (int, error) {
	return sendIngestBatch(f.cfg, "windows.eventlog", records, len(records))
}

func (f *Forwarder) PollAndShipOnce() (int, error) {
	if err := maybeRenewCertificate(f.cfg); err != nil {
		log.Printf("[warn] certificate renewal check failed: %v", err)
	}

	totalAccepted := 0
	dirtyBookmarks := false

	for _, ch := range f.cfg.Channels {
		bookmark, seen := f.state.getBookmark(ch)
		if !seen && f.cfg.StartAtEnd {
			latest, err := f.poller.LatestID(ch)
			if err != nil {
				f.warnOnce(ch, fmt.Sprintf("skipping channel %q (run elevated for Security)", ch), err)
				continue
			}
			f.state.setBookmark(ch, latest)
			dirtyBookmarks = true
			continue
		}

		records, err := f.poller.Poll(ch, bookmark, f.cfg.MaxEventsPerPoll)
		if err != nil {
			f.warnOnce(ch, fmt.Sprintf("poll channel %q", ch), err)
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
