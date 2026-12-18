package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const agentVersion = "1.1.0"

// statusError is a response the server sent on purpose, as opposed to a connection failure.
type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string { return fmt.Sprintf("server answered %d: %s", e.code, e.body) }

// isRejected reports whether the server was reached and refused this device's certificate.
func isRejected(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == http.StatusUnauthorized
}

// lastGoodServer remembers which configured address answered last, so it is tried first.
var lastGoodServer atomic.Value

// agentRequest POSTs to the first configured server address that answers.
func agentRequest(cfg Config, path string, body []byte, headers map[string]string, withCert bool) ([]byte, error) {
	client, err := buildHTTPClient(cfg, withCert)
	if err != nil {
		return nil, err
	}
	urls := serverURLs(cfg)
	if good, ok := lastGoodServer.Load().(string); ok {
		sort.SliceStable(urls, func(i, j int) bool { return urls[i] == good && urls[j] != good })
	}
	var failures []error
	for _, base := range urls {
		req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		defer resp.Body.Close()
		lastGoodServer.Store(base)
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, &statusError{code: resp.StatusCode, body: strings.TrimSpace(string(respBody))}
		}
		return respBody, err
	}
	return nil, errors.Join(failures...)
}

func sendHeartbeat(cfg Config) error {
	payload, _ := json.Marshal([]map[string]string{{
		"type":          "heartbeat",
		"agent_version": agentVersion,
	}})
	if _, err := agentRequest(cfg, "/v1/heartbeat", payload, nil, true); err != nil {
		return fmt.Errorf("heartbeat failed: %w", err)
	}
	return nil
}

func sendIngestBatch(cfg Config, sourceTag string, records any, count int) (int, error) {
	if count == 0 {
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
	body, err := agentRequest(cfg, "/v1/ingest", compressed.Bytes(), map[string]string{
		"Content-Encoding": "gzip",
		"X-SIEM-Source":    sourceTag,
	}, true)
	if err != nil {
		return 0, fmt.Errorf("ingest failed: %w", err)
	}
	var out struct {
		Accepted int `json:"accepted"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return count, nil
	}
	return out.Accepted, nil
}

func (f *Forwarder) SendHeartbeat() error {
	return sendHeartbeat(f.cfg)
}

const maxRetryDelay = time.Minute

// RunLoop forwards events until ctx is cancelled. It never gives up: while the server is
// unreachable it retries with growing delays, and unsent events stay bookmarked in the OS log.
func (f *Forwarder) RunLoop(ctx context.Context) error {
	flush := time.Duration(f.cfg.FlushIntervalSeconds) * time.Second
	heartbeatEvery := time.Duration(f.cfg.HeartbeatIntervalSeconds) * time.Second
	delay := flush
	connected := false
	lastProblem := ""
	var lastHeartbeat time.Time

	for {
		var err error
		sent := 0
		if !connected || time.Since(lastHeartbeat) >= heartbeatEvery {
			if err = f.SendHeartbeat(); err == nil {
				lastHeartbeat = time.Now()
			}
		}
		if err == nil {
			sent, err = f.PollAndShipOnce()
		}
		if sent > 0 {
			log.Printf("[info] shipped %d events", sent)
		}
		if err == nil {
			if !connected {
				log.Printf("[info] connected to %s", f.cfg.ServerURL)
			}
			connected, lastProblem, delay = true, "", flush
		} else {
			problem := "unreachable"
			if isRejected(err) {
				problem = "rejected"
			}
			if problem != lastProblem {
				log.Printf("[warn] %v; retrying until it works", err)
				if problem == "rejected" {
					log.Printf("[warn] this device was revoked or replaced. Create a token under Devices -> Add device and run the forwarder again with it")
				}
			}
			connected, lastProblem = false, problem
			delay = min(delay*2, max(maxRetryDelay, flush))
		}
		select {
		case <-ctx.Done():
			log.Printf("[info] forwarder shutting down cleanly")
			return nil
		case <-time.After(delay):
		}
	}
}
