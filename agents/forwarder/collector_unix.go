//go:build !windows

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

type Forwarder struct {
	cfg        Config
	state      *ForwarderState
	journal    JournalPoller
	nowFunc    func() time.Time
	warnedPerm map[string]bool
}

func newDefaultForwarder(cfg Config, state *ForwarderState) *Forwarder {
	return newForwarder(cfg, state, nil)
}

func newForwarder(cfg Config, state *ForwarderState, journal JournalPoller) *Forwarder {
	if journal == nil {
		journal = execJournalPoller{}
	}
	return &Forwarder{
		cfg:        cfg,
		state:      state,
		journal:    journal,
		nowFunc:    time.Now,
		warnedPerm: make(map[string]bool),
	}
}

func (f *Forwarder) useJournald() bool {
	switch f.cfg.SourceMode {
	case "journald":
		return true
	case "syslog":
		return false
	default:
		return f.journal.HasJournald()
	}
}

func (f *Forwarder) SourceLabel() string {
	if f.useJournald() {
		return "journald"
	}
	return "syslog"
}

func (f *Forwarder) warnOnce(key, msg string, err error) {
	if !f.warnedPerm[key] {
		f.warnedPerm[key] = true
		log.Printf("[warn] %s: %v", msg, err)
	}
}

func (f *Forwarder) PollAndShipOnce() (int, error) {
	if err := maybeRenewCertificate(f.cfg); err != nil {
		log.Printf("[warn] certificate renewal check failed: %v", err)
	}

	totalAccepted := 0
	dirty := false

	if f.useJournald() {
		cursor, initDone := f.state.getJournal()
		if !initDone && f.cfg.StartAtEnd {
			cur, err := f.journal.InitCursor()
			if err != nil {
				log.Printf("[warn] journald init failed: %v", err)
			} else {
				f.state.setJournal(cur)
				dirty = true
			}
		} else {
			rawRecs, nextCursor, err := f.journal.Poll(cursor, f.cfg.MaxEventsPerPoll)
			if err != nil {
				log.Printf("[warn] journald poll failed: %v", err)
			} else {
				cleaned := make([]map[string]any, 0, len(rawRecs))
				for _, r := range rawRecs {
					if norm, ok := normalizeJournalRecord(r, f.cfg.Hostname); ok {
						cleaned = append(cleaned, norm)
					}
				}
				for start := 0; start < len(cleaned); start += f.cfg.BatchSize {
					end := start + f.cfg.BatchSize
					if end > len(cleaned) {
						end = len(cleaned)
					}
					accepted, err := sendIngestBatch(f.cfg, "linux.journald", cleaned[start:end], end-start)
					if err != nil {
						if dirty {
							_ = f.state.save()
						}
						return totalAccepted, err
					}
					totalAccepted += accepted
				}
				if !initDone || nextCursor != cursor {
					f.state.setJournal(nextCursor)
					dirty = true
				}
			}
		}
	} else {
		now := f.nowFunc()
		for _, path := range f.cfg.SyslogFiles {
			cur := f.state.getFile(path)
			lines, nextCur, err := tailCompleteLines(path, cur, f.cfg.MaxEventsPerPoll, f.cfg.StartAtEnd)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					f.warnOnce("syslog:"+path, fmt.Sprintf("read syslog %s", path), err)
				}
				continue
			}
			if !cur.Initialized && f.cfg.StartAtEnd {
				f.state.setFile(path, nextCur)
				dirty = true
				continue
			}
			if len(lines) > 0 {
				recs := make([]map[string]any, 0, len(lines))
				for _, line := range lines {
					if rec, ok := parseSyslogLine(line, f.cfg.Hostname, now); ok {
						recs = append(recs, rec)
					}
				}
				for start := 0; start < len(recs); start += f.cfg.BatchSize {
					end := start + f.cfg.BatchSize
					if end > len(recs) {
						end = len(recs)
					}
					accepted, err := sendIngestBatch(f.cfg, "linux.journald", recs[start:end], end-start)
					if err != nil {
						if dirty {
							_ = f.state.save()
						}
						return totalAccepted, err
					}
					totalAccepted += accepted
				}
			}
			if nextCur != cur {
				f.state.setFile(path, nextCur)
				dirty = true
			}
		}
	}

	if auditPath := strings.TrimSpace(f.cfg.AuditLogPath); auditPath != "" {
		cur := f.state.getFile(auditPath)
		lines, nextCur, err := tailCompleteLines(auditPath, cur, f.cfg.MaxEventsPerPoll, f.cfg.StartAtEnd)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				f.warnOnce("audit:"+auditPath, fmt.Sprintf("read auditd %s", auditPath), err)
			}
		} else if !cur.Initialized && f.cfg.StartAtEnd {
			f.state.setFile(auditPath, nextCur)
			dirty = true
		} else {
			for start := 0; start < len(lines); start += f.cfg.BatchSize {
				end := start + f.cfg.BatchSize
				if end > len(lines) {
					end = len(lines)
				}
				accepted, err := sendIngestBatch(f.cfg, "linux.auditd", lines[start:end], end-start)
				if err != nil {
					if dirty {
						_ = f.state.save()
					}
					return totalAccepted, err
				}
				totalAccepted += accepted
			}
			if nextCur != cur {
				f.state.setFile(auditPath, nextCur)
				dirty = true
			}
		}
	}

	if dirty {
		if err := f.state.save(); err != nil {
			return totalAccepted, fmt.Errorf("save bookmarks: %w", err)
		}
	}
	return totalAccepted, nil
}
