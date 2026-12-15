package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ForwarderState tracks device registration and per-channel EventRecordID bookmarks.
type ForwarderState struct {
	DeviceID  string            `json:"device_id,omitempty"`
	Bookmarks map[string]uint64 `json:"bookmarks"`
	mu        sync.Mutex
	path      string
}

func loadState(path string) (*ForwarderState, error) {
	st := &ForwarderState{
		Bookmarks: make(map[string]uint64),
		path:      path,
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state %s: %w", path, err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, st); err != nil {
			return nil, fmt.Errorf("parse state %s: %w", path, err)
		}
	}
	if st.Bookmarks == nil {
		st.Bookmarks = make(map[string]uint64)
	}
	st.path = path
	return st, nil
}

func (s *ForwarderState) getBookmark(channel string) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	val, ok := s.Bookmarks[channel]
	return val, ok
}

func (s *ForwarderState) setBookmark(channel string, recordID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.Bookmarks[channel]; !ok || recordID > prev {
		s.Bookmarks[channel] = recordID
	}
}

func (s *ForwarderState) save() error {
	s.mu.Lock()
	data, err := json.MarshalIndent(s, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
