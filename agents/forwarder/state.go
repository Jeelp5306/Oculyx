package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// FileCursor tracks inode and byte offset across log rotations.
type FileCursor struct {
	Inode       uint64 `json:"inode"`
	Offset      int64  `json:"offset"`
	Initialized bool   `json:"initialized"`
}

// ForwarderState persists device registration and log bookmarks atomically across OS targets.
type ForwarderState struct {
	DeviceID           string                `json:"device_id,omitempty"`
	Bookmarks          map[string]uint64     `json:"bookmarks,omitempty"`
	JournalInitialized bool                  `json:"journal_initialized,omitempty"`
	JournalCursor      string                `json:"journal_cursor,omitempty"`
	Files              map[string]FileCursor `json:"files,omitempty"`
	mu                 sync.Mutex
	path               string
}

func stateFilePath(cfg Config) string {
	return filepath.Join(cfg.AgentDir, "state.json")
}

func loadState(path string) (*ForwarderState, error) {
	st := &ForwarderState{
		Bookmarks: make(map[string]uint64),
		Files:     make(map[string]FileCursor),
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
			// Bookmarks can be rebuilt; refusing to start would silence the device for good.
			log.Printf("[warn] %s is damaged (%v); kept as state.json.damaged and starting from current logs", path, err)
			_ = os.Rename(path, path+".damaged")
			st = &ForwarderState{}
		}
	}
	if st.Bookmarks == nil {
		st.Bookmarks = make(map[string]uint64)
	}
	if st.Files == nil {
		st.Files = make(map[string]FileCursor)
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

func (s *ForwarderState) getFile(path string) FileCursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Files[path]
}

func (s *ForwarderState) setFile(path string, cur FileCursor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur.Initialized = true
	s.Files[path] = cur
}

func (s *ForwarderState) getJournal() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.JournalCursor, s.JournalInitialized
}

func (s *ForwarderState) setJournal(cursor string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.JournalInitialized = true
	if cursor != "" {
		s.JournalCursor = cursor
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
	return writeFileDurably(s.path, data, 0o600)
}
