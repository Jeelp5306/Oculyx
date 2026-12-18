package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// JournalPoller abstracts systemd journald access for cross-platform unit tests.
type JournalPoller interface {
	HasJournald() bool
	InitCursor() (string, error)
	Poll(afterCursor string, maxEvents int) ([]map[string]any, string, error)
}

type execJournalPoller struct{}

func (execJournalPoller) HasJournald() bool {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return false
	}
	cmd := exec.Command("journalctl", "-n", "0", "-q")
	return cmd.Run() == nil
}

func (execJournalPoller) InitCursor() (string, error) {
	out, err := exec.Command("journalctl", "-n", "1", "--output=json", "--no-pager", "-q").Output()
	if err != nil {
		return "", err
	}
	line := bytes.TrimSpace(out)
	if len(line) == 0 {
		return "", nil
	}
	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		return "", err
	}
	cursor, _ := obj["__CURSOR"].(string)
	return cursor, nil
}

func (execJournalPoller) Poll(afterCursor string, maxEvents int) ([]map[string]any, string, error) {
	args := []string{"--output=json", "--no-pager", "-q", "-n", strconv.Itoa(maxEvents)}
	if afterCursor != "" {
		args = append(args, "--after-cursor="+afterCursor)
	}
	out, err := exec.Command("journalctl", args...).Output()
	if err != nil {
		return nil, afterCursor, err
	}
	var records []map[string]any
	lastCursor := afterCursor
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		rawLine := bytes.TrimSpace(scanner.Bytes())
		if len(rawLine) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(rawLine, &obj); err != nil {
			continue
		}
		if cur, ok := obj["__CURSOR"].(string); ok && cur != "" {
			lastCursor = cur
		}
		records = append(records, obj)
	}
	return records, lastCursor, scanner.Err()
}

func normalizeJournalRecord(obj map[string]any, fallbackHost string) (map[string]any, bool) {
	msg, ok := extractJournalMessage(obj["MESSAGE"])
	if !ok {
		if alt, ok2 := extractJournalMessage(obj["message"]); ok2 {
			msg = alt
		} else {
			return nil, false
		}
	}
	out := map[string]any{"MESSAGE": msg}
	for _, k := range []string{
		"SYSLOG_IDENTIFIER",
		"_COMM",
		"PRIORITY",
		"_HOSTNAME",
		"__REALTIME_TIMESTAMP",
		"_SOURCE_REALTIME_TIMESTAMP",
		"_SYSTEMD_UNIT",
	} {
		if v, exists := obj[k]; exists && v != nil {
			out[k] = v
		}
	}
	if _, hasHost := out["_HOSTNAME"]; !hasHost && fallbackHost != "" {
		out["_HOSTNAME"] = fallbackHost
	}
	if _, hasRT := out["__REALTIME_TIMESTAMP"]; !hasRT {
		if _, hasSRT := out["_SOURCE_REALTIME_TIMESTAMP"]; !hasSRT {
			if _, hasDate := obj["date"]; hasDate {
				out["date"] = obj["date"]
			} else {
				out["date"] = time.Now().UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return out, true
}

func extractJournalMessage(val any) (string, bool) {
	switch v := val.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return "", false
		}
		return v, true
	case []any:
		buf := make([]byte, 0, len(v))
		for _, elem := range v {
			n, ok := elem.(float64)
			if !ok || n < 0 || n > 255 {
				continue
			}
			buf = append(buf, byte(n))
		}
		s := string(buf)
		if strings.TrimSpace(s) == "" {
			return "", false
		}
		return s, true
	default:
		return "", false
	}
}

// tailCompleteLines reads newly appended complete lines from a file, handling log rotation/truncation.
func tailCompleteLines(path string, cur FileCursor, maxLines int, startAtEnd bool) ([]string, FileCursor, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, cur, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, cur, err
	}
	inode := fileInode(info)
	size := info.Size()

	if !cur.Initialized {
		if startAtEnd {
			return nil, FileCursor{Inode: inode, Offset: size, Initialized: true}, nil
		}
		cur.Offset = 0
	} else if (inode != 0 && cur.Inode != 0 && cur.Inode != inode) || size < cur.Offset {
		cur.Offset = 0
	}

	if cur.Offset > 0 {
		if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
			return nil, cur, err
		}
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	var lines []string
	offset := cur.Offset
	for len(lines) < maxLines {
		rawLine, err := reader.ReadBytes('\n')
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\n' {
			offset += int64(len(rawLine))
			trimmed := strings.TrimRight(string(rawLine), "\r\n")
			if strings.TrimSpace(trimmed) != "" {
				lines = append(lines, trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return lines, FileCursor{Inode: inode, Offset: offset, Initialized: true}, err
		}
	}

	return lines, FileCursor{Inode: inode, Offset: offset, Initialized: true}, nil
}

// parseSyslogLine parses RFC5424, RFC3164, and Alpine/BusyBox syslog lines into linux.journald fields.
func parseSyslogLine(line, fallbackHost string, now time.Time) (map[string]any, bool) {
	s := strings.TrimSpace(line)
	if s == "" {
		return nil, false
	}

	priority := ""
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end > 1 && end <= 5 {
			if priNum, err := strconv.Atoi(s[1:end]); err == nil && priNum >= 0 {
				priority = strconv.Itoa(priNum & 7)
			}
			s = strings.TrimSpace(s[end+1:])
			// Strip RFC5424 version token "1 " if present.
			if strings.HasPrefix(s, "1 ") {
				s = strings.TrimSpace(s[2:])
			}
		}
	}

	var eventTime time.Time
	rest := ""
	if sp := strings.IndexByte(s, ' '); sp > 0 {
		if ts, err := parseISO8601Timestamp(s[:sp]); err == nil {
			eventTime = ts
			rest = strings.TrimSpace(s[sp+1:])
		}
	}
	if rest == "" && len(s) >= 16 {
		// RFC3164 timestamps are "Mmm dd HH:MM:SS" (15 chars).
		prefix := s[:15]
		if ts, err := time.ParseInLocation("Jan _2 15:04:05", prefix, now.Location()); err == nil {
			year := now.Year()
			candidate := time.Date(year, ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, now.Location())
			if candidate.Sub(now) > 24*time.Hour {
				candidate = candidate.AddDate(-1, 0, 0)
			}
			eventTime = candidate.UTC()
			rest = strings.TrimSpace(s[15:])
		}
	}
	if rest == "" {
		return nil, false
	}

	host := ""
	if sp := strings.IndexByte(rest, ' '); sp > 0 {
		host = rest[:sp]
		rest = strings.TrimSpace(rest[sp+1:])
	}
	if host == "" || host == "-" {
		host = fallbackHost
	}

	// BusyBox / Alpine syslogd writes "<facility>.<level> <tag>: <msg>"
	if sp := strings.IndexByte(rest, ' '); sp > 0 {
		if p, ok := busyboxSeverityPriority(rest[:sp]); ok {
			if priority == "" {
				priority = p
			}
			rest = strings.TrimSpace(rest[sp+1:])
		}
	}

	program := "syslog"
	message := rest
	if colon := strings.Index(rest, ": "); colon > 0 {
		tag := strings.TrimSpace(rest[:colon])
		if !strings.ContainsAny(tag, " \t") || strings.Contains(tag, "[") {
			if br := strings.IndexByte(tag, '['); br > 0 {
				tag = tag[:br]
			}
			tag = strings.TrimSuffix(strings.TrimSpace(tag), ":")
			if tag != "" {
				program = tag
				message = strings.TrimSpace(rest[colon+2:])
			}
		}
	}
	if message == "" {
		return nil, false
	}

	rec := map[string]any{
		"date":              eventTime.UTC().Format(time.RFC3339Nano),
		"_HOSTNAME":         host,
		"SYSLOG_IDENTIFIER": program,
		"MESSAGE":           message,
	}
	if priority != "" {
		rec["PRIORITY"] = priority
	}
	return rec, true
}

func parseISO8601Timestamp(token string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999-07:00"} {
		if ts, err := time.Parse(layout, token); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("not iso8601")
}

func busyboxSeverityPriority(token string) (string, bool) {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return "", false
	}
	switch strings.ToLower(token[dot+1:]) {
	case "emerg", "panic":
		return "0", true
	case "alert":
		return "1", true
	case "crit":
		return "2", true
	case "err", "error":
		return "3", true
	case "warn", "warning":
		return "4", true
	case "notice":
		return "5", true
	case "info":
		return "6", true
	case "debug":
		return "7", true
	default:
		return "", false
	}
}
