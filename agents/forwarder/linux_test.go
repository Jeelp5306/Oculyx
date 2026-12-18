//go:build !windows

package main

import (
	"compress/gzip"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeJournalPoller struct {
	available bool
	initCur   string
	batches   []struct {
		recs []map[string]any
		cur  string
	}
	idx int
}

func (f *fakeJournalPoller) HasJournald() bool           { return f.available }
func (f *fakeJournalPoller) InitCursor() (string, error) { return f.initCur, nil }
func (f *fakeJournalPoller) Poll(_ string, _ int) ([]map[string]any, string, error) {
	if f.idx >= len(f.batches) {
		return nil, f.initCur, nil
	}
	b := f.batches[f.idx]
	f.idx++
	return b.recs, b.cur, nil
}

func TestForwarderSupportsJournaldAndSyslogPlusAuditdOverMTLS(t *testing.T) {
	ca := newTestCA(t)
	var gotOS, gotClientCN string
	var gotJournald []map[string]any
	var gotAuditd []string
	var gotHeartbeat bool

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req enrollRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotOS = req.OS
			block, _ := pem.Decode([]byte(req.CSR))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			crt := ca.issue(t, "dev-lin-01", csr.PublicKey, x509.ExtKeyUsageClientAuth)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(enrollResponse{
				DeviceID:      "dev-lin-01",
				Certificate:   string(crt),
				CACertificate: string(ca.pem),
				ExpiresAt:     time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
			})
		case "/v1/heartbeat":
			if len(r.TLS.PeerCertificates) > 0 {
				gotClientCN = r.TLS.PeerCertificates[0].Subject.CommonName
				gotHeartbeat = true
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/v1/ingest":
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			defer gz.Close()
			raw, _ := io.ReadAll(gz)
			switch r.Header.Get("X-SIEM-Source") {
			case "linux.journald":
				var items []map[string]any
				_ = json.Unmarshal(raw, &items)
				gotJournald = append(gotJournald, items...)
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(items)})
			case "linux.auditd":
				var items []string
				_ = json.Unmarshal(raw, &items)
				gotAuditd = append(gotAuditd, items...)
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(items)})
			default:
				http.Error(w, "unknown source", http.StatusBadRequest)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = ca.serverTLS(t)
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	syslogPath := filepath.Join(dir, "auth.log")
	auditPath := filepath.Join(dir, "audit.log")
	_ = os.WriteFile(syslogPath, []byte("2026-12-16T10:00:00Z lin-01 sshd[10]: Failed password for root from 1.2.3.4 port 22 ssh2\n"), 0o600)
	_ = os.WriteFile(auditPath, []byte("type=EXECVE msg=audit(1765879200.123:42): argc=2 a0=\"id\" a1=\"-u\"\n"), 0o600)

	cfg := defaultConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentDir = dir
	cfg.Hostname = "lin-01"
	cfg.SourceMode = "auto"
	cfg.SyslogFiles = []string{syslogPath}
	cfg.AuditLogPath = auditPath
	cfg.StartAtEnd = false

	state, err := loadState(stateFilePath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureEnrolled(cfg, "tok-lin", state); err != nil {
		t.Fatalf("ensureEnrolled: %v", err)
	}
	if gotOS != "linux" || state.DeviceID != "dev-lin-01" {
		t.Fatalf("unexpected enroll result: os=%q device=%q", gotOS, state.DeviceID)
	}

	fwd := newForwarder(cfg, state, &fakeJournalPoller{available: false})
	if err := fwd.SendHeartbeat(); err != nil {
		t.Fatal(err)
	}
	accepted, err := fwd.PollAndShipOnce()
	if err != nil || !gotHeartbeat || gotClientCN != "dev-lin-01" || accepted != 2 || len(gotJournald) != 1 || len(gotAuditd) != 1 {
		t.Fatalf("unexpected ingest: err=%v hb=%v cn=%q acc=%d j=%d a=%d", err, gotHeartbeat, gotClientCN, accepted, len(gotJournald), len(gotAuditd))
	}

	jp := &fakeJournalPoller{
		available: true,
		batches: []struct {
			recs []map[string]any
			cur  string
		}{{
			recs: []map[string]any{{
				"__CURSOR":             "cur-9",
				"__REALTIME_TIMESTAMP": "1765879205000000",
				"SYSLOG_IDENTIFIER":    "useradd",
				"MESSAGE":              "new user: name=alice, UID=1002",
			}},
			cur: "cur-9",
		}},
	}
	fwd2 := newForwarder(cfg, state, jp)
	accepted2, err := fwd2.PollAndShipOnce()
	if err != nil || accepted2 != 1 || state.JournalCursor != "cur-9" || len(gotJournald) != 2 {
		t.Fatalf("unexpected journald poll: acc=%d err=%v cur=%q total=%d", accepted2, err, state.JournalCursor, len(gotJournald))
	}
}

func TestWatchdogUnitsAndCronReArmTheService(t *testing.T) {
	if !strings.Contains(watchdogUnit, linuxExe+" -watchdog -config "+linuxInstallDir+"/siem-agent.json") {
		t.Fatalf("watchdog unit does not run the forwarder in -watchdog mode:\n%s", watchdogUnit)
	}
	if !strings.Contains(watchdogUnit, "Type=oneshot") {
		t.Fatalf("watchdog unit should be a oneshot:\n%s", watchdogUnit)
	}
	for _, want := range []string{"OnBootSec=60", "OnUnitActiveSec=60", "Unit=" + serviceName + "-watchdog.service"} {
		if !strings.Contains(watchdogTimer, want) {
			t.Fatalf("watchdog timer missing %q:\n%s", want, watchdogTimer)
		}
	}
	if !strings.Contains(cronContent, "* * * * * root "+linuxExe+" -watchdog") || !strings.Contains(cronContent, "@reboot root "+linuxExe+" -watchdog") {
		t.Fatalf("cron fallback must re-arm every minute and at reboot:\n%s", cronContent)
	}
}
