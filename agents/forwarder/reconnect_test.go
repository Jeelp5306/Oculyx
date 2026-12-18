package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSIEM enrols devices as dev-1, dev-2, ... and accepts only the most recent one.
type fakeSIEM struct {
	ca         *testCA
	tls        *tls.Config
	enrolled   atomic.Int32
	revoked    atomic.Bool
	heartbeats atomic.Int32
}

func newFakeSIEM(t *testing.T) *fakeSIEM {
	ca := newTestCA(t)
	return &fakeSIEM{ca: ca, tls: ca.serverTLS(t)}
}

func (s *fakeSIEM) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/enroll" {
			var req enrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			block, _ := pem.Decode([]byte(req.CSR))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			id := fmt.Sprintf("dev-%d", s.enrolled.Add(1))
			s.revoked.Store(false)
			_ = json.NewEncoder(w).Encode(enrollResponse{
				DeviceID:      id,
				Certificate:   string(s.ca.issue(t, id, csr.PublicKey, x509.ExtKeyUsageClientAuth)),
				CACertificate: string(s.ca.pem),
			})
			return
		}
		current := fmt.Sprintf("dev-%d", s.enrolled.Load())
		if s.revoked.Load() || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != current {
			http.Error(w, "device or certificate revoked", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/heartbeat" {
			s.heartbeats.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":0}`))
	})
}

func (s *fakeSIEM) start(t *testing.T, addr string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(s.handler(t))
	if addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = srv.Listener.Close()
		srv.Listener = ln
	}
	srv.TLS = s.tls.Clone()
	srv.StartTLS()
	return srv
}

func (s *fakeSIEM) config(t *testing.T, url string) (Config, *ForwarderState) {
	t.Helper()
	cfg := defaultConfig()
	cfg.ServerURL = url
	cfg.AgentDir = t.TempDir()
	cfg.Channels = nil
	cfg.SourceMode = "syslog"
	cfg.SyslogFiles = nil
	cfg.AuditLogPath = ""
	if err := os.WriteFile(filepath.Join(cfg.AgentDir, "ca.crt"), s.ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := loadState(stateFilePath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, state
}

func TestNewTokenReenrolsOnlyWhenTheOldIdentityIsRefused(t *testing.T) {
	siem := newFakeSIEM(t)
	srv := siem.start(t, "")
	defer srv.Close()
	cfg, state := siem.config(t, srv.URL)

	for range 2 { // passing the token again with a working identity must not create a second device
		if err := ensureEnrolled(cfg, "tok", state); err != nil {
			t.Fatal(err)
		}
	}
	if siem.enrolled.Load() != 1 {
		t.Fatalf("expected one enrolment, got %d", siem.enrolled.Load())
	}

	siem.revoked.Store(true)
	if err := sendHeartbeat(cfg); !isRejected(err) {
		t.Fatalf("expected rejection after revoke, got %v", err)
	}
	if err := ensureEnrolled(cfg, "tok-2", state); err != nil {
		t.Fatal(err)
	}
	if err := sendHeartbeat(cfg); err != nil || state.DeviceID != "dev-2" {
		t.Fatalf("revoked device did not come back: id=%s err=%v", state.DeviceID, err)
	}

	// A server outage is not a refusal: keep the identity and the token.
	srv.Close()
	if err := ensureEnrolled(cfg, "tok-3", state); err != nil {
		t.Fatalf("offline start must not fail for an enrolled device: %v", err)
	}
	if siem.enrolled.Load() != 2 {
		t.Fatal("unexpected enrolment while offline")
	}
}

func TestRunLoopReconnectsAfterServerOutage(t *testing.T) {
	siem := newFakeSIEM(t)
	srv := siem.start(t, "")
	addr := srv.Listener.Addr().String()
	cfg, state := siem.config(t, srv.URL)
	if err := ensureEnrolled(cfg, "tok", state); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	cfg.FlushIntervalSeconds = 1
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- newDefaultForwarder(cfg, state).RunLoop(ctx) }()
	time.Sleep(1500 * time.Millisecond) // starts and retries with the server down
	before := siem.heartbeats.Load()
	srv = siem.start(t, addr)
	defer srv.Close()
	deadline := time.Now().Add(15 * time.Second)
	for siem.heartbeats.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("forwarder did not reconnect")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFallsBackToSecondServerAddress(t *testing.T) {
	siem := newFakeSIEM(t)
	srv := siem.start(t, "")
	defer srv.Close()
	cfg, state := siem.config(t, "https://127.0.0.1:1, "+srv.URL)
	if err := ensureEnrolled(cfg, "tok", state); err != nil {
		t.Fatal(err)
	}
	if err := sendHeartbeat(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDamagedStateDoesNotPreventStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, make([]byte, 200), 0o600); err != nil { // NULs, as after a power cut
		t.Fatal(err)
	}
	state, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	state.setBookmark("Security", 5)
	if err := state.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadState(path)
	if bm, ok := reloaded.getBookmark("Security"); err != nil || !ok || bm != 5 {
		t.Fatalf("state not usable after damage: %v %v %v", bm, ok, err)
	}
}

func TestInterruptedIdentityUpdateIsCompleted(t *testing.T) {
	siem := newFakeSIEM(t)
	srv := siem.start(t, "")
	defer srv.Close()
	cfg, state := siem.config(t, srv.URL)
	if err := ensureEnrolled(cfg, "tok", state); err != nil {
		t.Fatal(err)
	}
	crtPath, keyPath, _ := certPaths(cfg)
	key, _ := os.ReadFile(keyPath)
	crt, _ := os.ReadFile(crtPath)
	otherKey, _, _ := generateECKeyAndCSR()
	// Power lost after the full pair was staged: the visible files no longer match each other.
	_ = os.WriteFile(pendingIdentityPath(cfg), append(append([]byte{}, key...), crt...), 0o600)
	_ = os.WriteFile(keyPath, otherKey, 0o600)
	if _, err := loadIdentity(cfg); err == nil {
		t.Fatal("test setup: identity should be broken")
	}
	if err := ensureEnrolled(cfg, "", state); err != nil {
		t.Fatal(err)
	}
	if err := sendHeartbeat(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestServerOverrideIsRemembered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem-agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"https://localhost:8443","batch_size":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfigOrDefault(path, path, "https://siem-pc:8443,https://10.0.0.5:8443")
	if err != nil {
		t.Fatal(err)
	}
	if err := rememberServerURL(cfg, path); err != nil {
		t.Fatal(err)
	}
	again, _, err := loadConfigOrDefault("", path, "")
	if err != nil || again.ServerURL != cfg.ServerURL || again.BatchSize != 7 {
		t.Fatalf("override lost: %+v err=%v", again, err)
	}
}

func TestStageInstallMovesIdentityAndKeepsServerOnUpgrade(t *testing.T) {
	siem := newFakeSIEM(t)
	srv := siem.start(t, "")
	defer srv.Close()
	src, state := siem.config(t, srv.URL)
	if err := ensureEnrolled(src, "tok", state); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath, err := stageInstall(src, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(src.AgentDir, "client.key")); !os.IsNotExist(err) {
		t.Fatal("private key was left behind in the source folder")
	}

	fresh, _ := siem.config(t, defaultConfig().ServerURL) // a new download with the sample address
	if _, err := stageInstall(fresh, dir, "unused-token"); err != nil {
		t.Fatal(err)
	}
	installed, _, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(configPath)
	if installed.ServerURL != srv.URL || installed.Token != "" || strings.Contains(string(raw), "unused-token") {
		t.Fatalf("unexpected installed config: %s", raw)
	}
	if err := sendHeartbeat(installed); err != nil || siem.enrolled.Load() != 1 {
		t.Fatalf("installed identity does not work: err=%v enrolments=%d", err, siem.enrolled.Load())
	}
}
