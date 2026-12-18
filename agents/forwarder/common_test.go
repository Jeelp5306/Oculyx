package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) issue(t *testing.T, cn string, pub any, usage x509.ExtKeyUsage) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (ca *testCA) serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	keyPEM, _, err := generateECKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	crt := ca.issue(t, "server", key.(*ecdsa.PrivateKey).Public(), x509.ExtKeyUsageServerAuth)
	pair, err := tls.X509KeyPair(crt, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
}

func TestPlainHTTPServerURLIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem-agent.json")
	if err := os.WriteFile(path, []byte(`{"server_url":"http://siem:8443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https:// error, got %v", err)
	}
}

func TestMissingCAFileFailsWithoutFallingBackToSystemRoots(t *testing.T) {
	served := false
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true }))
	srv.TLS = newTestCA(t).serverTLS(t)
	srv.StartTLS()
	defer srv.Close()

	cfg := defaultConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentDir = t.TempDir()
	if _, err := enrollDevice(cfg, "tok-123", nil); err == nil || !strings.Contains(err.Error(), "ca_file") || served {
		t.Fatalf("missing ca.crt must fail before dialing (err=%v served=%v)", err, served)
	}
}

func TestConfigFallsBackToDefaultsWhenMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	cfg, label, err := loadConfigOrDefault("", missing, "https://192.168.1.25:8443/")
	if err != nil {
		t.Fatalf("expected built-in defaults when config file is absent, got %v", err)
	}
	if label != "(defaults)" || cfg.ServerURL != "https://192.168.1.25:8443" {
		t.Fatalf("unexpected fallback config: label=%q url=%q", label, cfg.ServerURL)
	}
	if _, _, err := loadConfigOrDefault(missing, missing, ""); err == nil {
		t.Fatalf("expected explicit missing -config path to fail")
	}
}

func TestEnrolmentFailsWhenServerCertificateIsNotFromOurCA(t *testing.T) {
	served := false
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true }))
	srv.TLS = newTestCA(t).serverTLS(t)
	srv.StartTLS()
	defer srv.Close()

	cfg := defaultConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg.AgentDir, "ca.crt"), newTestCA(t).pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollDevice(cfg, "tok-123", nil); err == nil || served {
		t.Fatalf("enrolment token must not reach an untrusted server (err=%v served=%v)", err, served)
	}
}

func TestParseSyslogLineAcrossDistroFormats(t *testing.T) {
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)

	rfc3164 := "Dec 31 23:59:58 web-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.5 port 5522 ssh2"
	rec, ok := parseSyslogLine(rfc3164, "fallback", now)
	if !ok || rec["SYSLOG_IDENTIFIER"] != "sshd" || rec["_HOSTNAME"] != "web-01" {
		t.Fatalf("unexpected RFC3164 fields: ok=%v rec=%+v", ok, rec)
	}
	if !strings.HasPrefix(rec["date"].(string), "2025-12-31T") {
		t.Fatalf("expected Dec 31 rollover to 2025, got %v", rec["date"])
	}

	busybox := "Dec 16 12:00:01 alpine-box auth.err sshd[99]: Failed password for root from 198.51.100.2 port 22 ssh2"
	rec2, ok := parseSyslogLine(busybox, "fallback", time.Date(2026, 12, 16, 12, 5, 0, 0, time.UTC))
	if !ok || rec2["SYSLOG_IDENTIFIER"] != "sshd" || rec2["PRIORITY"] != "3" {
		t.Fatalf("unexpected BusyBox parse: ok=%v rec=%+v", ok, rec2)
	}

	iso := "<38>1 2026-12-16T17:10:00Z db-01 useradd[777]: new user: name=bob, UID=1001"
	rec3, ok := parseSyslogLine(iso, "fallback", now)
	if !ok || rec3["SYSLOG_IDENTIFIER"] != "useradd" || rec3["PRIORITY"] != "6" || rec3["_HOSTNAME"] != "db-01" {
		t.Fatalf("unexpected RFC5424 parse: ok=%v rec=%+v", ok, rec3)
	}
}

func TestTailCompleteLinesHandlesPartialLinesAndTruncation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.log")
	if err := os.WriteFile(p, []byte("old-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, cur, err := tailCompleteLines(p, FileCursor{}, 100, true)
	if err != nil || len(lines) != 0 || !cur.Initialized {
		t.Fatalf("start_at_end failed: lines=%v cur=%+v err=%v", lines, cur, err)
	}

	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("new-1\npartial")
	_ = f.Close()

	lines, cur2, err := tailCompleteLines(p, cur, 100, true)
	if err != nil || len(lines) != 1 || lines[0] != "new-1" {
		t.Fatalf("expected only complete line new-1, got %v err=%v", lines, err)
	}

	f2, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString("-done\n")
	_ = f2.Close()
	lines, cur3, err := tailCompleteLines(p, cur2, 100, true)
	if err != nil || len(lines) != 1 || lines[0] != "partial-done" {
		t.Fatalf("expected completed partial line, got %v err=%v", lines, err)
	}

	if err := os.WriteFile(p, []byte("rot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, _, err = tailCompleteLines(p, cur3, 100, true)
	if err != nil || len(lines) != 1 || lines[0] != "rot" {
		t.Fatalf("expected truncated file line rot, got %v err=%v", lines, err)
	}
}
