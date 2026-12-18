//go:build windows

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
	"testing"
	"time"
)

func TestParseWindowsEventXMLFormats(t *testing.T) {
	xml4625 := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-12-15T05:10:00.123456Z'/>
    <EventRecordID>4021</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN-CLIENT-01</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>alice</Data>
    <Data Name='IpAddress'>203.0.113.44</Data>
  </EventData>
</Event>`

	rec, err := parseWindowsEventXML(xml4625, "Security")
	if err != nil {
		t.Fatalf("parse 4625 failed: %v", err)
	}
	if rec.System.Channel != "Security" || rec.System.EventID != 4625 || rec.System.EventRecordID != 4021 {
		t.Fatalf("unexpected system metadata: %+v", rec.System)
	}
	if rec.EventData["TargetUserName"] != "alice" || rec.EventData["IpAddress"] != "203.0.113.44" {
		t.Fatalf("unexpected EventData: %+v", rec.EventData)
	}

	xml1102 := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Eventlog'/>
    <EventID>1102</EventID>
    <TimeCreated SystemTime='2026-12-15T05:15:00Z'/>
    <EventRecordID>4022</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN-CLIENT-01</Computer>
  </System>
  <UserData>
    <LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>
      <SubjectUserName>secadmin</SubjectUserName>
      <SubjectDomainName>CORP</SubjectDomainName>
    </LogFileCleared>
  </UserData>
</Event>`

	rec1102, err := parseWindowsEventXML(xml1102, "Security")
	if err != nil {
		t.Fatalf("parse 1102 failed: %v", err)
	}
	if rec1102.UserData["SubjectUserName"] != "secadmin" {
		t.Fatalf("expected SubjectUserName in UserData, got %+v", rec1102.UserData)
	}
}

type fakePoller struct {
	events map[string][]WindowsEventRecord
}

func (f *fakePoller) LatestID(channel string) (uint64, error) {
	items := f.events[channel]
	if len(items) == 0 {
		return 0, nil
	}
	return items[len(items)-1].System.EventRecordID, nil
}

func (f *fakePoller) Poll(channel string, afterRecordID uint64, maxEvents int) ([]WindowsEventRecord, error) {
	var out []WindowsEventRecord
	for _, ev := range f.events[channel] {
		if ev.System.EventRecordID > afterRecordID {
			out = append(out, ev)
			if len(out) >= maxEvents {
				break
			}
		}
	}
	return out, nil
}

func TestForwarderEnrollIngestHeartbeatAndBookmarks(t *testing.T) {
	ca := newTestCA(t)
	var enrolledHost, gotSource, gotClientCN string
	var gotEvents []WindowsEventRecord
	var gotHeartbeat bool

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var req enrollRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			enrolledHost = req.Hostname
			block, _ := pem.Decode([]byte(req.CSR))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			crt := ca.issue(t, "dev-win-01", csr.PublicKey, x509.ExtKeyUsageClientAuth)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(enrollResponse{
				DeviceID:      "dev-win-01",
				Certificate:   string(crt),
				CACertificate: string(ca.pem),
				ExpiresAt:     time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
			})
		case "/v1/ingest":
			gotSource = r.Header.Get("X-SIEM-Source")
			if len(r.TLS.PeerCertificates) > 0 {
				gotClientCN = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			defer gz.Close()
			raw, _ := io.ReadAll(gz)
			if err := json.Unmarshal(raw, &gotEvents); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":2,"rejected":0}`))
		case "/v1/heartbeat":
			var hb []map[string]string
			if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || len(hb) == 0 {
				http.Error(w, "heartbeat must be json array", http.StatusBadRequest)
				return
			}
			gotHeartbeat = len(r.TLS.PeerCertificates) > 0
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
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
	cfg := defaultConfig()
	cfg.ServerURL = srv.URL
	cfg.AgentDir = dir
	cfg.Hostname = "WIN-TEST-01"
	cfg.Channels = []string{"Security"}
	cfg.StartAtEnd = false

	state, err := loadState(stateFilePath(cfg))
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if err := ensureEnrolled(cfg, "tok-123", state); err != nil {
		t.Fatalf("ensureEnrolled: %v", err)
	}
	if enrolledHost != "WIN-TEST-01" || state.DeviceID != "dev-win-01" {
		t.Fatalf("unexpected enrolment result: host=%q device=%q", enrolledHost, state.DeviceID)
	}

	poller := &fakePoller{
		events: map[string][]WindowsEventRecord{
			"Security": {
				{
					System: WindowsSystemMeta{
						Channel:       "Security",
						Provider:      WindowsProviderMeta{Name: "Microsoft-Windows-Security-Auditing"},
						EventID:       4625,
						EventRecordID: 101,
						Computer:      "WIN-TEST-01",
						TimeCreated:   WindowsTimeMeta{SystemTime: "2026-12-15T05:10:00Z"},
					},
					EventData: map[string]string{"TargetUserName": "alice"},
				},
				{
					System: WindowsSystemMeta{
						Channel:       "Security",
						Provider:      WindowsProviderMeta{Name: "Microsoft-Windows-Security-Auditing"},
						EventID:       4625,
						EventRecordID: 102,
						Computer:      "WIN-TEST-01",
						TimeCreated:   WindowsTimeMeta{SystemTime: "2026-12-15T05:10:01Z"},
					},
					EventData: map[string]string{"TargetUserName": "alice"},
				},
			},
		},
	}

	fwd := newForwarder(cfg, state, poller)
	if err := fwd.SendHeartbeat(); err != nil {
		t.Fatalf("SendHeartbeat: %v", err)
	}
	accepted, err := fwd.PollAndShipOnce()
	if err != nil {
		t.Fatalf("PollAndShipOnce: %v", err)
	}
	if accepted != 2 || len(gotEvents) != 2 || gotSource != "windows.eventlog" || gotClientCN != "dev-win-01" || !gotHeartbeat {
		t.Fatalf("unexpected request: accepted=%d len=%d source=%q cn=%q hb=%v", accepted, len(gotEvents), gotSource, gotClientCN, gotHeartbeat)
	}

	reloaded, err := loadState(stateFilePath(cfg))
	if err != nil {
		t.Fatalf("reload state: %v", err)
	}
	if bm, ok := reloaded.getBookmark("Security"); !ok || bm != 102 {
		t.Fatalf("expected Security bookmark 102, got %d (ok=%v)", bm, ok)
	}
	accepted2, err := newForwarder(cfg, reloaded, poller).PollAndShipOnce()
	if err != nil || accepted2 != 0 {
		t.Fatalf("expected 0 duplicate events on second poll, got accepted=%d err=%v", accepted2, err)
	}
}

func TestLiveWindowsEventLogProbe(t *testing.T) {
	if os.Getenv("SIEM_LIVE_WINEVT") != "1" {
		t.Skip("set SIEM_LIVE_WINEVT=1 to probe host Windows Event Log")
	}
	latest, err := latestChannelRecordID("Application")
	if err != nil {
		t.Fatalf("latestChannelRecordID(Application): %v", err)
	}
	if latest < 3 {
		t.Skipf("Application channel has too few records (%d)", latest)
	}
	recs, err := pollWindowsChannel("Application", latest-3, 5)
	if err != nil {
		t.Fatalf("pollWindowsChannel(Application): %v", err)
	}
	if len(recs) == 0 {
		t.Fatalf("expected records after EventRecordID %d, got 0", latest-3)
	}
}
