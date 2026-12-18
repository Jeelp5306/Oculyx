package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type enrollRequest struct {
	Token    string `json:"token"`
	CSR      string `json:"csr"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
}

type renewRequest struct {
	CSR string `json:"csr"`
}

type enrollResponse struct {
	DeviceID      string `json:"device_id"`
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
	ExpiresAt     string `json:"expires_at"`
}

func certPaths(cfg Config) (crtPath, keyPath, caPath string) {
	crtPath = filepath.Join(cfg.AgentDir, "client.crt")
	keyPath = filepath.Join(cfg.AgentDir, "client.key")
	caName := cfg.TLS.CAFile
	if caName == "" {
		caName = "ca.crt"
	}
	caPath = resolveAgentPath(cfg, caName)
	return crtPath, keyPath, caPath
}

func buildHTTPClient(cfg Config, includeClientCert bool) (*http.Client, error) {
	crtPath, keyPath, caPath := certPaths(cfg)
	// A client is built per request so renewed certificates apply at once; do not pool connections.
	tr := &http.Transport{DisableKeepAlives: true}

	if cfg.TLS.Enabled || strings.HasPrefix(strings.ToLower(cfg.ServerURL), "https://") {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !cfg.TLS.Verify,
		}
		if cfg.TLS.Verify {
			if caPath == "" {
				return nil, fmt.Errorf("tls.ca_file is required when tls.verify is true")
			}
			caBytes, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("read ca_file %s: %w (copy ca.crt from the SIEM server's data/ca folder)", caPath, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caBytes) {
				return nil, fmt.Errorf("invalid CA PEM in %s", caPath)
			}
			tlsCfg.RootCAs = pool
		}
		if includeClientCert {
			kp, err := tls.LoadX509KeyPair(crtPath, keyPath)
			if err != nil {
				return nil, fmt.Errorf("load client certificate: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{kp}
		}
		tr.TLSClientConfig = tlsCfg
	}

	return &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
	}, nil
}

func generateECKeyAndCSR() (keyPEM []byte, csrPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "pending"},
	}, priv)
	if err != nil {
		return nil, nil, err
	}
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}

// writeFileDurably replaces a file so that a crash or power cut leaves the old or new content, never neither.
func writeFileDurably(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func saveKeyPairAndCerts(cfg Config, keyPEM, crtPEM, caPEM []byte) error {
	_, _, caPath := certPaths(cfg)
	if _, err := tls.X509KeyPair(crtPEM, keyPEM); err != nil {
		return fmt.Errorf("server returned an unusable certificate: %w", err)
	}
	if err := os.MkdirAll(cfg.AgentDir, 0o700); err != nil {
		return err
	}
	// Keep a complete copy of the new pair first: if power is lost between the two renames below,
	// recoverIdentity finishes the job on the next start.
	pending := append(append([]byte{}, keyPEM...), crtPEM...)
	if err := writeFileDurably(pendingIdentityPath(cfg), pending, 0o600); err != nil {
		return fmt.Errorf("write new identity: %w", err)
	}
	if err := installIdentity(cfg, keyPEM, crtPEM); err != nil {
		return err
	}
	if len(caPEM) > 0 && caPath != "" {
		if _, err := os.Stat(caPath); os.IsNotExist(err) {
			if err := writeFileDurably(caPath, caPEM, 0o644); err != nil {
				return fmt.Errorf("write %s: %w", caPath, err)
			}
		}
	}
	return nil
}

func pendingIdentityPath(cfg Config) string {
	return filepath.Join(cfg.AgentDir, "client.pending.pem")
}

func installIdentity(cfg Config, keyPEM, crtPEM []byte) error {
	crtPath, keyPath, _ := certPaths(cfg)
	if err := writeFileDurably(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", keyPath, err)
	}
	if err := writeFileDurably(crtPath, crtPEM, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", crtPath, err)
	}
	return os.Remove(pendingIdentityPath(cfg))
}

// recoverIdentity completes an identity update that was interrupted by a crash or power cut.
func recoverIdentity(cfg Config) {
	raw, err := os.ReadFile(pendingIdentityPath(cfg))
	if err != nil {
		return
	}
	if _, err := tls.X509KeyPair(raw, raw); err != nil {
		_ = os.Remove(pendingIdentityPath(cfg))
		return
	}
	var keyPEM, crtPEM []byte
	for rest := raw; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			crtPEM = append(crtPEM, pem.EncodeToMemory(block)...)
		} else {
			keyPEM = append(keyPEM, pem.EncodeToMemory(block)...)
		}
	}
	if err := installIdentity(cfg, keyPEM, crtPEM); err != nil {
		log.Printf("[warn] could not restore identity: %v", err)
	}
}

// loadIdentity returns the device certificate, or an error when it is missing, damaged, or expired.
func loadIdentity(cfg Config) (*x509.Certificate, error) {
	crtPath, keyPath, _ := certPaths(cfg)
	pair, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if time.Now().After(cert.NotAfter) {
		return cert, fmt.Errorf("device certificate expired on %s", cert.NotAfter.Format("2006-01-02"))
	}
	// A certificate from a different CA (server reinstalled) can never be accepted.
	_, _, caPath := certPaths(cfg)
	if raw, err := os.ReadFile(caPath); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if ca, err := x509.ParseCertificate(block.Bytes); err == nil && cert.CheckSignatureFrom(ca) != nil {
				return cert, errors.New("device certificate was not issued by the server in ca.crt")
			}
		}
	}
	return cert, nil
}

func targetDeviceOS() string {
	if runtime.GOOS == "windows" {
		return "windows"
	}
	return "linux"
}

func enrollDevice(cfg Config, token string, state *ForwarderState) (string, error) {
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("enrolment token is empty")
	}
	keyPEM, csrPEM, err := generateECKeyAndCSR()
	if err != nil {
		return "", fmt.Errorf("generate CSR: %w", err)
	}
	body, err := json.Marshal(enrollRequest{
		Token:    strings.TrimSpace(token),
		CSR:      string(csrPEM),
		Hostname: cfg.Hostname,
		OS:       targetDeviceOS(),
	})
	if err != nil {
		return "", err
	}
	respBytes, err := agentRequest(cfg, "/v1/enroll", body, nil, false)
	if err != nil {
		return "", fmt.Errorf("enrolment failed: %w", err)
	}
	var parsed enrollResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("decode enroll response: %w", err)
	}
	if err := saveKeyPairAndCerts(cfg, keyPEM, []byte(parsed.Certificate), []byte(parsed.CACertificate)); err != nil {
		return "", err
	}
	if state != nil {
		state.DeviceID = parsed.DeviceID
		_ = state.save()
	}
	return parsed.DeviceID, nil
}

// ensureEnrolled makes sure this device has an identity the server accepts.
//
// A working identity is always kept, so passing a token again is harmless. The token is used when
// there is no usable identity, or when the server no longer accepts it (device revoked).
func ensureEnrolled(cfg Config, flagToken string, state *ForwarderState) error {
	recoverIdentity(cfg)
	token := strings.TrimSpace(flagToken)
	if token == "" {
		token = strings.TrimSpace(cfg.Token)
	}
	_, idErr := loadIdentity(cfg)
	if idErr == nil {
		if token == "" {
			return nil
		}
		if err := sendHeartbeat(cfg); !isRejected(err) {
			return nil // accepted, or the server is unreachable and the run loop keeps retrying
		}
		log.Printf("[info] the server no longer accepts this device's certificate; enrolling again")
	} else if token == "" {
		return fmt.Errorf("not enrolled: %w; create a token under Devices -> Add device and pass it as <TOKEN>", idErr)
	}
	deviceID, err := enrollDevice(cfg, token, state)
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled %s endpoint as device %s\n", targetDeviceOS(), deviceID)
	return nil
}

// Certificates last 90 days. Renewing early lets a machine be switched off for weeks and still return.
const renewBefore = 45 * 24 * time.Hour

func maybeRenewCertificate(cfg Config) error {
	cert, err := loadIdentity(cfg)
	if err != nil {
		return err
	}
	if time.Until(cert.NotAfter) > renewBefore {
		return nil
	}
	keyPEM, csrPEM, err := generateECKeyAndCSR()
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(renewRequest{CSR: string(csrPEM)})
	respBytes, err := agentRequest(cfg, "/v1/certificates/renew", payload, nil, true)
	if err != nil {
		return fmt.Errorf("certificate renew failed: %w", err)
	}
	var parsed enrollResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return err
	}
	return saveKeyPairAndCerts(cfg, keyPEM, []byte(parsed.Certificate), []byte(parsed.CACertificate))
}
