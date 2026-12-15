package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

func buildHTTPClient(cfg Config, includeClientCert bool) (*http.Client, string, error) {
	crtPath, keyPath, caPath := certPaths(cfg)
	tr := &http.Transport{}
	var certHeaderB64 string

	if includeClientCert {
		if pemBytes, err := os.ReadFile(crtPath); err == nil {
			certHeaderB64 = base64.StdEncoding.EncodeToString(pemBytes)
		}
	}

	if cfg.TLS.Enabled || strings.HasPrefix(strings.ToLower(cfg.ServerURL), "https://") {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !cfg.TLS.Verify,
		}
		if cfg.TLS.Verify && caPath != "" {
			if caBytes, err := os.ReadFile(caPath); err == nil {
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(caBytes) {
					return nil, "", fmt.Errorf("invalid CA PEM in %s", caPath)
				}
				tlsCfg.RootCAs = pool
			}
		}
		if includeClientCert {
			if kp, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
				tlsCfg.Certificates = []tls.Certificate{kp}
			}
		}
		tr.TLSClientConfig = tlsCfg
	}

	return &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
	}, certHeaderB64, nil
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

func saveKeyPairAndCerts(cfg Config, keyPEM, crtPEM, caPEM []byte) error {
	crtPath, keyPath, caPath := certPaths(cfg)
	if err := os.MkdirAll(cfg.AgentDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", keyPath, err)
	}
	if err := os.WriteFile(crtPath, crtPEM, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", crtPath, err)
	}
	if len(caPEM) > 0 && caPath != "" {
		if _, err := os.Stat(caPath); os.IsNotExist(err) {
			if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
				return fmt.Errorf("write %s: %w", caPath, err)
			}
		}
	}
	return nil
}

func enrollDevice(cfg Config, token string, state *ForwarderState) (string, error) {
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("enrolment token is empty")
	}
	keyPEM, csrPEM, err := generateECKeyAndCSR()
	if err != nil {
		return "", fmt.Errorf("generate CSR: %w", err)
	}
	client, _, err := buildHTTPClient(cfg, false)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(enrollRequest{
		Token:    strings.TrimSpace(token),
		CSR:      string(csrPEM),
		Hostname: cfg.Hostname,
		OS:       "windows",
	})
	if err != nil {
		return "", err
	}
	resp, err := client.Post(cfg.ServerURL+"/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("enroll request failed: %w", err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("enroll rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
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

func ensureEnrolled(cfg Config, flagToken string, state *ForwarderState) error {
	crtPath, keyPath, _ := certPaths(cfg)
	_, crtErr := os.Stat(crtPath)
	_, keyErr := os.Stat(keyPath)
	if crtErr == nil && keyErr == nil {
		return maybeRenewCertificate(cfg)
	}
	token := strings.TrimSpace(flagToken)
	if token == "" {
		token = strings.TrimSpace(cfg.Token)
	}
	if token == "" {
		return fmt.Errorf("not enrolled (missing %s or %s); pass -enroll <TOKEN> or set token in config", crtPath, keyPath)
	}
	deviceID, err := enrollDevice(cfg, token, state)
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled Windows endpoint as device %s\n", deviceID)
	return nil
}

func maybeRenewCertificate(cfg Config) error {
	crtPath, _, _ := certPaths(cfg)
	raw, err := os.ReadFile(crtPath)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	// Renew when certificate expires within 7 days.
	if time.Until(cert.NotAfter) > 7*24*time.Hour {
		return nil
	}
	keyPEM, csrPEM, err := generateECKeyAndCSR()
	if err != nil {
		return err
	}
	client, certHeader, err := buildHTTPClient(cfg, true)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(renewRequest{CSR: string(csrPEM)})
	req, err := http.NewRequest(http.MethodPost, cfg.ServerURL+"/v1/certificates/renew", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if certHeader != "" {
		req.Header.Set("X-Client-Cert", certHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("certificate renew failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("certificate renew rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var parsed enrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return err
	}
	return saveKeyPairAndCerts(cfg, keyPEM, []byte(parsed.Certificate), []byte(parsed.CACertificate))
}
