package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// TLSConfig controls optional TLS verification and CA trust for the ingest endpoint.
type TLSConfig struct {
	Enabled bool   `json:"enabled"`
	Verify  bool   `json:"verify"`
	CAFile  string `json:"ca_file"`
}

// Config defines client forwarder settings loaded from siem-agent.json.
type Config struct {
	ServerURL                string    `json:"server_url"`
	Token                    string    `json:"token,omitempty"`
	AgentDir                 string    `json:"agent_dir"`
	Hostname                 string    `json:"hostname"`
	TLS                      TLSConfig `json:"tls"`
	Channels                 []string  `json:"channels"`
	FlushIntervalSeconds     int       `json:"flush_interval_seconds"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
	BatchSize                int       `json:"batch_size"`
	MaxEventsPerPoll         int       `json:"max_events_per_poll"`
	StartAtEnd               bool      `json:"start_at_end"`
}

func defaultConfig() Config {
	return Config{
		ServerURL: "http://localhost:8443",
		AgentDir:  ".",
		TLS: TLSConfig{
			Enabled: false,
			Verify:  true,
			CAFile:  "ca.crt",
		},
		Channels: []string{
			"Security",
			"System",
			"Application",
			"Microsoft-Windows-PowerShell/Operational",
		},
		FlushIntervalSeconds:     5,
		HeartbeatIntervalSeconds: 60,
		BatchSize:                100,
		MaxEventsPerPoll:         250,
		StartAtEnd:               true,
	}
}

func loadConfig(path string) (Config, string, error) {
	cfg := defaultConfig()
	absCfgPath, err := filepath.Abs(path)
	if err != nil {
		return cfg, "", err
	}
	raw, err := os.ReadFile(absCfgPath)
	if err != nil {
		return cfg, "", fmt.Errorf("read config %s: %w", absCfgPath, err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, "", fmt.Errorf("parse config %s: %w", absCfgPath, err)
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.ServerURL == "" {
		return cfg, "", fmt.Errorf("server_url is required in %s", absCfgPath)
	}
	if cfg.FlushIntervalSeconds <= 0 {
		cfg.FlushIntervalSeconds = 5
	}
	if cfg.HeartbeatIntervalSeconds <= 0 {
		cfg.HeartbeatIntervalSeconds = 60
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 100
	}
	if cfg.MaxEventsPerPoll <= 0 {
		cfg.MaxEventsPerPoll = 250
	}
	if len(cfg.Channels) == 0 {
		cfg.Channels = defaultConfig().Channels
	}
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "windows-endpoint"
		}
	}

	baseDir := filepath.Dir(absCfgPath)
	if strings.TrimSpace(cfg.AgentDir) == "" || cfg.AgentDir == "." {
		cfg.AgentDir = baseDir
	} else if !filepath.IsAbs(cfg.AgentDir) {
		cfg.AgentDir = filepath.Join(baseDir, cfg.AgentDir)
	}
	if strings.HasPrefix(strings.ToLower(cfg.ServerURL), "https://") {
		cfg.TLS.Enabled = true
	}
	return cfg, absCfgPath, nil
}

func resolveAgentPath(cfg Config, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(cfg.AgentDir, p)
}
