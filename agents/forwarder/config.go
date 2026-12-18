package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// TLSConfig controls TLS verification and pinned CA trust for the ingest endpoint.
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
	Channels                 []string  `json:"channels,omitempty"`
	SourceMode               string    `json:"source_mode,omitempty"`
	SyslogFiles              []string  `json:"syslog_files,omitempty"`
	AuditLogPath             string    `json:"audit_log_path,omitempty"`
	FlushIntervalSeconds     int       `json:"flush_interval_seconds"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
	BatchSize                int       `json:"batch_size"`
	MaxEventsPerPoll         int       `json:"max_events_per_poll"`
	StartAtEnd               bool      `json:"start_at_end"`
}

func defaultConfig() Config {
	cfg := Config{
		ServerURL: "https://localhost:8443",
		AgentDir:  ".",
		TLS: TLSConfig{
			Enabled: true,
			Verify:  true,
			CAFile:  "ca.crt",
		},
		FlushIntervalSeconds:     5,
		HeartbeatIntervalSeconds: 60,
		BatchSize:                100,
		MaxEventsPerPoll:         250,
		StartAtEnd:               true,
	}
	if runtime.GOOS == "windows" {
		cfg.Channels = []string{
			"Security",
			"System",
			"Application",
			"Microsoft-Windows-PowerShell/Operational",
		}
	} else {
		cfg.SourceMode = "auto"
		cfg.SyslogFiles = []string{
			"/var/log/auth.log",
			"/var/log/secure",
			"/var/log/syslog",
			"/var/log/messages",
		}
		cfg.AuditLogPath = "/var/log/audit/audit.log"
	}
	return cfg
}

// serverURLs splits server_url, which may list several comma-separated addresses for the same
// server (for example its name and its IP), tried in order.
func serverURLs(cfg Config) []string {
	var urls []string
	for _, u := range strings.Split(cfg.ServerURL, ",") {
		if u = strings.TrimRight(strings.TrimSpace(u), "/"); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

// rememberServerURL stores a -server override so later starts do not fall back to the old address.
func rememberServerURL(cfg Config, configPath string) error {
	doc := map[string]any{}
	raw, err := os.ReadFile(configPath)
	if err == nil {
		err = json.Unmarshal(raw, &doc)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if doc["server_url"] == cfg.ServerURL {
		return nil
	}
	doc["server_url"] = cfg.ServerURL
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileDurably(configPath, append(out, '\n'), 0o600)
}

func finalizeConfig(cfg Config, baseDir, sourceLabel string) (Config, error) {
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.ServerURL == "" {
		return cfg, fmt.Errorf("server_url is required in %s", sourceLabel)
	}
	for _, u := range serverURLs(cfg) {
		if !strings.HasPrefix(strings.ToLower(u), "https://") {
			return cfg, fmt.Errorf("server_url must start with https:// in %s: the SIEM agent port requires mutual TLS", sourceLabel)
		}
	}
	if runtime.GOOS != "windows" {
		mode := strings.ToLower(strings.TrimSpace(cfg.SourceMode))
		switch mode {
		case "", "auto", "journald", "syslog":
			if mode == "" {
				mode = "auto"
			}
			cfg.SourceMode = mode
		default:
			return cfg, fmt.Errorf("invalid source_mode %q in %s (expected auto, journald, or syslog)", cfg.SourceMode, sourceLabel)
		}
		if len(cfg.SyslogFiles) == 0 {
			cfg.SyslogFiles = defaultConfig().SyslogFiles
		}
	} else if len(cfg.Channels) == 0 {
		cfg.Channels = defaultConfig().Channels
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
	if strings.TrimSpace(cfg.Hostname) == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			cfg.Hostname = h
		} else {
			cfg.Hostname = runtime.GOOS + "-endpoint"
		}
	}

	if strings.TrimSpace(cfg.AgentDir) == "" || cfg.AgentDir == "." {
		cfg.AgentDir = baseDir
	} else if !filepath.IsAbs(cfg.AgentDir) {
		cfg.AgentDir = filepath.Join(baseDir, cfg.AgentDir)
	}
	cfg.TLS.Enabled = true
	return cfg, nil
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
	cfg, err = finalizeConfig(cfg, filepath.Dir(absCfgPath), absCfgPath)
	return cfg, absCfgPath, err
}

func loadConfigOrDefault(explicitPath, fallbackPath, serverOverride string) (Config, string, error) {
	if explicitPath != "" {
		cfg, absPath, err := loadConfig(explicitPath)
		if err != nil {
			return cfg, absPath, err
		}
		if strings.TrimSpace(serverOverride) != "" {
			cfg.ServerURL = serverOverride
			cfg, err = finalizeConfig(cfg, cfg.AgentDir, absPath)
		}
		return cfg, absPath, err
	}
	if _, err := os.Stat(fallbackPath); err == nil {
		cfg, absPath, err := loadConfig(fallbackPath)
		if err != nil {
			return cfg, absPath, err
		}
		if strings.TrimSpace(serverOverride) != "" {
			cfg.ServerURL = serverOverride
			cfg, err = finalizeConfig(cfg, cfg.AgentDir, absPath)
		}
		return cfg, absPath, err
	}
	baseDir := "."
	if exe, err := os.Executable(); err == nil {
		baseDir = filepath.Dir(exe)
	} else if abs, err := filepath.Abs("."); err == nil {
		baseDir = abs
	}
	cfg := defaultConfig()
	if strings.TrimSpace(serverOverride) != "" {
		cfg.ServerURL = serverOverride
	}
	cfg, err := finalizeConfig(cfg, baseDir, "defaults")
	return cfg, "(defaults)", err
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
