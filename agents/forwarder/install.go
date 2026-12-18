package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// serviceName is the Windows service, systemd unit, and OpenRC service name.
const serviceName = "oculyx-siem-forwarder"

func sameFile(a, b string) bool {
	ai, aErr := os.Stat(a)
	bi, bErr := os.Stat(b)
	return aErr == nil && bErr == nil && os.SameFile(ai, bi)
}

// replaceFile copies src over dst, creating a fresh file so it takes the folder's permissions.
func replaceFile(src, dst string, perm os.FileMode) error {
	if sameFile(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// stageInstall copies the configuration, CA, and (if needed) identity from where the forwarder was
// run into dir, then makes sure the device is enrolled. It returns the installed config path.
func stageInstall(cfg Config, dir, token string) (string, error) {
	installed := cfg
	installed.AgentDir = dir
	installed.Token = ""
	installed.TLS.CAFile = "ca.crt"
	_, _, srcCA := certPaths(cfg)
	if err := replaceFile(srcCA, filepath.Join(dir, "ca.crt"), 0o644); err != nil {
		return "", fmt.Errorf("copy CA certificate: %w (put ca.crt from the SIEM server next to the forwarder)", err)
	}

	configPath := filepath.Join(dir, "siem-agent.json")
	// Upgrading from a fresh download must not swap a working address for the sample one.
	if installed.ServerURL == defaultConfig().ServerURL {
		if previous, _, err := loadConfig(configPath); err == nil {
			installed.ServerURL = previous.ServerURL
		}
	}
	onDisk := installed
	onDisk.AgentDir = "."
	raw, err := json.MarshalIndent(onDisk, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeFileDurably(configPath, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}

	// Move, rather than copy, an identity from an earlier manual run: two copies would compete
	// when the certificate is renewed, and the private key should not stay in a download folder.
	recoverIdentity(installed)
	moved := false
	if _, err := loadIdentity(installed); err != nil && !sameFile(cfg.AgentDir, dir) {
		recoverIdentity(cfg)
		if _, err := loadIdentity(cfg); err == nil {
			for _, name := range []string{"client.key", "client.crt", "state.json"} {
				err := replaceFile(filepath.Join(cfg.AgentDir, name), filepath.Join(dir, name), 0o600)
				if err != nil && !(name == "state.json" && os.IsNotExist(err)) {
					return "", fmt.Errorf("move device identity: %w", err)
				}
			}
			moved = true
		}
	}
	state, err := loadState(stateFilePath(installed))
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(token) == "" {
		token = cfg.Token
	}
	if err := ensureEnrolled(installed, token, state); err != nil {
		return "", err
	}
	if moved {
		for _, name := range []string{"client.key", "client.crt", "state.json"} {
			_ = os.Remove(filepath.Join(cfg.AgentDir, name))
		}
	}
	return configPath, nil
}

func printConnectionCheck(cfg Config) {
	switch err := sendHeartbeat(cfg); {
	case err == nil:
		fmt.Printf("Connected to %s\n", cfg.ServerURL)
	case isRejected(err):
		fmt.Printf("The server refused this device: %v\nCreate a token under Devices -> Add device and run -install again with it.\n", err)
	default:
		fmt.Printf("The server is not reachable right now; the forwarder keeps retrying by itself.\n  %v\n", err)
	}
}
