//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	linuxInstallDir = "/etc/siem-agent"
	linuxExe        = "/usr/local/bin/siem-forwarder"
	systemdUnitPath   = "/etc/systemd/system/" + serviceName + ".service"
	openrcPath        = "/etc/init.d/" + serviceName
	watchdogUnitPath  = "/etc/systemd/system/" + serviceName + "-watchdog.service"
	watchdogTimerPath = "/etc/systemd/system/" + serviceName + "-watchdog.timer"
	watchdogCronPath  = "/etc/cron.d/" + serviceName + "-watchdog"
)

// The watchdog oneshot + timer re-arm the main unit every minute (and at boot), so that a
// stopped, disabled, or deleted service heals itself without a separate supervisor process.
const watchdogUnit = `[Unit]
Description=Oculyx SIEM Forwarder re-arm check

[Service]
Type=oneshot
ExecStart=` + linuxExe + ` -watchdog -config ` + linuxInstallDir + `/siem-agent.json
`

const watchdogTimer = `[Unit]
Description=Re-arm the Oculyx SIEM Forwarder every minute

[Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=10s
Unit=` + serviceName + `-watchdog.service

[Install]
WantedBy=timers.target
`

// cronContent is the OpenRC/cron fallback for hosts without systemd timers.
const cronContent = "* * * * * root " + linuxExe + " -watchdog -config " + linuxInstallDir + "/siem-agent.json >/dev/null 2>&1\n" +
	"@reboot root " + linuxExe + " -watchdog -config " + linuxInstallDir + "/siem-agent.json >/dev/null 2>&1\n"

// writeSystemdUnits (re)writes the main unit plus the watchdog oneshot and timer.
func writeSystemdUnits() error {
	for _, u := range []struct {
		path    string
		content string
	}{
		{systemdUnitPath, systemdUnit},
		{watchdogUnitPath, watchdogUnit},
		{watchdogTimerPath, watchdogTimer},
	} {
		if err := writeFileDurably(u.path, []byte(u.content), 0o644); err != nil {
			return err
		}
		if err := os.Chmod(u.path, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Restart=always with no start limit: the forwarder must come back however often it fails.
const systemdUnit = `[Unit]
Description=Oculyx SIEM Forwarder
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=` + linuxExe + ` -config ` + linuxInstallDir + `/siem-agent.json
Restart=always
RestartSec=10
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=` + linuxInstallDir + `

[Install]
WantedBy=multi-user.target
`

const openrcScript = `#!/sbin/openrc-run
description="Oculyx SIEM Forwarder"
supervisor=supervise-daemon
command="` + linuxExe + `"
command_args="-config ` + linuxInstallDir + `/siem-agent.json"
respawn_delay=10
respawn_max=0
output_log="/var/log/` + serviceName + `.log"
error_log="/var/log/` + serviceName + `.log"

depend() {
	need localmount
	after net
}
`

type initSystem int

const (
	initUnknown initSystem = iota
	initSystemd
	initOpenRC
)

func detectInit() initSystem {
	if info, err := os.Stat("/run/systemd/system"); err == nil && info.IsDir() {
		return initSystemd
	}
	if _, err := exec.LookPath("rc-update"); err == nil {
		return initOpenRC
	}
	return initUnknown
}

func runCommand(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installService(cfg Config, token string) error {
	if os.Geteuid() != 0 {
		return errors.New("root rights are needed: run the same command with sudo")
	}
	system := detectInit()
	if system == initUnknown {
		return fmt.Errorf("no systemd or OpenRC found, so automatic start cannot be set up here; run %q from your own init system or container entrypoint", "siem-forwarder -config <path>")
	}
	if err := os.MkdirAll(linuxInstallDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(linuxInstallDir, 0o700); err != nil {
		return err
	}
	configPath, err := stageInstall(cfg, linuxInstallDir, token)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(linuxExe), 0o755); err != nil {
		return err
	}
	if err := replaceFile(self, linuxExe, 0o755); err != nil {
		return fmt.Errorf("install program: %w", err)
	}
	if err := os.Chmod(linuxExe, 0o755); err != nil {
		return err
	}

	var steps [][]string
	if system == initSystemd {
		if err := writeSystemdUnits(); err != nil {
			return err
		}
		steps = [][]string{
			{"systemctl", "daemon-reload"},
			{"systemctl", "enable", serviceName},
			{"systemctl", "restart", serviceName},
			{"systemctl", "enable", "--now", serviceName + "-watchdog.timer"},
		}
	} else {
		if err := writeFileDurably(openrcPath, []byte(openrcScript), 0o755); err != nil {
			return err
		}
		if err := os.Chmod(openrcPath, 0o755); err != nil {
			return err
		}
		if err := writeFileDurably(watchdogCronPath, []byte(cronContent), 0o644); err != nil {
			return err
		}
		steps = [][]string{{"rc-update", "add", serviceName, "default"}, {"rc-service", serviceName, "restart"}}
	}
	for _, step := range steps {
		if err := runCommand(step[0], step[1:]...); err != nil {
			return err
		}
	}
	fmt.Printf("Installed. %s now runs in the background and starts at boot.\n", serviceName)
	fmt.Printf("A re-arm job also checks it every minute, so stopping or disabling it heals itself.\nSettings: %s\n", linuxInstallDir)
	installed, _, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	printConnectionCheck(installed)
	return nil
}

func uninstallService() error {
	if os.Geteuid() != 0 {
		return errors.New("root rights are needed: run the same command with sudo")
	}
	installed, _, _ := queryService()
	if !installed {
		return errors.New("the service is not installed")
	}
	var err error
	if _, statErr := os.Stat(systemdUnitPath); statErr == nil {
		_ = runCommand("systemctl", "disable", "--now", serviceName+"-watchdog.timer")
		err = runCommand("systemctl", "disable", "--now", serviceName)
		err = errors.Join(err,
			removeIfExists(watchdogTimerPath),
			removeIfExists(watchdogUnitPath),
			os.Remove(systemdUnitPath),
			runCommand("systemctl", "daemon-reload"),
		)
	} else {
		err = runCommand("rc-service", serviceName, "stop")
		err = errors.Join(err,
			runCommand("rc-update", "del", serviceName, "default"),
			os.Remove(openrcPath),
			removeIfExists(watchdogCronPath),
		)
	}
	if err != nil {
		return err
	}
	_ = os.Remove(linuxExe)
	fmt.Printf("Service removed. This device's identity and settings are still in %s;\ndelete that folder and revoke the device in the dashboard if you are done with it.\n", linuxInstallDir)
	return nil
}

func queryService() (installed, running bool, err error) {
	if _, statErr := os.Stat(systemdUnitPath); statErr == nil {
		return true, runCommand("systemctl", "is-active", "--quiet", serviceName) == nil, nil
	}
	if _, statErr := os.Stat(openrcPath); statErr == nil {
		return true, runCommand("rc-service", serviceName, "status") == nil, nil
	}
	return false, false, nil
}

func serviceStatus() error {
	installed, running, err := queryService()
	if err != nil {
		return err
	}
	if !installed {
		fmt.Println("Service: not installed (run with -install to start at boot)")
		return nil
	}
	fmt.Printf("Service: installed, running=%v\n", running)
	if os.Geteuid() != 0 {
		fmt.Println("Run with sudo to also check the connection.")
		return nil
	}
	cfg, _, err := loadConfig(filepath.Join(linuxInstallDir, "siem-agent.json"))
	if err != nil {
		return err
	}
	printConnectionCheck(cfg)
	return nil
}

// removeIfExists deletes a path, treating "not found" as success.
func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// runWatchdog is invoked by the systemd timer (or cron). It recreates the units if they were
// deleted, re-enables the service if it was disabled, and (re)starts it if it is not running.
func runWatchdog(string) error {
	if os.Geteuid() != 0 {
		return errors.New("root rights are needed: run the same command with sudo")
	}
	switch detectInit() {
	case initSystemd:
		if _, err := os.Stat(systemdUnitPath); err != nil {
			if err := writeSystemdUnits(); err != nil {
				return err
			}
			_ = runCommand("systemctl", "daemon-reload")
		}
		_ = runCommand("systemctl", "enable", serviceName)
		_ = runCommand("systemctl", "enable", "--now", serviceName+"-watchdog.timer")
		if runCommand("systemctl", "is-active", "--quiet", serviceName) != nil {
			return runCommand("systemctl", "restart", serviceName)
		}
		return nil
	case initOpenRC:
		if _, err := os.Stat(openrcPath); err != nil {
			if err := writeFileDurably(openrcPath, []byte(openrcScript), 0o755); err != nil {
				return err
			}
		}
		_ = writeFileDurably(watchdogCronPath, []byte(cronContent), 0o644)
		_ = runCommand("rc-update", "add", serviceName, "default")
		if runCommand("rc-service", serviceName, "status") != nil {
			return runCommand("rc-service", serviceName, "restart")
		}
		return nil
	default:
		return errors.New("no systemd or OpenRC found, so the service cannot be re-armed here")
	}
}

// runAsService is only needed on Windows; systemd and OpenRC supervise the ordinary process.
func runAsService(func(context.Context) error) (bool, error) { return false, nil }
