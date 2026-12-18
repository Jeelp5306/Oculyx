package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func resolveDefaultConfigPath() string {
	if exe, err := os.Executable(); err == nil {
		localCfg := filepath.Join(filepath.Dir(exe), "siem-agent.json")
		if _, statErr := os.Stat(localCfg); statErr == nil {
			return localCfg
		}
	}
	if _, err := os.Stat("siem-agent.json"); err == nil {
		return "siem-agent.json"
	}
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\siem-agent\siem-agent.json`
	}
	return "/etc/siem-agent/siem-agent.json"
}

func needsEnrolment(cfg Config, explicitToken string) bool {
	if strings.TrimSpace(explicitToken) != "" || strings.TrimSpace(cfg.Token) != "" {
		return false
	}
	recoverIdentity(cfg)
	_, err := loadIdentity(cfg)
	return err != nil
}

func promptTokenIfInteractive() string {
	info, err := os.Stdin.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) == 0 {
		return ""
	}
	fmt.Print("Enrolment token: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return ""
	}
	return strings.TrimSpace(line)
}

func main() {
	cfgFlag := flag.String("config", "", "Path to siem-agent.json (default: next to binary, ./siem-agent.json, system folder, or built-in defaults)")
	serverFlag := flag.String("server", "", "SIEM agent HTTPS URL, saved for later starts. Separate several addresses for one server with commas")
	enrollToken := flag.String("enroll", "", "Single-use enrolment token (or pass as first positional argument)")
	once := flag.Bool("once", false, "Send one heartbeat, ship current events once, and exit")
	testConn := flag.Bool("test", false, "Verify client certificate and /v1/heartbeat connectivity, then exit")
	install := flag.Bool("install", false, "Install as a background service that starts at boot (needs administrator/root)")
	uninstall := flag.Bool("uninstall", false, "Remove the background service")
	status := flag.Bool("status", false, "Show whether the background service is installed and running")
	watchdog := flag.Bool("watchdog", false, "Re-arm the background service if it was stopped, disabled, or removed, then exit (used by the scheduled re-arm job)")
	flag.Parse()

	if *watchdog {
		if err := runWatchdog(*cfgFlag); err != nil {
			log.Fatalf("[error] watchdog: %v", err)
		}
		return
	}

	if *uninstall || *status {
		action := serviceStatus
		if *uninstall {
			action = uninstallService
		}
		if err := action(); err != nil {
			log.Fatalf("[error] %v", err)
		}
		return
	}

	token := strings.TrimSpace(*enrollToken)
	if token == "" && flag.NArg() > 0 {
		token = strings.TrimSpace(flag.Arg(0))
	}

	if handled, err := runAsService(func(ctx context.Context) error {
		cfg, absCfg, err := loadConfigOrDefault(*cfgFlag, resolveDefaultConfigPath(), "")
		if err != nil {
			return err
		}
		state, err := loadState(stateFilePath(cfg))
		if err != nil {
			return err
		}
		if err := ensureEnrolled(cfg, "", state); err != nil {
			return err
		}
		log.Printf("[info] service started, forwarder v%s (server=%s, config=%s)", agentVersion, cfg.ServerURL, absCfg)
		return newDefaultForwarder(cfg, state).RunLoop(ctx)
	}); err != nil {
		log.Fatalf("[error] service: %v", err)
	} else if handled {
		return
	}

	cfg, absCfg, err := loadConfigOrDefault(*cfgFlag, resolveDefaultConfigPath(), *serverFlag)
	if err != nil {
		log.Fatalf("[error] %v", err)
	}
	if *install {
		if err := installService(cfg, token); err != nil {
			log.Fatalf("[error] install failed: %v", err)
		}
		return
	}
	if needsEnrolment(cfg, token) {
		if installed, running, _ := queryService(); installed {
			log.Fatalf("[error] the forwarder is already installed as a background service (running=%v); use -status to check it, or -install <TOKEN> to enrol it again", running)
		}
		token = promptTokenIfInteractive()
	}
	state, err := loadState(stateFilePath(cfg))
	if err != nil {
		log.Fatalf("[error] %v", err)
	}
	if err := ensureEnrolled(cfg, token, state); err != nil {
		log.Fatalf("[error] %v", err)
	}
	if strings.TrimSpace(*serverFlag) != "" {
		savePath := absCfg
		if savePath == "(defaults)" {
			savePath = filepath.Join(cfg.AgentDir, "siem-agent.json")
		}
		if err := rememberServerURL(cfg, savePath); err != nil {
			log.Printf("[warn] could not save the server address: %v", err)
		}
	}

	fwd := newDefaultForwarder(cfg, state)
	if *testConn {
		if err := fwd.SendHeartbeat(); err != nil {
			log.Fatalf("[error] connection test failed: %v", err)
		}
		fmt.Printf("Connection OK (%s, device=%s, config=%s)\n", cfg.ServerURL, state.DeviceID, absCfg)
		return
	}

	if *once {
		if err := fwd.SendHeartbeat(); err != nil {
			log.Fatalf("[error] heartbeat failed: %v", err)
		}
		accepted, err := fwd.PollAndShipOnce()
		if err != nil {
			log.Fatalf("[error] ship failed: %v", err)
		}
		fmt.Printf("OK: accepted=%d, device=%s\n", accepted, state.DeviceID)
		return
	}

	log.Printf("[info] starting SIEM %s forwarder v%s (server=%s, source=%s, config=%s)", targetDeviceOS(), agentVersion, cfg.ServerURL, fwd.SourceLabel(), absCfg)
	if installed, _, _ := queryService(); !installed {
		log.Printf("[info] running only until this window closes; use -install to start at boot")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := fwd.RunLoop(ctx); err != nil {
		log.Fatalf("[error] %v", err)
	}
}
