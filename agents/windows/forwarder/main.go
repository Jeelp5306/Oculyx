package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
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
	return `C:\ProgramData\siem-agent\siem-agent.json`
}

func main() {
	cfgFlag := flag.String("config", "", "Path to siem-agent.json (default: next to exe, ./siem-agent.json, or C:\\ProgramData\\siem-agent\\siem-agent.json)")
	enrollToken := flag.String("enroll", "", "Single-use enrolment token (overrides config.token)")
	once := flag.Bool("once", false, "Send one heartbeat, ship current events once, and exit")
	testConn := flag.Bool("test", false, "Verify client certificate and /v1/heartbeat connectivity, then exit")
	flag.Parse()

	cfgPath := *cfgFlag
	if cfgPath == "" {
		cfgPath = resolveDefaultConfigPath()
	}

	cfg, absCfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("[error] %v", err)
	}
	state, err := loadState(stateFilePath(cfg))
	if err != nil {
		log.Fatalf("[error] %v", err)
	}
	if err := ensureEnrolled(cfg, *enrollToken, state); err != nil {
		log.Fatalf("[error] %v", err)
	}

	fwd := newForwarder(cfg, state, nil)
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

	log.Printf("[info] starting SIEM Windows forwarder v%s (server=%s, config=%s)", agentVersion, cfg.ServerURL, absCfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := fwd.RunLoop(ctx); err != nil {
		log.Fatalf("[error] %v", err)
	}
}
