//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceDisplayName   = "Oculyx SIEM Forwarder"
	serviceDescription   = "Sends Windows event logs from this computer to your Oculyx SIEM server."
	maxLogBytes          = 5 << 20
	watchdogTaskName     = serviceName + "-watchdog"
	watchdogBootTaskName = serviceName + "-watchdog-boot"
)

// serviceConfig is the fixed configuration used for both first install and a watchdog re-create.
func serviceConfig() mgr.Config {
	return mgr.Config{
		DisplayName:  serviceDisplayName,
		Description:  serviceDescription,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: []string{"EventLog", "Tcpip"},
	}
}

// setServiceRecovery tells the Service Control Manager to restart the forwarder after any
// failure, crash or not, for as long as it takes.
func setServiceRecovery(s *mgr.Service) error {
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60); err != nil {
		return fmt.Errorf("set restart policy: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set restart policy: %w", err)
	}
	return nil
}

// installWatchdogTasks registers Scheduled Tasks that re-arm the service at boot and once a
// minute, so that stopping, disabling, or deleting the service heals itself automatically.
func installWatchdogTasks(exe, configPath string) error {
	run := fmt.Sprintf(`"%s" -watchdog -config "%s"`, exe, configPath)
	jobs := [][]string{
		{"/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "MINUTE", "/MO", "1", "/TN", watchdogTaskName, "/TR", run},
		{"/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "ONSTART", "/TN", watchdogBootTaskName, "/TR", run},
	}
	for _, args := range jobs {
		if out, err := exec.Command("schtasks", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("schtasks %v: %w: %s", args, err, string(out))
		}
	}
	return nil
}

// removeWatchdogTasks deletes the re-arm Scheduled Tasks (best effort).
func removeWatchdogTasks() {
	for _, name := range []string{watchdogTaskName, watchdogBootTaskName} {
		_ = exec.Command("schtasks", "/Delete", "/F", "/TN", name).Run()
	}
}

// runWatchdog is invoked by the Scheduled Task. It re-creates the service if it was deleted,
// re-enables it if it was disabled, and starts it if it was stopped.
func runWatchdog(cfgFlag string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	configPath := cfgFlag
	if configPath == "" {
		configPath = filepath.Join(installDir(), "siem-agent.json")
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open service manager: %w", err)
	}
	defer m.Disconnect()

	s, openErr := m.OpenService(serviceName)
	if openErr != nil {
		// Service was deleted: re-create it from the already-installed files.
		s, err = m.CreateService(serviceName, installedExe(), serviceConfig(), "-config", configPath)
		if err != nil {
			return fmt.Errorf("re-create service: %w", err)
		}
		defer s.Close()
		if err := setServiceRecovery(s); err != nil {
			return err
		}
		return s.Start()
	}
	defer s.Close()

	if current, err := s.Config(); err == nil && current.StartType != mgr.StartAutomatic {
		current.StartType = mgr.StartAutomatic
		_ = s.UpdateConfig(current)
	}
	_ = setServiceRecovery(s)
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("query service: %w", err)
	}
	if st.State != svc.Running && st.State != svc.StartPending {
		return s.Start()
	}
	return nil
}

func installDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "siem-agent")
}

func installedExe() string { return filepath.Join(installDir(), "siem-forwarder.exe") }

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("administrator rights are needed: right-click PowerShell, choose Run as administrator, and try again")
	}
	return nil
}

// secureDir restricts a folder to SYSTEM and Administrators. The service runs its program from
// here as SYSTEM, so ordinary users must not be able to change it or read the device key.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

func stopService(s *mgr.Service) error {
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if status, err = s.Query(); err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("the running service did not stop in time")
}

func installService(cfg Config, token string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open service manager: %w", err)
	}
	defer m.Disconnect()

	s, openErr := m.OpenService(serviceName)
	if openErr == nil {
		defer s.Close()
		if err := stopService(s); err != nil {
			return fmt.Errorf("stop existing service: %w", err)
		}
	}

	dir := installDir()
	if err := secureDir(dir); err != nil {
		return fmt.Errorf("secure %s: %w", dir, err)
	}
	configPath, err := stageInstall(cfg, dir, token)
	if err != nil {
		if openErr == nil {
			_ = s.Start()
		}
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := replaceFile(self, installedExe(), 0o755); err != nil {
		return fmt.Errorf("install program: %w", err)
	}

	conf := serviceConfig()
	if openErr != nil {
		s, err = m.CreateService(serviceName, installedExe(), conf, "-config", configPath)
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		defer s.Close()
	} else {
		current, err := s.Config()
		if err != nil {
			return err
		}
		current.StartType = conf.StartType
		current.Dependencies = conf.Dependencies
		current.Description = conf.Description
		current.BinaryPathName = windows.ComposeCommandLine([]string{installedExe(), "-config", configPath})
		if err := s.UpdateConfig(current); err != nil {
			return fmt.Errorf("update service: %w", err)
		}
	}
	// Restart after any failure, for as long as it takes.
	if err := setServiceRecovery(s); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	if err := installWatchdogTasks(installedExe(), configPath); err != nil {
		log.Printf("[warn] the service is installed, but the self-healing re-arm task could not be created: %v", err)
	}
	fmt.Printf("Installed. %q now runs in the background and starts with Windows, before anyone signs in.\n", serviceDisplayName)
	fmt.Printf("A scheduled task also re-arms it every minute, so stopping or deleting the service heals itself.\n")
	fmt.Printf("Files and log: %s\n", dir)
	installed, _, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	printConnectionCheck(installed)
	return nil
}

func uninstallService() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("the service is not installed: %w", err)
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	removeWatchdogTasks()
	fmt.Printf("Service removed. This device's identity and settings are still in %s;\ndelete that folder and revoke the device in the dashboard if you are done with it.\n", installDir())
	return nil
}

// queryService works without administrator rights.
func queryService() (installed, running bool, err error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false, err
	}
	defer windows.CloseServiceHandle(scm)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return false, false, err
	}
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return true, false, err
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING, nil
}

func serviceStatus() error {
	installed, running, err := queryService()
	if err != nil {
		return err
	}
	if !installed {
		fmt.Println("Service: not installed (run with -install to start with Windows)")
		return nil
	}
	fmt.Printf("Service: installed, running=%v\n", running)
	if requireAdmin() != nil {
		fmt.Println("Run as administrator to also check the connection.")
		return nil
	}
	cfg, _, err := loadConfig(filepath.Join(installDir(), "siem-agent.json"))
	if err != nil {
		return err
	}
	printConnectionCheck(cfg)
	return nil
}

type forwarderService struct {
	run func(context.Context) error
}

func (h forwarderService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("[error] %v", err)
				return true, 1 // reported as a failure, so Windows restarts the service
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				select {
				case <-done:
				case <-time.After(25 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// runAsService runs under the Windows service manager. handled is false in an ordinary console.
func runAsService(run func(context.Context) error) (handled bool, err error) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false, err
	}
	log.SetOutput(&cappedLog{path: filepath.Join(installDir(), "forwarder.log")})
	return true, svc.Run(serviceName, forwarderService{run: run})
}

// cappedLog appends to a file and keeps one previous file once it reaches maxLogBytes.
type cappedLog struct{ path string }

func (l *cappedLog) Write(p []byte) (int, error) {
	if info, err := os.Stat(l.path); err == nil && info.Size() > maxLogBytes {
		_ = os.Rename(l.path, l.path+".old")
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Write(p)
}
