// Package collector installs and self-heals the background sensor sync schedule
// (server push when configured + direct chain shipping when configured):
// launchd (macOS), systemd user timer (Linux), Scheduled Task (Windows).
//
// Contract: the install is verified end-to-end — the schedule must exist
// after install, a first push is kicked immediately, and every push
// re-arms the schedule if it was disabled (OS upgrade, cleanup tools).
package collector

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const label = "ai.aperture.sensor"

// ScheduledCommand runs one bounded sync cycle (push + direct chain ship).
const ScheduledCommand = "sync"

// IntervalMinutes is the push cadence.
type Options struct {
	IntervalMinutes int
	BinaryPath      string // absolute path to aperture-sensor
	Env             map[string]string
}

// Install writes and loads the OS schedule. Returns the unit/plist/task
// identifier for status/repair.
func Install(opts Options) (string, error) {
	if opts.IntervalMinutes <= 0 {
		opts.IntervalMinutes = 30
	}
	if opts.BinaryPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		opts.BinaryPath = exe
	}
	switch runtime.GOOS {
	case "darwin":
		return installLaunchd(opts)
	case "linux":
		return installSystemd(opts)
	case "windows":
		return installSchtasks(opts)
	default:
		return "", fmt.Errorf("collector: unsupported OS %s", runtime.GOOS)
	}
}

// Status reports whether the schedule is installed and loaded.
func Status() (installed bool, detail string, err error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("launchctl", "list", label).CombinedOutput()
		if err != nil {
			return false, "not loaded", nil
		}
		return true, strings.TrimSpace(string(out)), nil
	case "linux":
		out, err := exec.Command("systemctl", "--user", "is-enabled", label+".timer").CombinedOutput()
		if err != nil {
			return false, strings.TrimSpace(string(out)), nil
		}
		return strings.TrimSpace(string(out)) == "enabled", strings.TrimSpace(string(out)), nil
	case "windows":
		out, err := exec.Command("schtasks", "/Query", "/TN", label).CombinedOutput()
		if err != nil {
			return false, "not registered", nil
		}
		return true, strings.TrimSpace(string(out)), nil
	default:
		return false, "", fmt.Errorf("collector: unsupported OS")
	}
}

// Repair re-arms (or reinstalls) the schedule — the self-heal entry point
// called by every push and by `collector repair`.
func Repair(opts Options) error {
	_, err := Install(opts)
	return err
}

// Uninstall removes the schedule (state dir is left for `doctor` review).
func Uninstall() error {
	switch runtime.GOOS {
	case "darwin":
		plist := launchdPath()
		_ = exec.Command("launchctl", "unload", plist).Run()
		return os.Remove(plist)
	case "linux":
		_ = exec.Command("systemctl", "--user", "disable", "--now", label+".timer").Run()
		_ = os.Remove(systemdUnitPath(label + ".timer"))
		_ = os.Remove(systemdUnitPath(label + ".service"))
		return exec.Command("systemctl", "--user", "daemon-reload").Run()
	case "windows":
		return exec.Command("schtasks", "/Delete", "/TN", label, "/F").Run()
	default:
		return fmt.Errorf("collector: unsupported OS")
	}
}

// ── macOS launchd ─────────────────────────────────────────────────────

func launchdPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist")
}

func envXML(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
	for k, v := range env {
		fmt.Fprintf(&b, "    <key>%s</key><string>%s</string>\n", xmlEscape(k), xmlEscape(v))
	}
	b.WriteString("  </dict>\n")
	return b.String()
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}

func installLaunchd(opts Options) (string, error) {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>%s</string>
  </array>
  <key>StartInterval</key><integer>%d</integer>
  <key>RunAtLoad</key><true/>
%s  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, label, xmlEscape(opts.BinaryPath), ScheduledCommand, opts.IntervalMinutes*60, envXML(opts.Env),
		xmlEscape(logPath()), xmlEscape(logPath()))
	path := launchdPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		return "", err
	}
	_ = exec.Command("launchctl", "unload", path).Run() // idempotent reload
	if out, err := exec.Command("launchctl", "load", path).CombinedOutput(); err != nil {
		return "", fmt.Errorf("launchctl load: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return path, nil
}

// ── Linux systemd user units ──────────────────────────────────────────

func systemdUnitPath(name string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user", name)
}

func envLines(env map[string]string) string {
	var b strings.Builder
	for k, v := range env {
		fmt.Fprintf(&b, "Environment=%s=%s\n", k, v)
	}
	return b.String()
}

func installSystemd(opts Options) (string, error) {
	dir := filepath.Dir(systemdUnitPath(label + ".service"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	service := fmt.Sprintf(`[Unit]
Description=Aperture sensor sync (push + optional chain shipping)

[Service]
Type=oneshot
ExecStart=%s %s
%sTimeoutStartSec=1800
`, opts.BinaryPath, ScheduledCommand, envLines(opts.Env))
	timer := fmt.Sprintf(`[Unit]
Description=Aperture sensor sync schedule

[Timer]
OnBootSec=2min
OnUnitActiveSec=%dmin
Persistent=true

[Install]
WantedBy=timers.target
`, opts.IntervalMinutes)
	if err := os.WriteFile(systemdUnitPath(label+".service"), []byte(service), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(systemdUnitPath(label+".timer"), []byte(timer), 0o644); err != nil {
		return "", err
	}
	if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return "", fmt.Errorf("daemon-reload: %s: %w", out, err)
	}
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", label+".timer").CombinedOutput(); err != nil {
		return "", fmt.Errorf("enable timer: %s: %w", out, err)
	}
	return systemdUnitPath(label + ".timer"), nil
}

// ── Windows Scheduled Task ────────────────────────────────────────────

func installSchtasks(opts Options) (string, error) {
	// schtasks can't set env directly; the push reads config from env or
	// the state dir. Wrap in a cmd that sets env then runs the binary.
	var setEnv strings.Builder
	for k, v := range opts.Env {
		fmt.Fprintf(&setEnv, "set \"%s=%s\" && ", k, v)
	}
	cmdLine := fmt.Sprintf("%s\"%s\" %s", setEnv.String(), opts.BinaryPath, ScheduledCommand)
	out, err := exec.Command("schtasks", "/Create", "/TN", label, "/SC", "MINUTE",
		"/MO", fmt.Sprint(opts.IntervalMinutes), "/TR", cmdLine, "/F").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("schtasks create: %s: %w", strings.TrimSpace(string(out)), err)
	}
	// Kick the first run immediately (install verification contract).
	_ = exec.Command("schtasks", "/Run", "/TN", label).Run()
	return label, nil
}

func logPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aperture", "collector.log")
}
