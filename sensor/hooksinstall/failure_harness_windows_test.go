//go:build windows

package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Direct Windows execution tests for shell-safe inline Python hook commands:
// verify script-level fail-closed/exit-code behavior under cmd.exe,
// PowerShell, and Git Bash without claiming host-level runtime behavior where
// the host itself is not driven. Host-level Windows execution metadata stays
// unverified unless a real host is exercised.

type windowsPythonRuntime struct {
	exePath  string
	bashPath string
}

func windowsPython3Runtime(t *testing.T) windowsPythonRuntime {
	t.Helper()
	exe, err := exec.LookPath("python3")
	rt := windowsPythonRuntime{}
	if err != nil {
		exe, err = exec.LookPath("python")
		if err != nil {
			t.Skip("python/python3 not available on Windows")
		}
		// python3 is not always installed as an alias on Windows runners; add
		// a local shim on PATH for cmd.exe/PowerShell.
		shimDir := t.TempDir()
		cmdShim := "@echo off\r\n\"" + exe + "\" %*\r\n"
		if err := os.WriteFile(filepath.Join(shimDir, "python3.cmd"), []byte(cmdShim), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", shimDir+`;`+os.Getenv("PATH"))
	}
	rt.exePath = exe
	if bash, err := exec.LookPath("bash"); err == nil {
		rt.bashPath = bash
	}
	return rt
}

func windowsBashQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (rt windowsPythonRuntime) msysPythonPath(t *testing.T) (string, bool) {
	t.Helper()
	if rt.bashPath == "" {
		return "", false
	}
	probe := exec.Command(rt.bashPath, "--noprofile", "--norc", "-c", "command -v cygpath >/dev/null 2>&1 && cygpath -u "+windowsBashQuote(rt.exePath))
	out, err := probe.Output()
	if err != nil {
		return "", false
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", false
	}
	return path, true
}

func runCmdExeHook(t *testing.T, command, input string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("cmd.exe")
	// Use /s /c with explicit outer quotes so cmd.exe strips only the outer
	// pair and executes the generated command verbatim.
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `/d /s /c "` + command + `"`}
	cmd.Stdin = strings.NewReader(input)
	return cmd.CombinedOutput()
}

func powershellEncoded(script string) string {
	raw := make([]byte, 0, len(script)*2)
	for _, b := range []byte(script) {
		raw = append(raw, b, 0)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func runPowerShellHook(t *testing.T, command, input string) ([]byte, error) {
	t.Helper()
	// Propagate the native command's exit code; Windows PowerShell otherwise
	// exits 0 after a successful script block even when the last native
	// command failed.
	script := "& { " + command + " }; exit $LASTEXITCODE"
	cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", powershellEncoded(script))
	cmd.Stdin = strings.NewReader(input)
	return cmd.CombinedOutput()
}

func runGitBashHook(t *testing.T, rt windowsPythonRuntime, pythonPath, command, input string) ([]byte, error) {
	t.Helper()
	script := "python3() { " + windowsBashQuote(pythonPath) + " \"$@\"; }\n" + command
	cmd := exec.Command(rt.bashPath, "--noprofile", "--norc", "-c", script)
	cmd.Stdin = strings.NewReader(input)
	return cmd.CombinedOutput()
}

type windowsHookCase struct {
	name      string
	cmd       string
	jsonBlock bool // exit 0 with a deny/block/action-block JSON decision
}

func windowsShellSafeHookCases(endpoint, tokenFile string) []windowsHookCase {
	return []windowsHookCase{
		{"droid", buildDroidPreToolCommand(endpoint, tokenFile), false},
		{"kiro", buildKiroPreToolCommand(endpoint, tokenFile), false},
		{"openhands", buildOpenHandsPreToolCommand(endpoint, tokenFile), false},
		{"crush", buildCrushCommand(endpoint, tokenFile), false},
		{"auggie", buildAuggieCommand(endpoint, tokenFile), false},
		{"reasonix", buildReasonixDecisionCommand(endpoint, tokenFile), false},
		{"devin", buildDevinCommand(endpoint, tokenFile), true},
		{"junie", buildJuniePreToolCommand(endpoint, tokenFile), true},
		{"grok", buildGrokPreToolCommand(endpoint, tokenFile), true},
		{"antigravity", buildAntigravityPreToolCommand(endpoint, tokenFile), true},
		{"muse", buildMusePreToolCommand(endpoint, tokenFile), true},
		{"hermes", buildHermesPreToolCommand(endpoint, tokenFile), true},
	}
}

func assertWindowsHookResult(t *testing.T, runner, name string, tc windowsHookCase, out []byte, err error) {
	t.Helper()
	if tc.jsonBlock {
		if err != nil {
			t.Fatalf("%s/%s: expected exit 0 with block JSON: err=%v out=%s", runner, name, err, out)
		}
		trimmed := strings.TrimSpace(string(out))
		var doc map[string]any
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			t.Fatalf("%s/%s: expected JSON decision, out=%s err=%v", runner, name, out, err)
		}
		if !hookJSONDenies(out) && !strings.Contains(strings.ToLower(trimmed), `"action"`) {
			t.Fatalf("%s/%s: expected deny/block/action-block decision, out=%s", runner, name, out)
		}
		return
	}
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("%s/%s: expected exit 2 fail-closed: err=%v out=%s", runner, name, err, out)
	}
}

func assertWindowsPromptFailOpen(t *testing.T, runner string, out []byte, err error) {
	t.Helper()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("%s prompt hook must fail open quietly: err=%v out=%s", runner, err, out)
	}
}

func TestWindowsShellSafeHookCommandsFailClosed(t *testing.T) {
	rt := windowsPython3Runtime(t)
	tokenFile := filepath.Join(t.TempDir(), "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("windows-harness-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dead := "http://127.0.0.1:1"
	cases := windowsShellSafeHookCases(dead, tokenFile)

	for _, tc := range cases {
		t.Run("cmd/"+tc.name, func(t *testing.T) {
			out, err := runCmdExeHook(t, tc.cmd, harnessToolInput)
			assertWindowsHookResult(t, "cmd", tc.name, tc, out, err)
		})
	}
	for _, tc := range cases {
		t.Run("powershell/"+tc.name, func(t *testing.T) {
			out, err := runPowerShellHook(t, tc.cmd, harnessToolInput)
			assertWindowsHookResult(t, "powershell", tc.name, tc, out, err)
		})
	}
	// Prompt hooks fail open quietly under cmd.exe and PowerShell.
	t.Run("cmd/prompt-fail-open", func(t *testing.T) {
		out, err := runCmdExeHook(t, buildDroidPromptCommand(dead, tokenFile), harnessPromptInput(harnessPromptCanary))
		assertWindowsPromptFailOpen(t, "cmd", out, err)
	})
	t.Run("powershell/prompt-fail-open", func(t *testing.T) {
		out, err := runPowerShellHook(t, buildDroidPromptCommand(dead, tokenFile), harnessPromptInput(harnessPromptCanary))
		assertWindowsPromptFailOpen(t, "powershell", out, err)
	})
	// Malformed stdin makes the hook script raise; tool hooks still fail
	// closed under cmd.exe and PowerShell.
	t.Run("cmd/script-exception", func(t *testing.T) {
		out, err := runCmdExeHook(t, buildDroidPreToolCommand(dead, tokenFile), `not-json`)
		assertWindowsHookResult(t, "cmd", "script-exception", windowsHookCase{"droid", "", false}, out, err)
	})
	t.Run("powershell/script-exception", func(t *testing.T) {
		out, err := runPowerShellHook(t, buildDroidPreToolCommand(dead, tokenFile), `not-json`)
		assertWindowsHookResult(t, "powershell", "script-exception", windowsHookCase{"droid", "", false}, out, err)
	})

	if rt.bashPath == "" {
		t.Log("Git Bash not available; cmd.exe/PowerShell direct hook tests ran")
		return
	}
	pythonPath, ok := rt.msysPythonPath(t)
	if !ok {
		t.Log("Git Bash cannot resolve Python path; cmd.exe/PowerShell direct hook tests ran")
		return
	}
	for _, tc := range cases {
		t.Run("git-bash/"+tc.name, func(t *testing.T) {
			out, err := runGitBashHook(t, rt, pythonPath, tc.cmd, harnessToolInput)
			assertWindowsHookResult(t, "git-bash", tc.name, tc, out, err)
		})
	}
	t.Run("git-bash/codex", func(t *testing.T) {
		out, err := runGitBashHook(t, rt, pythonPath, buildCodexCommand(dead, tokenFile), harnessToolInput)
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
			t.Fatalf("git-bash/codex fail-closed wrong: err=%v out=%s", err, out)
		}
	})
	t.Run("git-bash/prompt-fail-open", func(t *testing.T) {
		out, err := runGitBashHook(t, rt, pythonPath, buildDroidPromptCommand(dead, tokenFile), harnessPromptInput(harnessPromptCanary))
		assertWindowsPromptFailOpen(t, "git-bash", out, err)
	})
}
