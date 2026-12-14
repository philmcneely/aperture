package hooksinstall

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexInstallPreservesAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hooks.json")
	os.WriteFile(path, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo other"}]}]}}`), 0o600)
	if err := InstallCodex(path, "http://127.0.0.1:8790", "tok"); err != nil {
		t.Fatal(err)
	}
	if err := InstallCodex(path, "http://127.0.0.1:8790", "tok"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var doc map[string]any
	json.Unmarshal(data, &doc)
	pre := doc["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("other + one aperture entry, got %d", len(pre))
	}
	if !strings.Contains(string(data), `"onFailure": "block"`) {
		t.Fatal("onFailure:block required (crash must fail closed)")
	}
	if !strings.Contains(string(data), "codex:default") {
		t.Fatal("codex agent id missing")
	}
	// Codex has no ask: holds must render deny with STEP_UP instruction.
	if !strings.Contains(string(data), "STEP_UP") {
		t.Fatal("hold→deny STEP_UP instruction missing")
	}
	if err := UninstallCodex(path); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), marker) || !strings.Contains(string(data), "echo other") {
		t.Fatal("uninstall must remove only ours")
	}
}

func TestGeminiInstallShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte(`{"theme":"dark","hooks":{"BeforeTool":[{"matcher":"write_file","hooks":[{"type":"command","command":"echo keep"}]}]}}`), 0o600)
	if err := InstallGemini(path, "http://127.0.0.1:8790", ""); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var doc map[string]any
	json.Unmarshal(data, &doc)
	if doc["theme"] != "dark" {
		t.Fatal("existing settings preserved")
	}
	pre := doc["hooks"].(map[string]any)["BeforeTool"].([]any)
	if len(pre) != 2 {
		t.Fatalf("entries: %d", len(pre))
	}
	// Gemini timeout is milliseconds — 10000, not 10.
	if !strings.Contains(string(data), `"timeout": 10000`) {
		t.Fatal("gemini timeout must be milliseconds")
	}
	if !strings.Contains(string(data), "gemini-cli:default") {
		t.Fatal("gemini agent id missing")
	}
	if err := UninstallGemini(path); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), marker) || !strings.Contains(string(data), "echo keep") {
		t.Fatal("uninstall must remove only ours")
	}
}

func TestOpenCodeInstallAndUninstall(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "opencode.json"), []byte(`{"model":"x","plugins":["other-plugin"]}`), 0o600)
	if err := InstallOpenCode(dir, "http://127.0.0.1:8790", "tok"); err != nil {
		t.Fatal(err)
	}
	if err := InstallOpenCode(dir, "http://127.0.0.1:8790", "tok"); err != nil {
		t.Fatal(err) // idempotent
	}
	js, err := os.ReadFile(filepath.Join(dir, "plugin", "aperture-decision.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), "__APERTURE_") {
		t.Fatal("template placeholders must be substituted")
	}
	if !strings.Contains(string(js), "http://127.0.0.1:8790") || !strings.Contains(string(js), "execute.before") {
		t.Fatal("plugin content wrong")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "opencode.json"))
	var doc map[string]any
	json.Unmarshal(data, &doc)
	plugins := doc["plugins"].([]any)
	if len(plugins) != 2 || doc["model"] != "x" {
		t.Fatalf("plugins: %v", plugins)
	}
	if err := UninstallOpenCode(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "plugin", "aperture-decision.js")); !os.IsNotExist(err) {
		t.Fatal("plugin file must be removed")
	}
	data, _ = os.ReadFile(filepath.Join(dir, "opencode.json"))
	if strings.Contains(string(data), "aperture-decision") || !strings.Contains(string(data), "other-plugin") {
		t.Fatal("uninstall must remove only ours")
	}
}

func TestMalformedConfigRefusedAllTools(t *testing.T) {
	for _, tc := range []struct {
		name    string
		install func(string, string, string) error
	}{
		{"codex", InstallCodex},
		{"gemini", InstallGemini},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "cfg.json")
		os.WriteFile(path, []byte(`{broken`), 0o600)
		if err := tc.install(path, "http://x", ""); err == nil {
			t.Fatalf("%s: malformed config must be refused", tc.name)
		}
		data, _ := os.ReadFile(path)
		if string(data) != "{broken" {
			t.Fatalf("%s: malformed file must be untouched", tc.name)
		}
	}
}

// TestHookScriptsBlockOnUnreachableEndpoint runs the generated python
// hook scripts against a dead endpoint: Codex/Gemini must exit 2
// (block), never silently allow.
func TestHookScriptsBlockOnUnreachableEndpoint(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"codex", buildCodexCommand("http://127.0.0.1:1", "")},
		{"gemini", buildGeminiCommand("http://127.0.0.1:1", "")},
	} {
		// Strip the marker comment line; run the python part.
		script := tc.cmd[strings.Index(tc.cmd, "python3"):]
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
		out, err := cmd.CombinedOutput()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Fatalf("%s: unreachable endpoint must exit 2 (block), got err=%v out=%s", tc.name, err, out)
		}
	}
}
