package hooksinstall

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGooseHookRendererAndLifecycle(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("goose-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotBody = decoded
		mu.Unlock()
		if cmd, _ := decoded["command"].(string); strings.Contains(cmd, "rm -rf") {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow", "rule": "class:read"})
	}))
	defer srv.Close()

	pluginDir := filepath.Join(dir, "agents", "plugins", "aperture-policy")
	opts := InstallOptions{
		Endpoint: srv.URL, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: pluginDir,
	}
	adapter := adapterByID(t, "goose")
	before := pathSnapshot(t, pluginDir)
	dry := opts
	dry.DryRun = true
	change, err := adapter.Install(dir, dry)
	if err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("goose dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, pluginDir); before != after {
		t.Fatal("goose dry-run wrote plugin files")
	}
	if change, err = adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("goose install change=%+v err=%v", change, err)
	}
	if change, err = adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("goose repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	hooksData, err := os.ReadFile(filepath.Join(pluginDir, "hooks", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifestData, err := os.ReadFile(filepath.Join(pluginDir, "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hooksData), "goose-secret-token") || strings.Contains(string(manifestData), "goose-secret-token") {
		t.Fatal("goose plugin embedded raw token")
	}
	if !strings.Contains(string(hooksData), `"on_failure": "block"`) || !strings.Contains(string(hooksData), `"timeout": 10`) {
		t.Fatalf("goose hooks config missing fail-closed settings: %s", hooksData)
	}
	var hooksDoc map[string]any
	if err := json.Unmarshal(hooksData, &hooksDoc); err != nil {
		t.Fatalf("goose hooks.json invalid: %v", err)
	}
	pre, _ := hooksDoc["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(pre) != 1 {
		t.Fatalf("goose PreToolUse rules=%v", pre)
	}
	rule, _ := pre[0].(map[string]any)
	actions, _ := rule["hooks"].([]any)
	action, _ := actions[0].(map[string]any)
	cmd, _ := action["command"].(string)
	if !containsMarker(cmd) || strings.Contains(cmd, "goose-secret-token") {
		t.Fatal("goose hook command missing marker or leaked token")
	}
	if !strings.Contains(string(manifestData), `"aperture-policy"`) {
		t.Fatal("goose plugin manifest missing aperture-policy name")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("goose status=%+v err=%v", status, err)
	}

	holdOut, err := runGeneratedHook(t, cmd, `{"event":"PreToolUse","tool_name":"shell","tool_input":{"command":"rm -rf /"}}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("goose deny must exit 2: err=%v out=%s", err, holdOut)
	}
	if !strings.Contains(string(holdOut), "Aperture class:dangerous") {
		t.Fatalf("goose deny reason missing: %s", holdOut)
	}
	mu.Lock()
	auth, body := gotAuth, gotBody
	mu.Unlock()
	if auth != "Bearer goose-secret-token" {
		t.Fatalf("goose hook auth=%q", auth)
	}
	if body["toolName"] != "shell" || body["command"] != "rm -rf /" || body["agentId"] != "goose:default" {
		t.Fatalf("goose hook request body wrong: %+v", body)
	}
	allowOut, err := runGeneratedHook(t, cmd, `{"event":"PreToolUse","tool_name":"shell","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("goose allow must exit 0 quietly: err=%v out=%s", err, allowOut)
	}
	deadOut, deadErr := runGeneratedHook(t, buildGooseCommand("http://127.0.0.1:1", tokenFile),
		`{"event":"PreToolUse","tool_name":"shell","tool_input":{"command":"ls"}}`)
	ee, ok = deadErr.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(deadOut)), "fail closed") {
		t.Fatalf("goose unreachable endpoint must exit 2 fail-closed: err=%v out=%s", deadErr, deadOut)
	}

	if change, err = adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("goose uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatal("goose uninstall left plugin directory behind")
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("goose still reports installed after uninstall")
	}
}

func TestGooseRefusesForeignPluginFiles(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Foreign plugin.json blocks install before any hooks file is written.
	pluginA := filepath.Join(dir, "a")
	if err := os.MkdirAll(pluginA, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestA := filepath.Join(pluginA, "plugin.json")
	if err := os.WriteFile(manifestA, []byte(`{"name":"foreign"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installGooseOpt(pluginA, endpoint, tokenFile, false); err == nil {
		t.Fatal("foreign goose plugin.json must be refused")
	}
	if _, err := os.Stat(filepath.Join(pluginA, "hooks", "hooks.json")); !os.IsNotExist(err) {
		t.Fatal("goose install must not write hooks after manifest refusal")
	}
	if err := UninstallGoose(pluginA); err == nil {
		t.Fatal("foreign goose plugin.json must not be removed")
	}
	if data, _ := os.ReadFile(manifestA); !strings.Contains(string(data), "foreign") {
		t.Fatal("foreign goose plugin.json modified")
	}

	// Foreign hooks/hooks.json blocks install before plugin.json is written.
	pluginB := filepath.Join(dir, "b")
	if err := os.MkdirAll(filepath.Join(pluginB, "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	hooksB := filepath.Join(pluginB, "hooks", "hooks.json")
	if err := os.WriteFile(hooksB, []byte(`{"hooks":{"PreToolUse":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installGooseOpt(pluginB, endpoint, tokenFile, false); err == nil {
		t.Fatal("foreign goose hooks.json must be refused")
	}
	if _, err := os.Stat(filepath.Join(pluginB, "plugin.json")); !os.IsNotExist(err) {
		t.Fatal("goose install must not write plugin.json after hooks refusal")
	}
	if err := UninstallGoose(pluginB); err == nil {
		t.Fatal("foreign goose hooks.json must not be removed")
	}
	if data, _ := os.ReadFile(hooksB); !strings.Contains(string(data), "PreToolUse") {
		t.Fatal("foreign goose hooks.json modified")
	}
}
