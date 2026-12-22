package hooksinstall

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func runClineIDEHook(t *testing.T, command, input string) (bool, string) {
	t.Helper()
	out, err := runGeneratedHook(t, command, input)
	if err != nil {
		t.Fatalf("cline-ide hook should exit 0 with JSON decision: err=%v out=%s", err, out)
	}
	var resp struct {
		Cancel       bool   `json:"cancel"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("cline-ide hook output invalid: %s err=%v", out, err)
	}
	return resp.Cancel, resp.ErrorMessage
}

func TestClineIDEAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("cline-ide-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksDir := filepath.Join(dir, "Documents", "Cline", "Hooks")
	adapter := adapterByID(t, "cline-ide")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksDir,
	}
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("cline-ide dry-run change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(filepath.Join(hooksDir, "PreToolUse")); !os.IsNotExist(err) {
		t.Fatal("cline-ide dry-run wrote hook")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("cline-ide install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("cline-ide repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	for _, name := range clineIDEHookScripts {
		scriptPath := filepath.Join(hooksDir, name)
		data, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.HasPrefix(text, "#!/usr/bin/env sh\n") || !containsMarker(text) ||
			strings.Contains(text, "cline-ide-secret-token") ||
			!strings.Contains(text, pyEncodedString(tokenFile)) {
			t.Fatalf("cline-ide %s content wrong: %s", name, text)
		}
		if name == "PreToolUse" && !strings.Contains(text, pyEncodedString("http://127.0.0.1:8790/decide")) {
			t.Fatal("cline-ide PreToolUse does not call decide")
		}
		if name == "UserPromptSubmit" && !strings.Contains(text, pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
			t.Fatal("cline-ide UserPromptSubmit does not call scan-prompt")
		}
		if runtime.GOOS != "windows" {
			if fi, err := os.Stat(scriptPath); err != nil || fi.Mode().Perm()&0o100 == 0 {
				t.Fatalf("cline-ide %s must be executable: %v %v", name, fi, err)
			}
		}
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("cline-ide status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("cline-ide uninstall change=%+v err=%v", change, err)
	}
	for _, name := range clineIDEHookScripts {
		if _, err := os.Stat(filepath.Join(hooksDir, name)); !os.IsNotExist(err) {
			t.Fatalf("cline-ide uninstall left %s", name)
		}
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("cline-ide still reports installed after uninstall")
	}
}

func TestClineIDERefusesForeignHooks(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksDir := filepath.Join(dir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(hooksDir, "UserPromptSubmit")
	if err := os.WriteFile(foreign, []byte("#!/bin/sh\necho foreign\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := installClineIDEOpt(hooksDir, endpoint, tokenFile, false); err == nil {
		t.Fatal("foreign cline-ide hook must be refused")
	}
	if _, err := os.Stat(filepath.Join(hooksDir, "PreToolUse")); !os.IsNotExist(err) {
		t.Fatal("foreign cline-ide hook must not leave a partial install")
	}
	if err := UninstallClineIDE(hooksDir); err == nil {
		t.Fatal("foreign cline-ide hook must not be removed")
	}
	if data, _ := os.ReadFile(foreign); string(data) != "#!/bin/sh\necho foreign\n" {
		t.Fatal("foreign cline-ide hook was modified")
	}
}

func TestClineIDEHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("cline-ide-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type call struct {
		path string
		auth string
		body map[string]any
	}
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: decoded})
		mu.Unlock()
		if r.URL.Path == "/decide" {
			if cmd, _ := decoded["command"].(string); strings.Contains(cmd, "rm -rf") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		if prompt, _ := decoded["prompt"].(string); prompt == "please refactor auth" {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"},
		})
	}))
	defer srv.Close()

	hooksDir := filepath.Join(dir, "Documents", "Cline", "Hooks")
	if err := InstallClineIDE(hooksDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preScript, err := os.ReadFile(filepath.Join(hooksDir, "PreToolUse"))
	if err != nil {
		t.Fatal(err)
	}
	promptScript, err := os.ReadFile(filepath.Join(hooksDir, "UserPromptSubmit"))
	if err != nil {
		t.Fatal(err)
	}
	preCmd, promptCmd := string(preScript), string(promptScript)

	preDeny := `{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":{"command":"rm -rf /"}}}`
	cancel, msg := runClineIDEHook(t, preCmd, preDeny)
	if !cancel || !strings.Contains(msg, "Aperture class:dangerous") {
		t.Fatalf("cline-ide pre deny wrong: cancel=%v msg=%q", cancel, msg)
	}
	cancel, msg = runClineIDEHook(t, preCmd, `{"hookName":"PreToolUse","preToolUse":{"toolName":"execute_command","parameters":{"command":"ls"}}}`)
	if cancel || msg != "" {
		t.Fatalf("cline-ide pre allow wrong: cancel=%v msg=%q", cancel, msg)
	}
	cancel, msg = runClineIDEHook(t, buildClineScript("http://127.0.0.1:1", tokenFile), preDeny)
	if !cancel || !strings.Contains(strings.ToLower(msg), "fail closed") {
		t.Fatalf("cline-ide pre outage must fail closed: cancel=%v msg=%q", cancel, msg)
	}

	const canary = "cline-ide-canary-prompt-123"
	cancel, msg = runClineIDEHook(t, promptCmd, `{"hookName":"UserPromptSubmit","userPromptSubmit":{"prompt":"`+canary+`"}}`)
	if !cancel || !strings.Contains(msg, "test_credential") || !strings.Contains(msg, "vault-push") || strings.Contains(msg, canary) {
		t.Fatalf("cline-ide prompt hold wrong: cancel=%v msg=%q", cancel, msg)
	}
	cancel, msg = runClineIDEHook(t, promptCmd, `{"hookName":"UserPromptSubmit","userPromptSubmit":{"prompt":"please refactor auth"}}`)
	if cancel || msg != "" {
		t.Fatalf("cline-ide prompt allow wrong: cancel=%v msg=%q", cancel, msg)
	}
	cancel, msg = runClineIDEHook(t, buildClinePromptScript("http://127.0.0.1:1", tokenFile), `{"hookName":"UserPromptSubmit","userPromptSubmit":{"prompt":"`+canary+`"}}`)
	if cancel || msg != "" {
		t.Fatalf("cline-ide prompt outage must fail open: cancel=%v msg=%q", cancel, msg)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 4 {
		t.Fatalf("expected 4 cline-ide endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer cline-ide-secret-token" {
			t.Fatalf("cline-ide hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected cline-ide hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "cline:default" ||
		recorded[0].body["toolName"] != "execute_command" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("cline-ide pre request body wrong: %+v", recorded[0])
	}
	if recorded[2].path != "/scan-prompt" || recorded[2].body["prompt"] != canary {
		t.Fatalf("cline-ide prompt request body wrong: %+v", recorded[2])
	}
}
