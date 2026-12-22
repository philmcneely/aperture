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

func kiroCommands(t *testing.T, hooksPath string) (preTool, prompt string) {
	t.Helper()
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("kiro hooks file invalid: %v", err)
	}
	hooks, _ := doc["hooks"].([]any)
	for _, h := range hooks {
		m, _ := h.(map[string]any)
		if m == nil || !containsMarkerValue(m) {
			continue
		}
		action, _ := m["action"].(map[string]any)
		cmd, _ := action["command"].(string)
		switch m["trigger"] {
		case "PreToolUse":
			preTool = cmd
		case "UserPromptSubmit":
			prompt = cmd
		}
	}
	return preTool, prompt
}

func TestKiroHookRendererAndLifecycle(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("kiro-secret-token\n"), 0o600); err != nil {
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

	hooksPath := filepath.Join(dir, "kiro-hooks", "aperture-policy.json")
	adapter := adapterByID(t, "kiro")
	opts := InstallOptions{
		Endpoint: srv.URL, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath,
	}
	before := pathSnapshot(t, hooksPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("kiro dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, hooksPath); before != after {
		t.Fatal("kiro dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("kiro install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("kiro repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "kiro-secret-token") {
		t.Fatal("kiro config embedded raw token")
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc["version"] != "v1" {
		t.Fatalf("kiro hooks file wrong: %s err=%v", data, err)
	}
	preCmd, promptCmd := kiroCommands(t, hooksPath)
	if preCmd == "" || promptCmd == "" {
		t.Fatalf("kiro hook commands missing pre=%q prompt=%q", preCmd, promptCmd)
	}
	if strings.Contains(preCmd, "\n") || strings.Contains(promptCmd, "\n") {
		t.Fatal("kiro hook commands must be single-line")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("kiro status=%+v err=%v", status, err)
	}

	preHold := `{"hook_event_name":"PreToolUse","tool_name":"execute_bash","tool_input":{"command":"rm -rf /"}}`
	out, err := runGeneratedHook(t, preCmd, preHold)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("kiro pre deny wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"execute_bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("kiro pre allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildKiroPreToolCommand("http://127.0.0.1:1", tokenFile), preHold)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("kiro pre outage must fail closed: err=%v out=%s", err, out)
	}

	const canary = "kiro-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "test_credential") || !strings.Contains(string(out), "vault-push") {
		t.Fatalf("kiro prompt hold wrong: err=%v out=%s", err, out)
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("kiro prompt hook echoed prompt: %s", out)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("kiro prompt allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildKiroPromptCommand("http://127.0.0.1:1", tokenFile), `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("kiro prompt outage must fail open: err=%v out=%s", err, out)
	}

	// IDE Prompt Submit delivers the text via USER_PROMPT rather than stdin.
	t.Setenv("USER_PROMPT", canary)
	out, err = runGeneratedHook(t, promptCmd, `{}`)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "test_credential") || strings.Contains(string(out), canary) {
		t.Fatalf("kiro IDE USER_PROMPT hold wrong: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 5 {
		t.Fatalf("expected 5 kiro endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer kiro-secret-token" {
			t.Fatalf("kiro hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected kiro hook path %q", c.path)
		}
	}
	if recorded[0].body["toolName"] != "execute_bash" || recorded[0].body["command"] != "rm -rf /" || recorded[0].body["agentId"] != "kiro:default" {
		t.Fatalf("kiro pre request body wrong: %+v", recorded[0].body)
	}
	if recorded[2].body["prompt"] != canary {
		t.Fatalf("kiro prompt request body wrong: %+v", recorded[2].body)
	}

	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("kiro uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatal("kiro uninstall left hooks file behind")
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("kiro still reports installed after uninstall")
	}
}

func TestKiroRefusesForeignAndMalformedFiles(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "foreign.json")
	if err := os.WriteFile(foreign, []byte(`{"version":"v1","hooks":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installKiroOpt(foreign, endpoint, tokenFile, false); err == nil {
		t.Fatal("foreign kiro hooks file must be refused")
	}
	if err := UninstallKiro(foreign); err == nil {
		t.Fatal("foreign kiro hooks file must not be removed")
	}
	if data, _ := os.ReadFile(foreign); !strings.Contains(string(data), `"version"`) {
		t.Fatal("foreign kiro file modified")
	}
	malformed := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(malformed, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installKiroOpt(malformed, endpoint, tokenFile, false); err == nil {
		t.Fatal("malformed kiro hooks file must be refused")
	}
	if err := UninstallKiro(malformed); err == nil {
		t.Fatal("malformed kiro hooks file must not be removed")
	}
	if data, _ := os.ReadFile(malformed); string(data) != "{broken" {
		t.Fatal("malformed kiro hooks file modified")
	}
}

func TestKiroCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildKiroPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildKiroPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("%s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("%s contains shell-unsafe metacharacters: %q", name, command)
		}
		source := decodeShellSafePython(t, command)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("%s source does not encode token-file path", name)
		}
		wantPath := "/decide"
		if name == "prompt" {
			wantPath = "/scan-prompt"
		}
		if !strings.Contains(source, pyEncodedString(unsafeEndpoint+wantPath)) {
			t.Fatalf("%s source does not encode endpoint", name)
		}
	}
}
