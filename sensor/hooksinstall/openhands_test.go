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

func openhandsHookMap(t *testing.T, hooksPath string) (map[string]any, map[string]any) {
	t.Helper()
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("openhands hooks.json invalid: %v", err)
	}
	if raw, ok := doc["hooks"]; ok {
		wrapper, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("openhands hooks wrapper malformed: %s", data)
		}
		return doc, wrapper
	}
	return doc, doc
}

func openhandsCommandFor(t *testing.T, events map[string]any, keys ...string) string {
	t.Helper()
	for _, key := range keys {
		entries, _ := events[key].([]any)
		for _, e := range entries {
			if !containsMarkerValue(e) {
				continue
			}
			group, _ := e.(map[string]any)
			hooks, _ := group["hooks"].([]any)
			for _, h := range hooks {
				hm, _ := h.(map[string]any)
				if cmd, _ := hm["command"].(string); cmd != "" && containsMarker(cmd) {
					return cmd
				}
			}
		}
	}
	return ""
}

func openhandsHookCommands(t *testing.T, hooksPath string) (pre, prompt string) {
	t.Helper()
	_, events := openhandsHookMap(t, hooksPath)
	pre = openhandsCommandFor(t, events, "pre_tool_use", "PreToolUse")
	prompt = openhandsCommandFor(t, events, "user_prompt_submit", "UserPromptSubmit")
	return pre, prompt
}

func TestOpenHandsHookRendererAndLifecycle(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("openhands-secret-token\n"), 0o600); err != nil {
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

	hooksPath := filepath.Join(dir, "openhands-hooks", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksPath, []byte(`{
  "pre_tool_use": [{"matcher": "terminal", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
  "user_prompt_submit": [{"matcher": "*", "hooks": [{"type": "command", "command": "echo prompt-keep"}]}],
  "post_tool_use": [{"matcher": "*", "hooks": [{"type": "command", "command": "echo post-keep"}]}],
  "stop": [{"matcher": "*", "hooks": [{"type": "command", "command": "echo stop-keep"}]}]
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "openhands")
	opts := InstallOptions{
		Endpoint: srv.URL, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath,
	}
	before := pathSnapshot(t, hooksPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("openhands dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, hooksPath); before != after {
		t.Fatal("openhands dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("openhands install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("openhands repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "openhands-secret-token") {
		t.Fatal("openhands config embedded raw token")
	}
	for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep", "echo stop-keep"} {
		if !strings.Contains(string(data), keep) {
			t.Fatalf("openhands install lost foreign entry %q: %s", keep, data)
		}
	}
	doc, events := openhandsHookMap(t, hooksPath)
	if _, ok := doc["hooks"]; ok {
		t.Fatalf("snake_case config must remain direct format: %s", data)
	}
	for _, key := range []string{"pre_tool_use", "user_prompt_submit"} {
		entries, _ := events[key].([]any)
		found := false
		for _, e := range entries {
			if containsMarkerValue(e) {
				found = true
			}
		}
		if !found {
			t.Fatalf("openhands %s missing managed entry: %s", key, data)
		}
	}
	preCmd, promptCmd := openhandsHookCommands(t, hooksPath)
	if preCmd == "" || promptCmd == "" {
		t.Fatalf("openhands hook commands missing pre=%q prompt=%q", preCmd, promptCmd)
	}
	if strings.Contains(preCmd, "\n") || strings.Contains(promptCmd, "\n") {
		t.Fatal("openhands hook commands must be single-line")
	}
	for _, source := range []string{decodeShellSafePython(t, preCmd), decodeShellSafePython(t, promptCmd)} {
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatal("openhands command does not reference token file")
		}
	}
	if _, err := os.Stat(hooksPath + ".aperture.bak"); err != nil {
		t.Fatalf("openhands backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("openhands status=%+v err=%v", status, err)
	}

	preHold := `{"event_type":"PreToolUse","tool_name":"terminal","tool_input":{"command":"rm -rf /"},"session_id":"s1","working_dir":"/workspace"}`
	out, err := runGeneratedHook(t, preCmd, preHold)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("openhands pre deny wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"event_type":"PreToolUse","tool_name":"terminal","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("openhands pre allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildOpenHandsPreToolCommand("http://127.0.0.1:1", tokenFile), preHold)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("openhands pre outage must fail closed: err=%v out=%s", err, out)
	}

	const canary = "openhands-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"event_type":"UserPromptSubmit","message":"`+canary+`"}`)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "test_credential") || !strings.Contains(string(out), "vault-push") {
		t.Fatalf("openhands prompt hold wrong: err=%v out=%s", err, out)
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("openhands prompt hook echoed prompt: %s", out)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"event_type":"UserPromptSubmit","message":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("openhands prompt allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildOpenHandsPromptCommand("http://127.0.0.1:1", tokenFile), `{"event_type":"UserPromptSubmit","message":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("openhands prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 4 {
		t.Fatalf("expected 4 openhands endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer openhands-secret-token" {
			t.Fatalf("openhands hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected openhands hook path %q", c.path)
		}
	}
	if recorded[0].body["toolName"] != "terminal" || recorded[0].body["command"] != "rm -rf /" || recorded[0].body["agentId"] != "openhands:default" {
		t.Fatalf("openhands pre request body wrong: %+v", recorded[0].body)
	}
	if recorded[2].body["prompt"] != canary {
		t.Fatalf("openhands prompt request body wrong: %+v", recorded[2].body)
	}

	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("openhands uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(hooksPath)
	if strings.Contains(string(data), marker) {
		t.Fatalf("openhands uninstall left marker: %s", data)
	}
	for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep", "echo stop-keep"} {
		if !strings.Contains(string(data), keep) {
			t.Fatalf("openhands uninstall removed foreign hook %q: %s", keep, data)
		}
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("openhands still reports installed after uninstall")
	}
}

func TestOpenHandsPreservesWrapperAndEventKeyStyles(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "wrapper-hooks.json")
	if err := os.WriteFile(wrapper, []byte(`{
  "hooks": {
    "PreToolUse": [{"matcher": "terminal", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo prompt-keep"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installOpenHandsOpt(wrapper, endpoint, tokenFile, false); err != nil {
		t.Fatal(err)
	}
	doc, events := openhandsHookMap(t, wrapper)
	if len(doc) != 1 {
		t.Fatalf("wrapper config gained non-wrapper top-level keys: %s", doc)
	}
	if openhandsCommandFor(t, events, "PreToolUse") == "" || openhandsCommandFor(t, events, "UserPromptSubmit") == "" {
		t.Fatalf("wrapper PascalCase hooks missing: %+v", events)
	}
	if openhandsCommandFor(t, events, "pre_tool_use") != "" || openhandsCommandFor(t, events, "user_prompt_submit") != "" {
		t.Fatalf("wrapper config must stay PascalCase: %+v", events)
	}
	if err := UninstallOpenHands(wrapper); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(wrapper)
	if strings.Contains(string(data), marker) || !strings.Contains(string(data), "echo pre-keep") || !strings.Contains(string(data), "echo prompt-keep") {
		t.Fatalf("wrapper uninstall removed wrong entries: %s", data)
	}

	// PascalCase direct config keeps PascalCase keys.
	pascal := filepath.Join(dir, "pascal-hooks.json")
	if err := os.WriteFile(pascal, []byte(`{"PreToolUse":[{"matcher":"terminal","hooks":[{"type":"command","command":"echo pre-keep"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installOpenHandsOpt(pascal, endpoint, tokenFile, false); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(pascal)
	if !strings.Contains(string(data), `"PreToolUse"`) || !strings.Contains(string(data), `"UserPromptSubmit"`) || strings.Contains(string(data), `"pre_tool_use"`) {
		t.Fatalf("pascal direct config changed key style: %s", data)
	}

	// Duplicate snake/Pascal event keys and malformed documents are refused untouched.
	for name, body := range map[string]string{
		"duplicate.json": `{"pre_tool_use":[],"PreToolUse":[]}`,
		"bad.json":       `{broken`,
		"wrapper.json":   `{"hooks":[]}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installOpenHandsOpt(path, endpoint, tokenFile, false); err == nil {
			t.Fatalf("%s must be refused", name)
		}
		if data, _ := os.ReadFile(path); string(data) != body {
			t.Fatalf("%s was modified", name)
		}
		if err := UninstallOpenHands(path); err == nil {
			t.Fatalf("%s uninstall must refuse malformed config", name)
		}
	}
}

func TestOpenHandsCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildOpenHandsPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildOpenHandsPromptCommand(unsafeEndpoint, winToken),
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
