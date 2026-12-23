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

	"go.yaml.in/yaml/v3"
)

func hermesEventCommand(t *testing.T, configPath, event string) string {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("hermes config invalid YAML: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
	for _, e := range entries {
		if !containsMarkerValue(e) {
			continue
		}
		m, _ := e.(map[string]any)
		if cmd, _ := m["command"].(string); containsMarker(cmd) {
			return cmd
		}
	}
	return ""
}

func TestHermesAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("hermes-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "hermes", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`model: keep
hooks:
  post_tool_call:
    - command: echo post-keep
  pre_tool_call:
    - command: echo pre-keep
      matcher: terminal
  pre_llm_call:
    - command: echo prompt-keep
`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "hermes")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: configPath,
	}
	before := pathSnapshot(t, configPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("hermes dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, configPath); before != after {
		t.Fatal("hermes dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("hermes install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("hermes repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "hermes-secret-token") || !containsMarker(text) {
		t.Fatalf("hermes config must reference token file, not raw token: %s", text)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["model"] != "keep" {
		t.Fatalf("hermes install lost foreign model: %s", text)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for _, event := range []string{"pre_tool_call", "pre_llm_call"} {
		entries, _ := hooks[event].([]any)
		if len(entries) != 2 {
			t.Fatalf("hermes %s entries=%d want 2", event, len(entries))
		}
		managed := false
		for _, e := range entries {
			if !containsMarkerValue(e) {
				continue
			}
			managed = true
			m, _ := e.(map[string]any)
			cmd, _ := m["command"].(string)
			if m["timeout"] != 10 || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
				t.Fatalf("hermes %s hook wrong: %+v", event, m)
			}
			if event == "pre_tool_call" && m["fail_closed"] != true {
				t.Fatalf("hermes pre_tool_call must fail closed: %+v", m)
			}
		}
		if !managed {
			t.Fatalf("hermes %s managed entry missing: %s", event, text)
		}
	}
	postEntries, _ := hooks["post_tool_call"].([]any)
	if len(postEntries) != 1 {
		t.Fatalf("hermes foreign post_tool_call lost: %s", text)
	}
	for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep"} {
		if !strings.Contains(text, keep) {
			t.Fatalf("hermes install lost foreign hook %q: %s", keep, text)
		}
	}
	preCmd := hermesEventCommand(t, configPath, "pre_tool_call")
	promptCmd := hermesEventCommand(t, configPath, "pre_llm_call")
	for name, cmd := range map[string]string{"pre": preCmd, "prompt": promptCmd} {
		if cmd == "" || strings.Contains(cmd, "\n") || !strings.Contains(cmd, `marker='aperture-decision-hook'`) {
			t.Fatalf("hermes %s command wrong: %q", name, cmd)
		}
		if !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatalf("hermes %s command does not reference token file", name)
		}
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), pyEncodedString("http://127.0.0.1:8790/decide")) ||
		!strings.Contains(decodeShellSafePython(t, promptCmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("hermes commands target wrong endpoints")
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("hermes backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("hermes status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("hermes uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `model: keep`) ||
		!strings.Contains(text, "echo pre-keep") || !strings.Contains(text, "echo prompt-keep") || !strings.Contains(text, "echo post-keep") {
		t.Fatalf("hermes uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("hermes still reports installed after uninstall")
	}
	if err := UninstallHermes(filepath.Join(dir, "missing.yaml")); err != nil {
		t.Fatalf("missing hermes config uninstall should be a no-op: %v", err)
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("model: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installHermesOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed hermes YAML must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "model: [broken\n" {
		t.Fatal("malformed hermes YAML was modified")
	}
	if err := UninstallHermes(bad); err == nil {
		t.Fatal("malformed hermes uninstall must be refused")
	}
	badHooks := filepath.Join(dir, "bad-hooks.yaml")
	if err := os.WriteFile(badHooks, []byte("hooks: [not-a-map]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installHermesOpt(badHooks, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed hermes hooks block must be refused")
	}
	if data, _ := os.ReadFile(badHooks); string(data) != "hooks: [not-a-map]\n" {
		t.Fatal("malformed hermes hooks block was modified")
	}
}

func TestHermesCommandsAreShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildHermesPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildHermesPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("hermes %s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("hermes %s contains shell-unsafe metacharacters: %q", name, command)
		}
		source := decodeShellSafePython(t, command)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("hermes %s source does not encode token-file path", name)
		}
		wantPath := "/decide"
		if name == "prompt" {
			wantPath = "/scan-prompt"
		}
		if !strings.Contains(source, pyEncodedString(unsafeEndpoint+wantPath)) {
			t.Fatalf("hermes %s source does not encode endpoint", name)
		}
	}
}

func hermesBlockResponse(t *testing.T, out []byte, err error) (string, string) {
	t.Helper()
	if err != nil {
		t.Fatalf("hermes hook should exit 0 with JSON decision: err=%v out=%s", err, out)
	}
	var resp struct {
		Action  string `json:"action"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("hermes hook output invalid: %s err=%v", out, err)
	}
	return resp.Action, resp.Message
}

func TestHermesHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("hermes-secret-token\n"), 0o600); err != nil {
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
		if r.URL.Path == "/scan-prompt" {
			if prompt, _ := decoded["prompt"].(string); prompt == "please refactor auth" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	configPath := filepath.Join(dir, "config.yaml")
	if err := InstallHermes(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := hermesEventCommand(t, configPath, "pre_tool_call")
	promptCmd := hermesEventCommand(t, configPath, "pre_llm_call")
	if preCmd == "" || promptCmd == "" {
		t.Fatal("hermes commands missing")
	}

	denyPayload := `{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"rm -rf /"},"session_id":"sess_abc123","cwd":"/tmp","profile":"default","extra":{"task_id":"t1","tool_call_id":"c1"}}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	action, msg := hermesBlockResponse(t, out, err)
	if action != "block" || !strings.Contains(msg, "Aperture class:dangerous") {
		t.Fatalf("hermes deny wrong: action=%q msg=%q", action, msg)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"ls"},"extra":{}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("hermes allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"pre_tool_call","tool_name":"read_file","tool_input":{"path":"/tmp/proj/notes.txt"},"extra":{}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("hermes read allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildHermesPreToolCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	action, msg = hermesBlockResponse(t, out, err)
	if action != "block" || !strings.Contains(strings.ToLower(msg), "fail closed") {
		t.Fatalf("hermes pre outage must fail closed: action=%q msg=%q", action, msg)
	}

	const canary = "hermes-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"pre_llm_call","tool_name":null,"tool_input":null,"extra":{"user_message":"`+canary+`"}}`)
	action, msg = hermesBlockResponse(t, out, err)
	if action != "block" || !strings.Contains(msg, "test_credential") || !strings.Contains(msg, "vault-push") || strings.Contains(msg, canary) {
		t.Fatalf("hermes prompt hold wrong: action=%q msg=%q", action, msg)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"pre_llm_call","extra":{"user_message":"please refactor auth"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("hermes prompt allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildHermesPromptCommand("http://127.0.0.1:1", tokenFile), `{"hook_event_name":"pre_llm_call","extra":{"user_message":"`+canary+`"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("hermes prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 5 {
		t.Fatalf("expected 5 hermes endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer hermes-secret-token" {
			t.Fatalf("hermes hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected hermes hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "hermes:default" ||
		recorded[0].body["toolName"] != "terminal" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("hermes deny request body wrong: %+v", recorded[0])
	}
	if recorded[1].path != "/decide" || recorded[1].body["command"] != "ls" {
		t.Fatalf("hermes allow request body wrong: %+v", recorded[1])
	}
	if recorded[2].path != "/decide" || recorded[2].body["toolName"] != "read_file" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("hermes read request body wrong: %+v", recorded[2])
	}
	if recorded[3].path != "/scan-prompt" || recorded[3].body["prompt"] != canary {
		t.Fatalf("hermes prompt request body wrong: %+v", recorded[3])
	}
	if recorded[4].path != "/scan-prompt" || recorded[4].body["prompt"] != "please refactor auth" {
		t.Fatalf("hermes clean prompt request body wrong: %+v", recorded[4])
	}
}
