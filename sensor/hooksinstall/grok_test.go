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

func grokHookCommand(t *testing.T, hooksPath, event string) string {
	t.Helper()
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("grok hooks file invalid: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
	for _, e := range entries {
		group, _ := e.(map[string]any)
		inner, _ := group["hooks"].([]any)
		for _, h := range inner {
			hm, _ := h.(map[string]any)
			if cmd, _ := hm["command"].(string); containsMarker(cmd) {
				return cmd
			}
		}
	}
	return ""
}

func TestGrokAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("grok-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(dir, "grok", "hooks", "aperture-policy.json")
	adapter := adapterByID(t, "grok")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath,
	}
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("grok dry-run change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatal("grok dry-run wrote hooks file")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("grok install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("grok repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "grok-secret-token") || !containsMarker(text) {
		t.Fatalf("grok hooks file must reference token file, not raw token: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		entries, _ := hooks[event].([]any)
		if len(entries) != 1 {
			t.Fatalf("grok %s entries=%d want 1", event, len(entries))
		}
		group, _ := entries[0].(map[string]any)
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("grok nested %s hooks wrong: %+v", event, group)
		}
		h, _ := inner[0].(map[string]any)
		if h["type"] != "command" || h["timeout"] != float64(10) {
			t.Fatalf("grok %s hook metadata wrong: %+v", event, h)
		}
		if event == "PreToolUse" && h["failClosed"] != true {
			t.Fatalf("grok PreToolUse must set failClosed: %+v", h)
		}
		if event == "UserPromptSubmit" && h["failClosed"] != nil {
			t.Fatalf("grok UserPromptSubmit must stay fail open on outage: %+v", h)
		}
	}
	preCmd := grokHookCommand(t, hooksPath, "PreToolUse")
	promptCmd := grokHookCommand(t, hooksPath, "UserPromptSubmit")
	for name, cmd := range map[string]string{"pre": preCmd, "prompt": promptCmd} {
		if cmd == "" || strings.Contains(cmd, "\n") || !strings.Contains(cmd, `marker='aperture-decision-hook'`) {
			t.Fatalf("grok %s command wrong: %q", name, cmd)
		}
		if !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatalf("grok %s command does not reference token file", name)
		}
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), pyEncodedString("http://127.0.0.1:8790/decide")) ||
		!strings.Contains(decodeShellSafePython(t, promptCmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("grok commands target wrong endpoints")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("grok status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("grok uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatal("grok uninstall left hooks file behind")
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("grok still reports installed after uninstall")
	}
	if err := UninstallGrok(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing grok hooks uninstall should be a no-op: %v", err)
	}

	foreign := filepath.Join(dir, "foreign.json")
	if err := os.WriteFile(foreign, []byte(`{"hooks":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installGrokOpt(foreign, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("foreign grok hooks file must be refused")
	}
	if err := UninstallGrok(foreign); err == nil {
		t.Fatal("foreign grok hooks file must not be removed")
	}
	if data, _ := os.ReadFile(foreign); string(data) != `{"hooks":{}}` {
		t.Fatal("foreign grok hooks file was modified")
	}
}

func TestGrokCommandsAreShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildGrokPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildGrokPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("grok %s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("grok %s contains shell-unsafe metacharacters: %q", name, command)
		}
		source := decodeShellSafePython(t, command)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("grok %s source does not encode token-file path", name)
		}
		wantPath := "/decide"
		if name == "prompt" {
			wantPath = "/scan-prompt"
		}
		if !strings.Contains(source, pyEncodedString(unsafeEndpoint+wantPath)) {
			t.Fatalf("grok %s source does not encode endpoint", name)
		}
	}
}

func grokDecision(t *testing.T, out []byte, err error) (string, string) {
	t.Helper()
	if err != nil {
		t.Fatalf("grok hook should exit 0 with JSON decision: err=%v out=%s", err, out)
	}
	var resp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("grok hook output invalid: %s err=%v", out, err)
	}
	return resp.Decision, resp.Reason
}

func TestGrokHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("grok-secret-token\n"), 0o600); err != nil {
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

	hooksPath := filepath.Join(dir, "aperture-policy.json")
	if err := InstallGrok(hooksPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := grokHookCommand(t, hooksPath, "PreToolUse")
	promptCmd := grokHookCommand(t, hooksPath, "UserPromptSubmit")
	if preCmd == "" || promptCmd == "" {
		t.Fatal("grok commands missing")
	}

	denyPayload := `{"hookEventName":"pre_tool_use","hook_event_name":"PreToolUse","sessionId":"s1","cwd":"/tmp","workspaceRoot":"/tmp","toolName":"run_terminal_command","toolInput":{"command":"rm -rf /"},"toolUseId":"tu1"}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	decision, reason := grokDecision(t, out, err)
	if decision != "deny" || !strings.Contains(reason, "Aperture class:dangerous") {
		t.Fatalf("grok deny wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hookEventName":"pre_tool_use","toolName":"run_terminal_command","toolInput":{"command":"ls"}}`)
	decision, reason = grokDecision(t, out, err)
	if decision != "allow" || reason != "" {
		t.Fatalf("grok allow wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hookEventName":"pre_tool_use","toolName":"read_file","toolInput":{"file_path":"/tmp/proj/notes.txt"}}`)
	decision, reason = grokDecision(t, out, err)
	if decision != "allow" || reason != "" {
		t.Fatalf("grok read allow wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, buildGrokPreToolCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	decision, reason = grokDecision(t, out, err)
	if decision != "deny" || !strings.Contains(strings.ToLower(reason), "fail closed") {
		t.Fatalf("grok pre outage must fail closed: decision=%q reason=%q", decision, reason)
	}

	const canary = "grok-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"hookEventName":"user_prompt_submit","hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	decision, reason = grokDecision(t, out, err)
	if decision != "block" || !strings.Contains(reason, "test_credential") || !strings.Contains(reason, "vault-push") || strings.Contains(reason, canary) {
		t.Fatalf("grok prompt hold wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"hookEventName":"user_prompt_submit","prompt":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("grok prompt allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildGrokPromptCommand("http://127.0.0.1:1", tokenFile), `{"hookEventName":"user_prompt_submit","prompt":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("grok prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 5 {
		t.Fatalf("expected 5 grok endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer grok-secret-token" {
			t.Fatalf("grok hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected grok hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "grok:default" ||
		recorded[0].body["toolName"] != "run_terminal_command" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("grok pre request body wrong: %+v", recorded[0])
	}
	if recorded[1].path != "/decide" || recorded[1].body["command"] != "ls" {
		t.Fatalf("grok allow request body wrong: %+v", recorded[1])
	}
	if recorded[2].path != "/decide" || recorded[2].body["toolName"] != "read_file" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("grok read request body wrong: %+v", recorded[2])
	}
	if recorded[3].path != "/scan-prompt" || recorded[3].body["prompt"] != canary {
		t.Fatalf("grok prompt request body wrong: %+v", recorded[3])
	}
	if recorded[4].path != "/scan-prompt" || recorded[4].body["prompt"] != "please refactor auth" {
		t.Fatalf("grok clean prompt request body wrong: %+v", recorded[4])
	}
}
