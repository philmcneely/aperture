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

func devinPreToolCommand(t *testing.T, configPath string) string {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("devin config invalid: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks["PreToolUse"].([]any)
	for _, e := range entries {
		if !containsMarkerValue(e) {
			continue
		}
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

func TestDevinAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("devin-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "devin", "config.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{
  "model": "keep",
  "permissions": {"exec": "ask"},
  "hooks": {
    "PreToolUse": [{"matcher": "exec", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
    "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "echo post-keep"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "devin")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: configPath,
	}
	before := pathSnapshot(t, configPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("devin dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, configPath); before != after {
		t.Fatal("devin dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("devin install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("devin repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "devin-secret-token") || !containsMarker(text) {
		t.Fatalf("devin config must reference token file, not raw token: %s", text)
	}
	for _, keep := range []string{`"model": "keep"`, `"exec": "ask"`, `"echo pre-keep"`, `"echo post-keep"`} {
		if !strings.Contains(text, keep) {
			t.Fatalf("devin install lost foreign content %q: %s", keep, text)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks["PreToolUse"].([]any)
	if len(entries) != 2 {
		t.Fatalf("devin PreToolUse entries=%d want 2", len(entries))
	}
	managed := false
	for _, e := range entries {
		if !containsMarkerValue(e) {
			continue
		}
		managed = true
		group, _ := e.(map[string]any)
		if group["matcher"] != ".*" {
			t.Fatalf("devin matcher wrong: %+v", group)
		}
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("devin nested hooks wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		if h["type"] != "command" || h["timeout"] != float64(10) {
			t.Fatalf("devin hook metadata wrong: %+v", h)
		}
	}
	if !managed {
		t.Fatalf("devin managed entry missing: %s", text)
	}
	preCmd := devinPreToolCommand(t, configPath)
	if preCmd == "" || strings.Contains(preCmd, "\n") || !strings.Contains(preCmd, `marker='aperture-decision-hook'`) {
		t.Fatalf("devin PreToolUse command wrong: %q", preCmd)
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
		t.Fatal("devin command does not reference token file")
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("devin backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("devin status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("devin uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `"echo pre-keep"`) || !strings.Contains(text, `"echo post-keep"`) || !strings.Contains(text, `"model": "keep"`) || !strings.Contains(text, `"exec": "ask"`) {
		t.Fatalf("devin uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("devin still reports installed after uninstall")
	}
	if err := UninstallDevin(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing devin config uninstall should be a no-op: %v", err)
	}

	bad := filepath.Join(dir, "bad-devin.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installDevinOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed devin config must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "{broken" {
		t.Fatal("malformed devin config was modified")
	}
	if err := UninstallDevin(bad); err == nil {
		t.Fatal("malformed devin uninstall must be refused")
	}
}

func TestDevinCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	command := buildDevinCommand(unsafeEndpoint, winToken)
	if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
		strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
		t.Fatal("devin command embeds unsafe raw path or endpoint")
	}
	if strings.ContainsAny(command, "\n\r%$`") {
		t.Fatalf("devin command contains shell-unsafe metacharacters: %q", command)
	}
	source := decodeShellSafePython(t, command)
	if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
		t.Fatal("devin source does not encode token-file path")
	}
	if !strings.Contains(source, pyEncodedString(unsafeEndpoint+"/decide")) {
		t.Fatal("devin source does not encode endpoint")
	}
}

func devinBlockResponse(t *testing.T, out []byte, err error) (string, string) {
	t.Helper()
	if err != nil {
		t.Fatalf("devin hook should exit 0 with JSON decision: err=%v out=%s", err, out)
	}
	var resp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("devin hook output invalid: %s err=%v", out, err)
	}
	return resp.Decision, resp.Reason
}

func TestDevinHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("devin-secret-token\n"), 0o600); err != nil {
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
			cmd, _ := decoded["command"].(string)
			if strings.Contains(cmd, "rm -rf") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
				return
			}
			if strings.Contains(cmd, "hold-me") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "policy:hold-me"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	configPath := filepath.Join(dir, "config.json")
	if err := InstallDevin(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := devinPreToolCommand(t, configPath)
	if preCmd == "" {
		t.Fatal("devin PreToolUse command missing")
	}
	denyPayload := `{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{"command":"rm -rf /"},"session_id":"s1","prompt_id":"p1"}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	decision, reason := devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(reason, "Aperture class:dangerous") {
		t.Fatalf("devin deny wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{"command":"hold-me now"}}`)
	decision, reason = devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(reason, "Aperture policy:hold-me") || !strings.Contains(reason, "STEP_UP") {
		t.Fatalf("devin hold wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"read","tool_input":{"path":"/tmp/proj/notes.txt"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("devin allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildDevinCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	decision, reason = devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(strings.ToLower(reason), "fail closed") {
		t.Fatalf("devin outage must fail closed: decision=%q reason=%q", decision, reason)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 3 {
		t.Fatalf("expected 3 devin endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.path != "/decide" || c.auth != "Bearer devin-secret-token" {
			t.Fatalf("devin call path=%q auth=%q", c.path, c.auth)
		}
		if c.body["agentId"] != "devin:default" {
			t.Fatalf("devin request body wrong: %+v", c.body)
		}
	}
	if recorded[0].body["toolName"] != "exec" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("devin deny request body wrong: %+v", recorded[0].body)
	}
	if recorded[1].body["toolName"] != "exec" || recorded[1].body["command"] != "hold-me now" {
		t.Fatalf("devin hold request body wrong: %+v", recorded[1].body)
	}
	if recorded[2].body["toolName"] != "read" || recorded[2].body["command"] != "" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("devin read request body wrong: %+v", recorded[2].body)
	}
}
