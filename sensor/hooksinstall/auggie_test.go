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

func auggiePreToolCommand(t *testing.T, settingsPath string) string {
	t.Helper()
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("auggie settings invalid: %v", err)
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

func TestAuggieAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("auggie-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(dir, "augment", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{
  "model": "keep",
  "hooks": {
    "PreToolUse": [{"matcher": "bash", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
    "PostToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": "echo post-keep"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "auggie")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: settingsPath,
	}
	before := pathSnapshot(t, settingsPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("auggie dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, settingsPath); before != after {
		t.Fatal("auggie dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("auggie install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("auggie repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "auggie-secret-token") || !containsMarker(text) {
		t.Fatalf("auggie config must reference token file, not raw token: %s", text)
	}
	for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo post-keep"`} {
		if !strings.Contains(text, keep) {
			t.Fatalf("auggie install lost foreign content %q: %s", keep, text)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks["PreToolUse"].([]any)
	if len(entries) != 2 {
		t.Fatalf("auggie PreToolUse entries=%d want 2", len(entries))
	}
	managed := false
	for _, e := range entries {
		if !containsMarkerValue(e) {
			continue
		}
		managed = true
		group, _ := e.(map[string]any)
		if group["matcher"] != ".*" {
			t.Fatalf("auggie matcher wrong: %+v", group)
		}
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("auggie nested hooks wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		if h["type"] != "command" || h["timeout"] != float64(10000) {
			t.Fatalf("auggie hook metadata wrong: %+v", h)
		}
	}
	if !managed {
		t.Fatalf("auggie managed entry missing: %s", text)
	}
	preCmd := auggiePreToolCommand(t, settingsPath)
	if preCmd == "" || strings.Contains(preCmd, "\n") || !strings.Contains(preCmd, `marker='aperture-decision-hook'`) {
		t.Fatalf("auggie PreToolUse command wrong: %q", preCmd)
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
		t.Fatal("auggie command does not reference token file")
	}
	if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
		t.Fatalf("auggie backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("auggie status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("auggie uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(settingsPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `"echo pre-keep"`) || !strings.Contains(text, `"echo post-keep"`) || !strings.Contains(text, `"model": "keep"`) {
		t.Fatalf("auggie uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("auggie still reports installed after uninstall")
	}
	if err := UninstallAuggie(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing auggie config uninstall should be a no-op: %v", err)
	}

	bad := filepath.Join(dir, "bad-auggie.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAuggieOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed auggie config must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "{broken" {
		t.Fatal("malformed auggie config was modified")
	}
	if err := UninstallAuggie(bad); err == nil {
		t.Fatal("malformed auggie uninstall must be refused")
	}
}

func TestAuggieCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	command := buildAuggieCommand(unsafeEndpoint, winToken)
	if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
		strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
		t.Fatal("auggie command embeds unsafe raw path or endpoint")
	}
	if strings.ContainsAny(command, "\n\r%$`") {
		t.Fatalf("auggie command contains shell-unsafe metacharacters: %q", command)
	}
	source := decodeShellSafePython(t, command)
	if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
		t.Fatal("auggie source does not encode token-file path")
	}
	if !strings.Contains(source, pyEncodedString(unsafeEndpoint+"/decide")) {
		t.Fatal("auggie source does not encode endpoint")
	}
}

func TestAuggieHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("auggie-secret-token\n"), 0o600); err != nil {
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
		http.NotFound(w, r)
	}))
	defer srv.Close()

	settingsPath := filepath.Join(dir, "settings.json")
	if err := InstallAuggie(settingsPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := auggiePreToolCommand(t, settingsPath)
	if preCmd == "" {
		t.Fatal("auggie PreToolUse command missing")
	}
	denyPayload := `{"hook_event_name":"PreToolUse","hook_type":"PreToolUse","conversation_id":"c1","workspace_roots":["/tmp"],"tool_name":"bash","tool_input":{"command":"rm -rf /"}}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("auggie deny wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("auggie allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"read","tool_input":{"path":"/tmp/proj/notes.txt"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("auggie read allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildAuggieCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("auggie outage must fail closed: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 3 {
		t.Fatalf("expected 3 auggie endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.path != "/decide" || c.auth != "Bearer auggie-secret-token" {
			t.Fatalf("auggie call path=%q auth=%q", c.path, c.auth)
		}
		if c.body["agentId"] != "auggie:default" {
			t.Fatalf("auggie request body wrong: %+v", c.body)
		}
	}
	if recorded[0].body["toolName"] != "bash" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("auggie deny request body wrong: %+v", recorded[0].body)
	}
	if recorded[1].body["toolName"] != "bash" || recorded[1].body["command"] != "ls" {
		t.Fatalf("auggie allow request body wrong: %+v", recorded[1].body)
	}
	if recorded[2].body["toolName"] != "read" || recorded[2].body["command"] != "" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("auggie read request body wrong: %+v", recorded[2].body)
	}
}
