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

func crushPreToolCommand(t *testing.T, configPath string) string {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("crush config invalid: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks["PreToolUse"].([]any)
	for _, e := range entries {
		m, _ := e.(map[string]any)
		cmd, _ := m["command"].(string)
		if containsMarker(cmd) {
			return cmd
		}
	}
	return ""
}

func TestCrushAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("crush-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "crush", "crush.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{
  "$schema": "https://charm.land/crush.json",
  "model": "keep",
  "hooks": {
    "PreToolUse": [{"name": "foreign-pre", "command": "echo pre-keep"}],
    "PostToolUse": [{"name": "foreign-post", "command": "echo post-keep"}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "crush")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: configPath,
	}
	before := pathSnapshot(t, configPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("crush dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, configPath); before != after {
		t.Fatal("crush dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("crush install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("crush repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "crush-secret-token") || !containsMarker(text) {
		t.Fatalf("crush config must reference token file, not raw token: %s", text)
	}
	for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo post-keep"`, `"$schema": "https://charm.land/crush.json"`} {
		if !strings.Contains(text, keep) {
			t.Fatalf("crush install lost foreign content %q: %s", keep, text)
		}
	}
	preCmd := crushPreToolCommand(t, configPath)
	if preCmd == "" {
		t.Fatal("crush PreToolUse command missing")
	}
	if strings.Contains(preCmd, "\n") || !strings.Contains(preCmd, `marker='aperture-decision-hook'`) {
		t.Fatalf("crush command wrapper wrong: %q", preCmd)
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
		t.Fatal("crush command does not reference token file")
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks["PreToolUse"].([]any)
	if len(entries) != 2 {
		t.Fatalf("crush PreToolUse entries=%d want 2", len(entries))
	}
	foundManaged := false
	for _, e := range entries {
		m, _ := e.(map[string]any)
		if cmd, _ := m["command"].(string); containsMarker(cmd) {
			foundManaged = true
			if m["name"] != "aperture-decision" || m["on_error"] != "deny" || m["timeout"] != float64(10) {
				t.Fatalf("crush managed entry wrong: %+v", m)
			}
		}
	}
	if !foundManaged {
		t.Fatalf("crush managed entry missing: %s", text)
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("crush backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("crush status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("crush uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `"echo pre-keep"`) || !strings.Contains(text, `"echo post-keep"`) || !strings.Contains(text, `"model": "keep"`) {
		t.Fatalf("crush uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("crush still reports installed after uninstall")
	}
	if err := UninstallCrush(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing crush config uninstall should be a no-op: %v", err)
	}

	bad := filepath.Join(dir, "bad-crush.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installCrushOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed crush config must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "{broken" {
		t.Fatal("malformed crush config was modified")
	}
	if err := UninstallCrush(bad); err == nil {
		t.Fatal("malformed crush uninstall must be refused")
	}
}

func TestCrushCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	command := buildCrushCommand(unsafeEndpoint, winToken)
	if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
		strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
		t.Fatal("crush command embeds unsafe raw path or endpoint")
	}
	if strings.ContainsAny(command, "\n\r%$`") {
		t.Fatalf("crush command contains shell-unsafe metacharacters: %q", command)
	}
	source := decodeShellSafePython(t, command)
	if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
		t.Fatal("crush source does not encode token-file path")
	}
	if !strings.Contains(source, pyEncodedString(unsafeEndpoint+"/decide")) {
		t.Fatal("crush source does not encode endpoint")
	}
}

func TestCrushHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("crush-secret-token\n"), 0o600); err != nil {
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

	configPath := filepath.Join(dir, "crush.json")
	if err := InstallCrush(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := crushPreToolCommand(t, configPath)
	if preCmd == "" {
		t.Fatal("crush PreToolUse command missing")
	}
	denyPayload := `{"event":"PreToolUse","hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"bash","tool_input":{"command":"rm -rf /"},"tool_use_id":"call_1"}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("crush deny wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"tool_name":"bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("crush allow must stay silent (normal permission flow), err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"tool_name":"read","tool_input":{"file_path":"/tmp/proj/notes.txt"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("crush read allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildCrushCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("crush outage must fail closed: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 3 {
		t.Fatalf("expected 3 crush endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.path != "/decide" || c.auth != "Bearer crush-secret-token" {
			t.Fatalf("crush call path=%q auth=%q", c.path, c.auth)
		}
		if c.body["agentId"] != "crush:default" {
			t.Fatalf("crush request body wrong: %+v", c.body)
		}
	}
	if recorded[0].body["toolName"] != "bash" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("crush deny request body wrong: %+v", recorded[0].body)
	}
	if recorded[1].body["toolName"] != "bash" || recorded[1].body["command"] != "ls" {
		t.Fatalf("crush allow request body wrong: %+v", recorded[1].body)
	}
	if recorded[2].body["toolName"] != "read" || recorded[2].body["command"] != "" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("crush read request body wrong: %+v", recorded[2].body)
	}
}
