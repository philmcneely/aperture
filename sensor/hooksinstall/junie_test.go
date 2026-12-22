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

func junieEventCommand(t *testing.T, configPath, event string) string {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("junie config invalid: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	entries, _ := hooks[event].([]any)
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

func TestJunieAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("junie-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "junie", "config.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{
  "model": "keep",
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo prompt-keep"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "echo post-keep"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "junie")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: configPath,
	}
	before := pathSnapshot(t, configPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("junie dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, configPath); before != after {
		t.Fatal("junie dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("junie install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("junie repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "junie-secret-token") || !containsMarker(text) {
		t.Fatalf("junie config must reference token file, not raw token: %s", text)
	}
	for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
		if !strings.Contains(text, keep) {
			t.Fatalf("junie install lost foreign content %q: %s", keep, text)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
		entries, _ := hooks[event].([]any)
		if len(entries) != 2 {
			t.Fatalf("junie %s entries=%d want 2", event, len(entries))
		}
		for _, e := range entries {
			if !containsMarkerValue(e) {
				continue
			}
			group, _ := e.(map[string]any)
			if _, ok := group["matcher"]; ok && event == "UserPromptSubmit" {
				t.Fatalf("junie UserPromptSubmit must not set matcher: %+v", group)
			}
			inner, _ := group["hooks"].([]any)
			if len(inner) != 1 {
				t.Fatalf("junie nested hooks wrong: %+v", group)
			}
			h, _ := inner[0].(map[string]any)
			if h["type"] != "command" || h["timeout"] != float64(10) || h["strictJsonOutput"] != true {
				t.Fatalf("junie hook metadata wrong: %+v", h)
			}
			if event == "PreToolUse" && h["blockOnError"] != true {
				t.Fatalf("junie PreToolUse must fail closed: %+v", h)
			}
		}
	}
	preCmd := junieEventCommand(t, configPath, "PreToolUse")
	promptCmd := junieEventCommand(t, configPath, "UserPromptSubmit")
	for name, cmd := range map[string]string{"pre": preCmd, "prompt": promptCmd} {
		if cmd == "" || strings.Contains(cmd, "\n") || !strings.Contains(cmd, `marker='aperture-decision-hook'`) {
			t.Fatalf("junie %s command wrong: %q", name, cmd)
		}
		if !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatalf("junie %s command does not reference token file", name)
		}
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), pyEncodedString("http://127.0.0.1:8790/decide")) ||
		!strings.Contains(decodeShellSafePython(t, promptCmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("junie commands target wrong endpoints")
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("junie backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("junie status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("junie uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `"echo pre-keep"`) || !strings.Contains(text, `"echo prompt-keep"`) || !strings.Contains(text, `"echo post-keep"`) || !strings.Contains(text, `"model": "keep"`) {
		t.Fatalf("junie uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("junie still reports installed after uninstall")
	}
	if err := UninstallJunie(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing junie config uninstall should be a no-op: %v", err)
	}

	bad := filepath.Join(dir, "bad-junie.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installJunieOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed junie config must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "{broken" {
		t.Fatal("malformed junie config was modified")
	}
	if err := UninstallJunie(bad); err == nil {
		t.Fatal("malformed junie uninstall must be refused")
	}
}

func TestJunieCommandsAreShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildJuniePreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildJuniePromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("junie %s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("junie %s contains shell-unsafe metacharacters: %q", name, command)
		}
		source := decodeShellSafePython(t, command)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("junie %s source does not encode token-file path", name)
		}
		wantPath := "/decide"
		if name == "prompt" {
			wantPath = "/scan-prompt"
		}
		if !strings.Contains(source, pyEncodedString(unsafeEndpoint+wantPath)) {
			t.Fatalf("junie %s source does not encode endpoint", name)
		}
	}
}

func TestJunieHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("junie-secret-token\n"), 0o600); err != nil {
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

	configPath := filepath.Join(dir, "config.json")
	if err := InstallJunie(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd := junieEventCommand(t, configPath, "PreToolUse")
	promptCmd := junieEventCommand(t, configPath, "UserPromptSubmit")
	if preCmd == "" || promptCmd == "" {
		t.Fatal("junie commands missing")
	}

	denyPayload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	decision, reason := devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(reason, "Aperture class:dangerous") {
		t.Fatalf("junie deny wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("junie allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/tmp/proj/notes.txt"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("junie read allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildJuniePreToolCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	decision, reason = devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(strings.ToLower(reason), "fail closed") {
		t.Fatalf("junie pre outage must fail closed: decision=%q reason=%q", decision, reason)
	}

	const canary = "junie-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	decision, reason = devinBlockResponse(t, out, err)
	if decision != "block" || !strings.Contains(reason, "test_credential") || !strings.Contains(reason, "vault-push") || strings.Contains(reason, canary) {
		t.Fatalf("junie prompt hold wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("junie prompt allow wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildJuniePromptCommand("http://127.0.0.1:1", tokenFile), `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("junie prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 5 {
		t.Fatalf("expected 5 junie endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer junie-secret-token" {
			t.Fatalf("junie hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected junie hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "junie:default" ||
		recorded[0].body["toolName"] != "Bash" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("junie pre request body wrong: %+v", recorded[0])
	}
	if recorded[1].path != "/decide" || recorded[1].body["command"] != "ls" {
		t.Fatalf("junie allow request body wrong: %+v", recorded[1])
	}
	if recorded[2].path != "/decide" || recorded[2].body["toolName"] != "Read" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("junie read request body wrong: %+v", recorded[2])
	}
	if recorded[3].path != "/scan-prompt" || recorded[3].body["prompt"] != canary {
		t.Fatalf("junie prompt request body wrong: %+v", recorded[3])
	}
	if recorded[4].path != "/scan-prompt" || recorded[4].body["prompt"] != "please refactor auth" {
		t.Fatalf("junie clean prompt request body wrong: %+v", recorded[4])
	}
}
