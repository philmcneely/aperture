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

func antigravityCommands(t *testing.T, hooksPath string) (pre, prompt string) {
	t.Helper()
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("antigravity hooks file invalid: %v", err)
	}
	group, _ := doc["aperture-policy"].(map[string]any)
	preEntries, _ := group["PreToolUse"].([]any)
	for _, e := range preEntries {
		matcherGroup, _ := e.(map[string]any)
		inner, _ := matcherGroup["hooks"].([]any)
		for _, h := range inner {
			hm, _ := h.(map[string]any)
			if cmd, _ := hm["command"].(string); containsMarker(cmd) {
				pre = cmd
			}
		}
	}
	invEntries, _ := group["PreInvocation"].([]any)
	for _, e := range invEntries {
		hm, _ := e.(map[string]any)
		if cmd, _ := hm["command"].(string); containsMarker(cmd) {
			prompt = cmd
		}
	}
	return pre, prompt
}

func TestAntigravityAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("antigravity-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(dir, "gemini", "config", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksPath, []byte(`{
  "foreign": {
    "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "echo keep"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "antigravity")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath,
	}
	before := pathSnapshot(t, hooksPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("antigravity dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, hooksPath); before != after {
		t.Fatal("antigravity dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("antigravity install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("antigravity repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "antigravity-secret-token") || !containsMarker(text) {
		t.Fatalf("antigravity config must reference token file, not raw token: %s", text)
	}
	if !strings.Contains(text, `"foreign"`) || !strings.Contains(text, `"echo keep"`) {
		t.Fatalf("antigravity install lost foreign group: %s", text)
	}
	preCmd, promptCmd := antigravityCommands(t, hooksPath)
	if preCmd == "" || promptCmd == "" {
		t.Fatalf("antigravity commands missing pre=%q prompt=%q", preCmd, promptCmd)
	}
	for name, cmd := range map[string]string{"pre": preCmd, "prompt": promptCmd} {
		if strings.Contains(cmd, "\n") || !strings.Contains(cmd, `marker='aperture-decision-hook'`) {
			t.Fatalf("antigravity %s command wrapper wrong: %q", name, cmd)
		}
		if !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatalf("antigravity %s command does not reference token file", name)
		}
	}
	if !strings.Contains(decodeShellSafePython(t, preCmd), pyEncodedString("http://127.0.0.1:8790/decide")) ||
		!strings.Contains(decodeShellSafePython(t, promptCmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("antigravity commands target wrong endpoints")
	}
	if _, err := os.Stat(hooksPath + ".aperture.bak"); err != nil {
		t.Fatalf("antigravity backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed {
		t.Fatalf("antigravity status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("antigravity uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(hooksPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `"foreign"`) || !strings.Contains(text, `"echo keep"`) {
		t.Fatalf("antigravity uninstall removed wrong entries: %s", text)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("antigravity still reports installed after uninstall")
	}
	if err := UninstallAntigravity(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("missing antigravity config uninstall should be a no-op: %v", err)
	}

	foreignGroup := filepath.Join(dir, "foreign-group.json")
	if err := os.WriteFile(foreignGroup, []byte(`{"aperture-policy":{"PreToolUse":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAntigravityOpt(foreignGroup, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("foreign aperture-policy group must be refused")
	}
	if err := UninstallAntigravity(foreignGroup); err == nil {
		t.Fatal("foreign aperture-policy group must not be removed")
	}
	if data, _ := os.ReadFile(foreignGroup); string(data) != `{"aperture-policy":{"PreToolUse":[]}}` {
		t.Fatal("foreign aperture-policy group was modified")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAntigravityOpt(bad, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("malformed antigravity config must be refused")
	}
	if err := UninstallAntigravity(bad); err == nil {
		t.Fatal("malformed antigravity uninstall must be refused")
	}
}

func TestAntigravityCommandsAreShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildAntigravityPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildAntigravityPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("antigravity %s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("antigravity %s contains shell-unsafe metacharacters: %q", name, command)
		}
		source := decodeShellSafePython(t, command)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("antigravity %s source does not encode token-file path", name)
		}
		wantPath := "/decide"
		if name == "prompt" {
			wantPath = "/scan-prompt"
		}
		if !strings.Contains(source, pyEncodedString(unsafeEndpoint+wantPath)) {
			t.Fatalf("antigravity %s source does not encode endpoint", name)
		}
	}
}

func antigravityDecision(t *testing.T, out []byte, err error) (string, string) {
	t.Helper()
	if err != nil {
		t.Fatalf("antigravity hook should exit 0 with JSON decision: err=%v out=%s", err, out)
	}
	var resp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("antigravity hook output invalid: %s err=%v", out, err)
	}
	return resp.Decision, resp.Reason
}

func TestAntigravityHookRuntime(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("antigravity-secret-token\n"), 0o600); err != nil {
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

	hooksPath := filepath.Join(dir, "hooks.json")
	if err := InstallAntigravity(hooksPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	preCmd, promptCmd := antigravityCommands(t, hooksPath)
	if preCmd == "" || promptCmd == "" {
		t.Fatal("antigravity commands missing")
	}

	denyPayload := `{"toolCall":{"id":"toolu_01","name":"run_command","args":{"CommandLine":"rm -rf /"}},"stepIdx":0,"hookEventName":"PreToolUse","cwd":"/tmp","conversationId":"c1"}`
	out, err := runGeneratedHook(t, preCmd, denyPayload)
	decision, reason := antigravityDecision(t, out, err)
	if decision != "deny" || !strings.Contains(reason, "Aperture class:dangerous") {
		t.Fatalf("antigravity deny wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"toolCall":{"id":"toolu_02","name":"run_command","args":{"CommandLine":"ls"}},"hookEventName":"PreToolUse"}`)
	decision, reason = antigravityDecision(t, out, err)
	if decision != "allow" || reason != "" {
		t.Fatalf("antigravity allow wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"toolCall":{"id":"toolu_03","name":"read_file","args":{"Path":"/tmp/proj/notes.txt"}},"hookEventName":"PreToolUse"}`)
	decision, reason = antigravityDecision(t, out, err)
	if decision != "allow" || reason != "" {
		t.Fatalf("antigravity read allow wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, preCmd, `{"toolCall":{"id":"toolu_04","name":"run_command","args":{"CommandLine":"hold-me now"}},"hookEventName":"PreToolUse"}`)
	decision, reason = antigravityDecision(t, out, err)
	if decision != "ask" || !strings.Contains(reason, "Aperture policy:hold-me") || !strings.Contains(reason, "STEP_UP") {
		t.Fatalf("antigravity hold wrong: decision=%q reason=%q", decision, reason)
	}
	out, err = runGeneratedHook(t, buildAntigravityPreToolCommand("http://127.0.0.1:1", tokenFile), denyPayload)
	decision, reason = antigravityDecision(t, out, err)
	if decision != "deny" || !strings.Contains(strings.ToLower(reason), "fail closed") {
		t.Fatalf("antigravity outage must fail closed: decision=%q reason=%q", decision, reason)
	}

	const canary = "antigravity-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"invocationNum":0,"initialNumSteps":0,"hookEventName":"PreInvocation","lastUserInput":"`+canary+`","cwd":"/tmp","conversationId":"c1"}`)
	if err != nil {
		t.Fatalf("antigravity prompt hook failed: %v out=%s", err, out)
	}
	var promptResp struct {
		TerminationBehavior string           `json:"terminationBehavior"`
		InjectSteps         []map[string]any `json:"injectSteps"`
	}
	if err := json.Unmarshal(out, &promptResp); err != nil {
		t.Fatalf("antigravity prompt output invalid: %s err=%v", out, err)
	}
	if promptResp.TerminationBehavior != "terminate" || len(promptResp.InjectSteps) != 1 {
		t.Fatalf("antigravity prompt block wrong: %s", out)
	}
	errMsg, _ := promptResp.InjectSteps[0]["errorMessage"].(map[string]any)
	userMsg, _ := errMsg["userMessage"].(string)
	if !strings.Contains(userMsg, "test_credential") || !strings.Contains(userMsg, "vault-push") || strings.Contains(userMsg, canary) {
		t.Fatalf("antigravity prompt error message wrong: %q", userMsg)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"invocationNum":0,"hookEventName":"PreInvocation","lastUserInput":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "{}" {
		t.Fatalf("antigravity clean prompt must proceed with {}: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, buildAntigravityPromptCommand("http://127.0.0.1:1", tokenFile), `{"hookEventName":"PreInvocation","lastUserInput":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("antigravity prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 6 {
		t.Fatalf("expected 6 antigravity endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer antigravity-secret-token" {
			t.Fatalf("antigravity hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected antigravity hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "antigravity:default" ||
		recorded[0].body["toolName"] != "run_command" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("antigravity deny request body wrong: %+v", recorded[0])
	}
	if recorded[1].path != "/decide" || recorded[1].body["command"] != "ls" {
		t.Fatalf("antigravity allow request body wrong: %+v", recorded[1])
	}
	if recorded[2].path != "/decide" || recorded[2].body["toolName"] != "read_file" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("antigravity read request body wrong: %+v", recorded[2])
	}
	if recorded[3].path != "/decide" || recorded[3].body["command"] != "hold-me now" {
		t.Fatalf("antigravity hold request body wrong: %+v", recorded[3])
	}
	if recorded[4].path != "/scan-prompt" || recorded[4].body["prompt"] != canary {
		t.Fatalf("antigravity prompt request body wrong: %+v", recorded[4])
	}
	if recorded[5].path != "/scan-prompt" || recorded[5].body["prompt"] != "please refactor auth" {
		t.Fatalf("antigravity clean prompt request body wrong: %+v", recorded[5])
	}
}
