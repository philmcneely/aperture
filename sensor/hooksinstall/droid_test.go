package hooksinstall

import (
	"encoding/base64"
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

func decodeShellSafePython(t *testing.T, command string) string {
	t.Helper()
	const prefix = `python3 -c "marker='aperture-decision-hook';exec(__import__('base64').b64decode('`
	const suffix = `'))"`
	if !strings.HasPrefix(command, prefix) || !strings.HasSuffix(command, suffix) {
		t.Fatalf("unexpected droid command wrapper: %s", command)
	}
	payload := command[len(prefix) : len(command)-len(suffix)]
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("droid command payload is not base64: %v", err)
	}
	return string(raw)
}

func droidCommands(t *testing.T, settingsPath string) (preTool, prompt string) {
	t.Helper()
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("droid hooks.json invalid: %v", err)
	}
	find := func(event string) string {
		entries, _ := doc[event].([]any)
		for _, e := range entries {
			group, _ := e.(map[string]any)
			if !containsMarkerValue(group) {
				continue
			}
			hooks, _ := group["hooks"].([]any)
			if len(hooks) == 0 {
				continue
			}
			h, _ := hooks[0].(map[string]any)
			cmd, _ := h["command"].(string)
			if cmd != "" {
				return cmd
			}
		}
		return ""
	}
	return find("PreToolUse"), find("UserPromptSubmit")
}

func TestDroidHookRendererAndLifecycle(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("droid-secret-token\n"), 0o600); err != nil {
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

	settings := filepath.Join(dir, "hooks.json")
	if err := os.WriteFile(settings, []byte(`{
  "hooksDisabled": false,
  "Stop": [{"hooks": [{"type": "command", "command": "echo stop-keep"}]}],
  "PreToolUse": [{"matcher": "Read", "hooks": [{"type": "command", "command": "echo pre-keep"}]}],
  "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo prompt-keep"}]}]
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "droid")
	opts := InstallOptions{
		Endpoint: srv.URL, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: settings,
	}
	before := pathSnapshot(t, settings)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("droid dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, settings); before != after {
		t.Fatal("droid dry-run wrote config")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("droid install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("droid repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "droid-secret-token") {
		t.Fatal("droid config embedded raw token")
	}
	for _, keep := range []string{`"hooksDisabled": false`, "echo stop-keep", "echo pre-keep", "echo prompt-keep"} {
		if !strings.Contains(string(data), keep) {
			t.Fatalf("droid install lost foreign data %q: %s", keep, data)
		}
	}
	if !strings.Contains(string(data), `"onFailure": "block"`) {
		t.Fatalf("droid PreToolUse must set onFailure:block: %s", data)
	}
	preCmd, promptCmd := droidCommands(t, settings)
	if preCmd == "" || promptCmd == "" {
		t.Fatalf("droid hook commands missing pre=%q prompt=%q", preCmd, promptCmd)
	}
	if strings.Contains(preCmd, "\n") || strings.Contains(promptCmd, "\n") {
		t.Fatal("droid hook commands must be single-line for cmd.exe compatibility")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("droid status=%+v err=%v", status, err)
	}

	// PreToolUse: deny exits 2 with reason; allow exits 0 silently; outage fails closed.
	preHold := `{"hook_event_name":"PreToolUse","tool_name":"Execute","tool_input":{"command":"rm -rf /"}}`
	out, err := runGeneratedHook(t, preCmd, preHold)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("droid pre deny wrong: err=%v out=%s", err, out)
	}
	out, err = runGeneratedHook(t, preCmd, `{"hook_event_name":"PreToolUse","tool_name":"Execute","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("droid pre allow wrong: err=%v out=%s", err, out)
	}
	deadPre := buildDroidPreToolCommand("http://127.0.0.1:1", tokenFile)
	out, err = runGeneratedHook(t, deadPre, preHold)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("droid pre outage must fail closed: err=%v out=%s", err, out)
	}

	// UserPromptSubmit: blocks credential-shaped prompts without echo, allows clean,
	// and fails open on outage.
	const canary = "droid-canary-prompt-123"
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "test_credential") || !strings.Contains(string(out), "vault-push") {
		t.Fatalf("droid prompt hold wrong: err=%v out=%s", err, out)
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("droid prompt hook echoed prompt: %s", out)
	}
	out, err = runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"please refactor auth"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("droid prompt allow wrong: err=%v out=%s", err, out)
	}
	deadPrompt := buildDroidPromptCommand("http://127.0.0.1:1", tokenFile)
	out, err = runGeneratedHook(t, deadPrompt, `{"hook_event_name":"UserPromptSubmit","prompt":"`+canary+`"}`)
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("droid prompt outage must fail open: err=%v out=%s", err, out)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 4 {
		t.Fatalf("expected 4 droid endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer droid-secret-token" {
			t.Fatalf("droid hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected droid hook path %q", c.path)
		}
	}
	if recorded[0].body["toolName"] != "Execute" || recorded[0].body["command"] != "rm -rf /" || recorded[0].body["agentId"] != "droid:default" {
		t.Fatalf("droid pre request body wrong: %+v", recorded[0].body)
	}
	if _, ok := recorded[3].body["prompt"]; !ok {
		t.Fatalf("droid prompt request body missing prompt: %+v", recorded[3].body)
	}

	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("droid uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(settings)
	if strings.Contains(string(data), marker) || !strings.Contains(string(data), "echo pre-keep") || !strings.Contains(string(data), "echo prompt-keep") || !strings.Contains(string(data), `"hooksDisabled": false`) {
		t.Fatalf("droid uninstall removed wrong entries: %s", data)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("droid still reports installed after uninstall")
	}

	// Malformed config is refused untouched.
	bad := filepath.Join(dir, "bad-hooks.json")
	if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	badOpts := opts
	badOpts.SettingsPath = bad
	if _, err := adapter.Install(dir, badOpts); err == nil {
		t.Fatal("malformed droid config must be refused")
	}
	if data, _ := os.ReadFile(bad); string(data) != "{broken" {
		t.Fatal("malformed droid config was modified")
	}
}

func TestDroidCommandIsShellSafeAndEncoded(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, command := range map[string]string{
		"pre":    buildDroidPreToolCommand(unsafeEndpoint, winToken),
		"prompt": buildDroidPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") ||
			strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") {
			t.Fatalf("%s embeds unsafe raw path or endpoint", name)
		}
		if strings.ContainsAny(command, "\n\r%$`") {
			t.Fatalf("%s contains shell-unsafe metacharacters for cmd.exe: %q", name, command)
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
