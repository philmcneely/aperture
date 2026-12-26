package hooksinstall

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func clearReasonixEnv(t *testing.T) {
	t.Helper()
	t.Setenv("REASONIX_HOME", "")
	t.Setenv("REASONIX_STATE_HOME", "")
	t.Setenv("APPDATA", "")
}

func reasonixDefaultSettingsPath(home string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Roaming", "reasonix", "settings.json")
	}
	return filepath.Join(home, ".reasonix", "settings.json")
}

func reasonixCommands(t *testing.T, settingsPath string) (preTool, prompt string, managedPre, managedPrompt map[string]any) {
	t.Helper()
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("reasonix settings.json invalid: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	find := func(event string) (string, map[string]any) {
		entries, _ := hooks[event].([]any)
		for _, e := range entries {
			entry, _ := e.(map[string]any)
			if entry == nil || !containsMarkerValue(entry) {
				continue
			}
			cmd, _ := entry["command"].(string)
			if cmd != "" {
				return cmd, entry
			}
		}
		return "", nil
	}
	preTool, managedPre = find("PreToolUse")
	prompt, managedPrompt = find("UserPromptSubmit")
	return preTool, prompt, managedPre, managedPrompt
}

func TestReasonixAdapterLifecycleAndRefusals(t *testing.T) {
	clearReasonixEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("reasonix-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(dir, "settings.json")
	seed := `{"model":"keep","foreign":{"x":1},"hooks":{"PreToolUse":[{"match":"bash","command":"echo pre-keep","timeout":1000}],"UserPromptSubmit":[{"command":"echo prompt-keep"}],"PostToolUse":[{"command":"echo post-keep"}]}}`
	if err := os.WriteFile(settingsPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	adapter := adapterByID(t, "reasonix")
	opts := InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: settingsPath}
	before := pathSnapshot(t, settingsPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("reasonix dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, settingsPath); before != after {
		t.Fatal("reasonix dry-run modified settings")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("reasonix install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("reasonix repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "reasonix-install-secret") || !containsMarker(text) {
		t.Fatalf("reasonix settings token/marker wrong: %s", text)
	}
	for _, needle := range []string{`"model": "keep"`, `"foreign"`, `"x": 1`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("reasonix settings lost foreign content %q: %s", needle, text)
		}
	}
	preCmd, promptCmd, managedPre, managedPrompt := reasonixCommands(t, settingsPath)
	if preCmd == "" || promptCmd == "" || managedPre == nil || managedPrompt == nil {
		t.Fatalf("managed reasonix commands missing: %s", text)
	}
	if managedPre["match"] != "*" || managedPre["timeout"] != float64(5000) || managedPre["description"] == "" {
		t.Fatalf("reasonix PreToolUse entry wrong: %+v", managedPre)
	}
	if _, nested := managedPre["hooks"]; nested {
		t.Fatalf("reasonix PreToolUse must stay flat: %+v", managedPre)
	}
	if _, matcher := managedPre["matcher"]; matcher {
		t.Fatalf("reasonix PreToolUse must not use Claude matcher field: %+v", managedPre)
	}
	if _, hasMatch := managedPrompt["match"]; hasMatch {
		t.Fatalf("reasonix UserPromptSubmit should not set match: %+v", managedPrompt)
	}
	if managedPrompt["timeout"] != float64(5000) || managedPrompt["description"] == "" {
		t.Fatalf("reasonix UserPromptSubmit entry wrong: %+v", managedPrompt)
	}
	preSource := decodeShellSafePython(t, preCmd)
	promptSource := decodeShellSafePython(t, promptCmd)
	for name, source := range map[string]string{"pre": preSource, "prompt": promptSource} {
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(tokenFile)) {
			t.Fatalf("reasonix %s hook does not reference token file: %s", name, source)
		}
		if strings.Contains(source, "reasonix-install-secret") {
			t.Fatalf("reasonix %s hook embedded raw token", name)
		}
	}
	if !strings.Contains(preSource, pyEncodedString(endpoint+"/decide")) ||
		!strings.Contains(promptSource, pyEncodedString(endpoint+"/scan-prompt")) {
		t.Fatal("reasonix hooks must encode endpoints")
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("PreToolUse entries=%d want 2: %s", len(pre), text)
	}
	promptEntries, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptEntries) != 2 {
		t.Fatalf("UserPromptSubmit entries=%d want 2: %s", len(promptEntries), text)
	}
	if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded || status.Path != settingsPath {
		t.Fatalf("reasonix status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("reasonix uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(settingsPath)
	text = string(data)
	if strings.Contains(text, marker) {
		t.Fatalf("uninstall left managed hook behind: %s", text)
	}
	for _, needle := range []string{`"model": "keep"`, `"foreign"`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("uninstall lost foreign content %q: %s", needle, text)
		}
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("reasonix still reports installed after uninstall")
	}

	t.Run("malformed and unsafe configs refused", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			seed string
		}{
			{"malformed json", `{broken`},
			{"null doc", `null`},
			{"non-object hooks", `{"hooks":[]}`},
			{"non-array event", `{"hooks":{"PreToolUse":{"bad":true}}}`},
			{"non-array prompt", `{"hooks":{"UserPromptSubmit":"bad"}}`},
		} {
			path := filepath.Join(dir, "bad-"+strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallReasonix(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			if err := UninstallReasonix(path); err == nil {
				t.Fatalf("expected uninstall refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused %s config modified: %s", tc.name, got)
			}
		}
		target := filepath.Join(dir, "target.json")
		if err := os.WriteFile(target, []byte(`{"hooks":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Logf("symlink unavailable on this platform: %v", err)
			return
		}
		if err := InstallReasonix(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked Reasonix settings must be refused")
		}
		if err := UninstallReasonix(link); err == nil {
			t.Fatal("symlinked Reasonix settings must not be uninstalled")
		}
		if got, _ := os.ReadFile(target); string(got) != `{"hooks":{}}` {
			t.Fatalf("symlink target modified: %s", got)
		}
	})

	t.Run("status missing malformed and partial", func(t *testing.T) {
		status, err := adapter.Status(dir, InstallOptions{SettingsPath: filepath.Join(dir, "missing.json"), TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("missing status wrong: %+v err=%v", status, err)
		}
		bad := filepath.Join(dir, "bad-status.json")
		if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: bad, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("malformed status wrong: %+v err=%v", status, err)
		}
		partial := filepath.Join(dir, "partial.json")
		partialDoc := map[string]any{
			"hooks": map[string]any{
				"PreToolUse": []any{map[string]any{"match": "*", "command": shellSafePython("import sys\nsys.exit(0)")}},
			},
		}
		raw, _ := json.Marshal(partialDoc)
		if err := os.WriteFile(partial, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, _ = adapter.Status(dir, InstallOptions{SettingsPath: partial, TokenFile: tokenFile})
		if status.Installed || len(status.Warnings) == 0 || !strings.Contains(strings.Join(status.Warnings, " "), "partially") {
			t.Fatalf("partial status wrong: %+v", status)
		}
	})
}

func TestReasonixGeneratedHookBehavior(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	clearReasonixEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("reasonix-script-secret\n"), 0o600); err != nil {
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
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: req})
		mu.Unlock()
		if r.URL.Path == "/scan-prompt" {
			if req["prompt"] == "clean prompt" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"}})
			}
			return
		}
		switch req["command"] {
		case "ls", "echo hi", "ls -la":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	decisionCmd := buildReasonixDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildReasonixPromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "reasonix-script-secret") || strings.Contains(promptCmd, "reasonix-script-secret") {
		t.Fatal("raw token embedded in generated Reasonix hooks")
	}
	allowOut, err := runGeneratedHook(t, decisionCmd, `{"event":"PreToolUse","toolName":"bash","toolArgs":{"command":"echo hi"}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("allow hook failed: err=%v out=%q", err, allowOut)
	}
	stringJSONOut, err := runGeneratedHook(t, decisionCmd, `{"toolName":"shell","toolArgs":"{\"command\":\"ls\"}"}`)
	if err != nil || strings.TrimSpace(string(stringJSONOut)) != "" {
		t.Fatalf("string JSON toolArgs allow failed: err=%v out=%q", err, stringJSONOut)
	}
	argvOut, err := runGeneratedHook(t, decisionCmd, `{"toolName":"bash","toolArgs":{"command":["bash","-lc","ls"]}}`)
	if err != nil || strings.TrimSpace(string(argvOut)) != "" {
		t.Fatalf("argv command allow failed: err=%v out=%q", err, argvOut)
	}
	cmdOut, err := runGeneratedHook(t, decisionCmd, `{"toolName":"ExecCommand","toolArgs":{"cmd":"ls -la"}}`)
	if err != nil || strings.TrimSpace(string(cmdOut)) != "" {
		t.Fatalf("cmd-key allow failed: err=%v out=%q", err, cmdOut)
	}
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"deny", `{"toolName":"bash","toolArgs":{"command":"rm -rf /"}}`, "Aperture class:dangerous"},
		{"hold", `{"toolName":"bash","toolArgs":{"command":"hold-me"}}`, "STEP_UP"},
		{"read", `{"toolName":"read_file","toolArgs":{"path":"/etc/shadow"}}`, "Aperture class:dangerous"},
		{"edit", `{"toolName":"edit_file","toolArgs":{"path":"/repo/a.ts"}}`, "Aperture class:dangerous"},
	} {
		out, err := runGeneratedHook(t, decisionCmd, tc.in)
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Fatalf("%s must exit 2: err=%v out=%s", tc.name, err, out)
		}
		if !strings.Contains(string(out), tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.name, tc.want, out)
		}
	}
	deadOut, deadErr := runGeneratedHook(t, buildReasonixDecisionCommand("http://127.0.0.1:1", tokenFile),
		`{"toolName":"bash","toolArgs":{"command":"ls"}}`)
	ee, ok := deadErr.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(deadOut)), "fail closed") {
		t.Fatalf("unreachable decision must exit 2 fail closed: err=%v out=%s", deadErr, deadOut)
	}

	promptHoldOut, err := runGeneratedHook(t, promptCmd, `{"event":"UserPromptSubmit","prompt":"my canary prompt"}`)
	ee, ok = err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("prompt hold must exit 2: err=%v out=%s", err, promptHoldOut)
	}
	if !strings.Contains(string(promptHoldOut), "test_credential") ||
		!strings.Contains(string(promptHoldOut), "vault-push") ||
		strings.Contains(string(promptHoldOut), "canary") {
		t.Fatalf("prompt hold stderr wrong: %s", promptHoldOut)
	}
	if out, err := runGeneratedHook(t, promptCmd, `{"prompt":"clean prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("prompt clean should stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runGeneratedHook(t, buildReasonixPromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("unreachable prompt hook must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) == 0 {
		t.Fatal("no hook calls recorded")
	}
	for _, c := range calls {
		if c.auth != "Bearer reasonix-script-secret" {
			t.Fatalf("hook did not read token file: %+v", c)
		}
		switch c.path {
		case "/decide", "/scan-prompt":
		default:
			t.Fatalf("unexpected hook path: %+v", c)
		}
	}
	var bodies []string
	for _, c := range calls {
		blob, _ := json.Marshal(c.body)
		bodies = append(bodies, c.path+" "+string(blob))
	}
	joined := strings.Join(bodies, "\n")
	for _, needle := range []string{
		`"agentId":"reasonix:default"`, `"toolName":"bash"`, `"toolName":"shell"`,
		`"toolName":"ExecCommand"`, `"command":"echo hi"`, `"command":"rm -rf /"`,
		`"command":"hold-me"`, `"command":"ls"`, `"command":"ls -la"`,
		`"toolName":"read_file"`, `"targetPath":"/etc/shadow"`,
		`"toolName":"edit_file"`, `"targetPath":"/repo/a.ts"`,
		`"prompt":"my canary prompt"`, `"prompt":"clean prompt"`,
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("hook requests missing %q: %s", needle, joined)
		}
	}
	if strings.Contains(joined, "reasonix-script-secret") {
		t.Fatal("hook sent raw token in request body")
	}
}

func TestReasonixCommandsAreShellSafeAndEncoded(t *testing.T) {
	endpoint := "http://127.0.0.1:8790"
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	for name, cmd := range map[string]string{
		"pre":    buildReasonixDecisionCommand(endpoint, winToken),
		"prompt": buildReasonixPromptCommand(endpoint, winToken),
	} {
		if strings.Contains(cmd, `C:\Users`) || strings.Contains(cmd, "O'Brien") || strings.Contains(cmd, "\n") {
			t.Fatalf("reasonix %s command embeds unsafe raw path/newline", name)
		}
		if !strings.Contains(cmd, marker) {
			t.Fatalf("reasonix %s command missing visible marker", name)
		}
		source := decodeShellSafePython(t, cmd)
		if !strings.Contains(source, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("reasonix %s command does not encode token-file path", name)
		}
	}
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	for name, cmd := range map[string]string{
		"pre":    buildReasonixDecisionCommand(unsafeEndpoint, winToken),
		"prompt": buildReasonixPromptCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(cmd, unsafeEndpoint) || strings.Contains(cmd, "a'b") {
			t.Fatalf("reasonix %s command embeds raw endpoint", name)
		}
	}
	if !strings.Contains(decodeShellSafePython(t, buildReasonixDecisionCommand(unsafeEndpoint, winToken)), pyEncodedString(unsafeEndpoint+"/decide")) ||
		!strings.Contains(decodeShellSafePython(t, buildReasonixPromptCommand(unsafeEndpoint, winToken)), pyEncodedString(unsafeEndpoint+"/scan-prompt")) {
		t.Fatal("reasonix commands must encode endpoints")
	}
}

func TestReasonixSettingsPathResolution(t *testing.T) {
	clearReasonixEnv(t)
	home := t.TempDir()
	if got := reasonixSettingsPath(home); got != reasonixDefaultSettingsPath(home) {
		t.Fatalf("default reasonix settings path=%q want %q", got, reasonixDefaultSettingsPath(home))
	}
	alt := filepath.Join(home, "custom-reasonix")
	t.Setenv("REASONIX_HOME", alt)
	if got := reasonixSettingsPath(home); got != filepath.Join(alt, "settings.json") {
		t.Fatalf("REASONIX_HOME settings path=%q", got)
	}
	t.Setenv("REASONIX_HOME", "~/tilde-reasonix")
	if got := reasonixSettingsPath(home); got != filepath.Join(home, "tilde-reasonix", "settings.json") {
		t.Fatalf("tilde REASONIX_HOME settings path=%q", got)
	}
	t.Setenv("REASONIX_HOME", "relative-reasonix")
	got := reasonixSettingsPath(home)
	if !filepath.IsAbs(got) || filepath.Base(filepath.Dir(got)) != "relative-reasonix" {
		t.Fatalf("relative REASONIX_HOME settings path not absolutized: %q", got)
	}
	// REASONIX_STATE_HOME moves session state only, never global settings.
	t.Setenv("REASONIX_HOME", alt)
	t.Setenv("REASONIX_STATE_HOME", filepath.Join(home, "state-only"))
	if got := reasonixSettingsPath(home); got != filepath.Join(alt, "settings.json") {
		t.Fatalf("REASONIX_STATE_HOME must not move settings: %q", got)
	}
}
