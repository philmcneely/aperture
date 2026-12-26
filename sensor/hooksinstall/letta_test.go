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

func clearLettaEnv(t *testing.T) {
	t.Helper()
	t.Setenv("LETTA_CONFIG_DIR", "")
	t.Setenv("LETTA_LOCAL_BACKEND_DIR", "")
	t.Setenv("LETTA_HOME", "")
	t.Setenv("LETTA_TRANSCRIPT_ROOT", "")
}

func TestLettaAdapterLifecycleAndRefusals(t *testing.T) {
	clearLettaEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("letta-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(dir, "settings.json")
	seed := `{"lastAgent":"keep","foreign":{"x":1},"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}],"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo prompt-keep"}]}]}}`
	if err := os.WriteFile(settingsPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	adapter := adapterByID(t, "letta")
	opts := InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: settingsPath}
	before := pathSnapshot(t, settingsPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("letta dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, settingsPath); before != after {
		t.Fatal("letta dry-run modified settings")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("letta install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("letta repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if strings.Contains(text, "letta-install-secret") || !containsMarker(text) ||
		!strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) || !strings.Contains(text, encodedPrompt) {
		t.Fatalf("letta settings token/encoding wrong: %s", text)
	}
	for _, needle := range []string{`"lastAgent": "keep"`, `"foreign"`, `"x": 1`, `"echo pre-keep"`, `"echo post-keep"`, `"echo prompt-keep"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("letta settings lost foreign content %q: %s", needle, text)
		}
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
	var managedPre map[string]any
	for _, entry := range pre {
		if containsMarkerValue(entry) {
			managedPre, _ = entry.(map[string]any)
		}
	}
	if managedPre == nil {
		t.Fatalf("managed PreToolUse missing: %s", text)
	}
	if managedPre["matcher"] != "*" {
		t.Fatalf("PreToolUse matcher=%v", managedPre["matcher"])
	}
	inner, _ := managedPre["hooks"].([]any)
	if len(inner) != 1 {
		t.Fatalf("PreToolUse inner=%+v", managedPre)
	}
	hookCfg, _ := inner[0].(map[string]any)
	if hookCfg["type"] != "command" || hookCfg["timeout"] != float64(10000) || hookCfg["quiet"] != true {
		t.Fatalf("PreToolUse hook config wrong: %+v", hookCfg)
	}
	promptEntries, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptEntries) != 2 {
		t.Fatalf("UserPromptSubmit entries=%d want 2: %s", len(promptEntries), text)
	}
	ownedPrompt := 0
	for _, entry := range promptEntries {
		if containsMarkerValue(entry) {
			ownedPrompt++
			group, _ := entry.(map[string]any)
			if _, hasMatcher := group["matcher"]; hasMatcher {
				t.Fatalf("UserPromptSubmit managed entry should not set matcher: %+v", group)
			}
		}
	}
	if ownedPrompt != 1 {
		t.Fatalf("expected one managed UserPromptSubmit entry: %s", text)
	}
	if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded || status.Path != settingsPath {
		t.Fatalf("letta status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("letta uninstall change=%+v err=%v", change, err)
	}
	data, _ = os.ReadFile(settingsPath)
	text = string(data)
	if strings.Contains(text, marker) {
		t.Fatalf("uninstall left managed hook behind: %s", text)
	}
	for _, needle := range []string{`"lastAgent": "keep"`, `"echo pre-keep"`, `"echo post-keep"`, `"echo prompt-keep"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("uninstall lost foreign content %q: %s", needle, text)
		}
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("letta still reports installed after uninstall")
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
			if err := InstallLetta(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			if err := UninstallLetta(path); err == nil {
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
			t.Fatal(err)
		}
		if err := InstallLetta(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked Letta settings must be refused")
		}
		if err := UninstallLetta(link); err == nil {
			t.Fatal("symlinked Letta settings must not be uninstalled")
		}
		if got, _ := os.ReadFile(target); string(got) != `{"hooks":{}}` {
			t.Fatalf("symlink target modified: %s", got)
		}
	})

	t.Run("status missing malformed partial and disabled", func(t *testing.T) {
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
		partialDoc := map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": "# " + marker + "\nexit 0"}}}}}}
		raw, _ := json.Marshal(partialDoc)
		if err := os.WriteFile(partial, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, _ = adapter.Status(dir, InstallOptions{SettingsPath: partial, TokenFile: tokenFile})
		if status.Installed || len(status.Warnings) == 0 || !strings.Contains(strings.Join(status.Warnings, " "), "partially") {
			t.Fatalf("partial status wrong: %+v", status)
		}
		disabled := filepath.Join(dir, "disabled.json")
		if err := InstallLetta(disabled, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		raw, _ = os.ReadFile(disabled)
		_ = json.Unmarshal(raw, &d)
		h, _ := d["hooks"].(map[string]any)
		h["disabled"] = true
		raw, _ = json.Marshal(d)
		if err := os.WriteFile(disabled, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: disabled, TokenFile: tokenFile})
		if err != nil || !status.Installed || len(status.Warnings) == 0 || !strings.Contains(strings.Join(status.Warnings, " "), "disabled") {
			t.Fatalf("disabled status wrong: %+v err=%v", status, err)
		}
	})
}

func TestLettaGeneratedHookBehavior(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	clearLettaEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("letta-script-secret\n"), 0o600); err != nil {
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

	decisionCmd := buildLettaDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildLettaPromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "letta-script-secret") || strings.Contains(promptCmd, "letta-script-secret") {
		t.Fatal("raw token embedded in generated Letta hooks")
	}
	allowOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":["bash","-lc","echo hi"]}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("allow hook failed: err=%v out=%q", err, allowOut)
	}
	stringJSONOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"shell","tool_input":"{\"command\":\"ls\"}"}`)
	if err != nil || strings.TrimSpace(string(stringJSONOut)) != "" {
		t.Fatalf("string JSON tool_input allow failed: err=%v out=%q", err, stringJSONOut)
	}
	cmdOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"ExecCommand","tool_input":{"cmd":"ls -la"}}`)
	if err != nil || strings.TrimSpace(string(cmdOut)) != "" {
		t.Fatalf("cmd-key allow failed: err=%v out=%q", err, cmdOut)
	}
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"deny", `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`, "Aperture class:dangerous"},
		{"hold", `{"tool_name":"Bash","tool_input":{"command":"hold-me"}}`, "STEP_UP"},
		{"read", `{"tool_name":"Read","tool_input":{"file_path":"/etc/shadow"}}`, "Aperture class:dangerous"},
		{"patch", `{"tool_name":"ApplyPatch","tool_input":{"input":"*** Begin Patch\n*** Update File: /repo/a.ts\n*** End Patch"}}`, "Aperture class:dangerous"},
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
	deadOut, deadErr := runGeneratedHook(t, buildLettaDecisionCommand("http://127.0.0.1:1", tokenFile),
		`{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	ee, ok := deadErr.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(deadOut)), "fail closed") {
		t.Fatalf("unreachable decision must exit 2 fail closed: err=%v out=%s", deadErr, deadOut)
	}

	promptHoldOut, err := runGeneratedHook(t, promptCmd, `{"prompt":"my canary prompt"}`)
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
	if out, err := runGeneratedHook(t, buildLettaPromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("unreachable prompt hook must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) == 0 {
		t.Fatal("no hook calls recorded")
	}
	for _, c := range calls {
		if c.auth != "Bearer letta-script-secret" {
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
		`"agentId":"letta-code:default"`, `"toolName":"Bash"`, `"toolName":"shell"`,
		`"toolName":"ExecCommand"`, `"command":"echo hi"`, `"command":"rm -rf /"`,
		`"command":"hold-me"`, `"command":"ls"`, `"command":"ls -la"`,
		`"toolName":"Read"`, `"targetPath":"/etc/shadow"`,
		`"toolName":"ApplyPatch"`, `"targetPath":"/repo/a.ts"`,
		`"prompt":"my canary prompt"`, `"prompt":"clean prompt"`,
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("hook requests missing %q: %s", needle, joined)
		}
	}
	if strings.Contains(joined, "letta-script-secret") {
		t.Fatal("hook sent raw token in request body")
	}
}

func TestLettaConfigPathResolution(t *testing.T) {
	clearLettaEnv(t)
	home := t.TempDir()
	if got := lettaSettingsPath(home); got != filepath.Join(home, ".letta", "settings.json") {
		t.Fatalf("default letta settings path=%q", got)
	}
	alt := filepath.Join(home, "custom-letta")
	t.Setenv("LETTA_CONFIG_DIR", alt)
	if got := lettaSettingsPath(home); got != filepath.Join(alt, "settings.json") {
		t.Fatalf("LETTA_CONFIG_DIR settings path=%q", got)
	}
	t.Setenv("LETTA_CONFIG_DIR", "relative-letta")
	if got := lettaSettingsPath(home); got != filepath.Join(home, ".letta", "settings.json") {
		t.Fatalf("relative LETTA_CONFIG_DIR should fall back in adapter path resolution: %q", got)
	}
}
