package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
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

func clearOpenInterpreterEnv(t *testing.T) {
	t.Helper()
	t.Setenv("INTERPRETER_HOME", "")
	t.Setenv("CODEX_HOME", "")
}

func TestOpenInterpreterInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearOpenInterpreterEnv(t)
	dir := t.TempDir()
	hooksPath := filepath.Join(dir, "openinterpreter-hooks.json")
	seed := `{"description":"keep","foreign":"keep","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}],"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo prompt-keep"}]}]}}`
	if err := os.WriteFile(hooksPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("openinterpreter-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallOpenInterpreter(hooksPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if strings.Contains(text, "openinterpreter-install-secret") || !containsMarker(text) ||
		!strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) || !strings.Contains(text, encodedPrompt) {
		t.Fatalf("open-interpreter config token/encoded handling wrong: %s", text)
	}
	for _, needle := range []string{`"description": "keep"`, `"foreign": "keep"`, `"echo pre-keep"`, `"echo post-keep"`, `"echo prompt-keep"`, `"onFailure": "block"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("open-interpreter config missing %q: %s", needle, text)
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
	managed := false
	for _, entry := range pre {
		if !containsMarkerValue(entry) {
			continue
		}
		managed = true
		group, _ := entry.(map[string]any)
		if group["matcher"] != "*" {
			t.Fatalf("PreToolUse matcher wrong: %+v", group)
		}
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("PreToolUse inner hooks wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		if h["type"] != "command" || h["timeout"] != float64(10) || h["onFailure"] != "block" {
			t.Fatalf("PreToolUse hook config wrong: %+v", h)
		}
	}
	if !managed {
		t.Fatalf("managed PreToolUse missing: %s", text)
	}
	promptEntries, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptEntries) != 2 {
		t.Fatalf("UserPromptSubmit entries=%d want 2: %s", len(promptEntries), text)
	}
	ownedPrompt := 0
	for _, entry := range promptEntries {
		if containsMarkerValue(entry) {
			ownedPrompt++
		}
	}
	if ownedPrompt != 1 {
		t.Fatalf("expected one managed UserPromptSubmit entry: %s", text)
	}
	adapter := adapterByID(t, "open-interpreter")
	status, err := adapter.Status(dir, InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath})
	if err != nil || !status.Installed || status.Path != hooksPath {
		t.Fatalf("status after install: %+v err=%v", status, err)
	}
	if changed, err := installOpenInterpreterOpt(hooksPath, endpoint, tokenFile, false); err != nil || changed {
		t.Fatalf("repeat install should be idempotent: changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(hooksPath + ".aperture.bak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if err := UninstallOpenInterpreter(hooksPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(hooksPath)
	text = string(data)
	if strings.Contains(text, marker) {
		t.Fatalf("uninstall left managed hook behind: %s", text)
	}
	if !strings.Contains(text, `"description": "keep"`) || !strings.Contains(text, `"foreign": "keep"`) ||
		!strings.Contains(text, "echo pre-keep") || !strings.Contains(text, "echo post-keep") ||
		!strings.Contains(text, "echo prompt-keep") {
		t.Fatalf("uninstall lost foreign config: %s", text)
	}
	status, err = adapter.Status(dir, InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksPath})
	if err != nil || status.Installed {
		t.Fatalf("status after uninstall: %+v err=%v", status, err)
	}
}

func TestOpenInterpreterRefusesMalformedAndSymlinkedConfig(t *testing.T) {
	clearOpenInterpreterEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	for _, tc := range []struct {
		name string
		seed string
	}{
		{"malformed json", `{broken`},
		{"null doc", `null`},
		{"non-object hooks", `{"hooks":[]}`},
		{"non-array event", `{"hooks":{"PreToolUse":{"bad":true}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallOpenInterpreter(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			if err := UninstallOpenInterpreter(path); err == nil {
				t.Fatalf("expected uninstall refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused %s config modified: %s", tc.name, got)
			}
		})
	}
	t.Run("symlinked config", func(t *testing.T) {
		target := filepath.Join(dir, "target.json")
		seed := `{"hooks":{}}`
		if err := os.WriteFile(target, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallOpenInterpreter(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked hooks.json must be refused")
		}
		if err := UninstallOpenInterpreter(link); err == nil {
			t.Fatal("symlinked hooks.json must not be removed")
		}
		got, _ := os.ReadFile(target)
		if string(got) != seed {
			t.Fatalf("symlink target modified: %s", got)
		}
	})
	t.Run("status missing and malformed", func(t *testing.T) {
		status, err := adapterByID(t, "open-interpreter").Status(dir, InstallOptions{
			SettingsPath: filepath.Join(dir, "missing.json"), TokenFile: tokenFile,
		})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("missing status wrong: %+v err=%v", status, err)
		}
		bad := filepath.Join(dir, "bad-status.json")
		if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapterByID(t, "open-interpreter").Status(dir, InstallOptions{
			SettingsPath: bad, TokenFile: tokenFile,
		})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("malformed status wrong: %+v err=%v", status, err)
		}
	})
}

func TestOpenInterpreterGeneratedHookBehavior(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	clearOpenInterpreterEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("open-interpreter-script-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	var gotBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		gotBodies = append(gotBodies, r.URL.Path+" "+string(body))
		mu.Unlock()
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if r.URL.Path == "/scan-prompt" {
			if req["prompt"] == "clean prompt" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"}})
			}
			return
		}
		switch req["command"] {
		case "ls", "echo hi":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	decisionCmd := buildOpenInterpreterDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildPromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "open-interpreter-script-secret") || strings.Contains(promptCmd, "open-interpreter-script-secret") {
		t.Fatal("raw token embedded in generated Open Interpreter hooks")
	}
	allowOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":["bash","-lc","echo hi"]}}`)
	if err != nil {
		t.Fatalf("allow hook failed: %v out=%s", err, allowOut)
	}
	var allowResp map[string]any
	if err := json.Unmarshal(allowOut, &allowResp); err != nil || len(allowResp) != 0 {
		t.Fatalf("allow should emit empty opinion JSON: %q err=%v", allowOut, err)
	}
	stringJSONOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"shell","tool_input":"{\"command\":\"ls\"}"}`)
	if err != nil {
		t.Fatalf("string JSON tool_input allow failed: %v out=%s", err, stringJSONOut)
	}
	if strings.TrimSpace(string(stringJSONOut)) != "{}" {
		t.Fatalf("string JSON tool_input allow should emit {}: %q", stringJSONOut)
	}
	cmdOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"exec_command","tool_input":{"cmd":"echo hi"}}`)
	if err != nil || strings.TrimSpace(string(cmdOut)) != "{}" {
		t.Fatalf("cmd-key allow failed: err=%v out=%q", err, cmdOut)
	}
	denyOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	if err != nil {
		t.Fatalf("deny hook failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "Aperture class:dangerous") {
		t.Fatalf("deny response wrong: %s", denyOut)
	}
	holdOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"hold-me"}}`)
	if err != nil {
		t.Fatalf("hold hook failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	_ = json.Unmarshal(holdOut, &holdResp)
	holdHSO, _ := holdResp["hookSpecificOutput"].(map[string]any)
	if holdHSO["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(holdHSO["permissionDecisionReason"]), "STEP_UP") {
		t.Fatalf("hold response wrong: %s", holdOut)
	}
	readOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Read","tool_input":{"file_path":"/etc/shadow"}}`)
	if err != nil || !strings.Contains(string(readOut), `"permissionDecision": "deny"`) {
		t.Fatalf("read deny failed: err=%v out=%s", err, readOut)
	}

	deadOut, err := runGeneratedHook(t, buildOpenInterpreterDecisionCommand("http://127.0.0.1:1", tokenFile),
		`{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(deadOut)), "fail closed") {
		t.Fatalf("unreachable decision must exit 2 fail closed: err=%v out=%s", err, deadOut)
	}
	promptDeadOut, promptDeadErr := runGeneratedHook(t, buildPromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`)
	if promptDeadErr != nil || strings.TrimSpace(string(promptDeadOut)) != "" {
		t.Fatalf("unreachable prompt hook must fail open quietly: err=%v out=%q", promptDeadErr, promptDeadOut)
	}

	promptHoldOut, err := runGeneratedHook(t, promptCmd, `{"prompt":"my canary prompt"}`)
	if err != nil {
		t.Fatalf("prompt hold failed: %v out=%s", err, promptHoldOut)
	}
	var promptResp map[string]any
	if err := json.Unmarshal(promptHoldOut, &promptResp); err != nil || promptResp["decision"] != "block" ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "test_credential") ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "vault-push") ||
		strings.Contains(string(promptHoldOut), "canary") {
		t.Fatalf("prompt hold response wrong: %s err=%v", promptHoldOut, err)
	}
	if out, err := runGeneratedHook(t, promptCmd, `{"prompt":"clean prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("prompt clean should stay quiet: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer open-interpreter-script-secret" {
			t.Fatalf("hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	for _, needle := range []string{
		`"agentId": "open-interpreter:default"`, `"toolName": "Bash"`, `"toolName": "shell"`,
		`"toolName": "exec_command"`, `"command": "rm -rf /"`, `"command": "echo hi"`,
		`"command": "ls"`, `"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(bodies, needle) {
			t.Fatalf("hook request missing %q: %s", needle, bodies)
		}
	}
	if strings.Contains(bodies, "open-interpreter-script-secret") {
		t.Fatal("hook sent raw token in request body")
	}
}

func TestOpenInterpreterConfigPathResolution(t *testing.T) {
	clearOpenInterpreterEnv(t)
	home := t.TempDir()
	if got := openInterpreterHooksPath(home); got != filepath.Join(home, ".openinterpreter", "hooks.json") {
		t.Fatalf("default Open Interpreter hooks path=%q", got)
	}
	custom := filepath.Join(home, "custom-interpreter")
	t.Setenv("INTERPRETER_HOME", custom)
	if got := openInterpreterHooksPath(home); got != filepath.Join(custom, "hooks.json") {
		t.Fatalf("INTERPRETER_HOME hooks path=%q", got)
	}
	// CODEX_HOME is deliberately ignored by Open Interpreter.
	t.Setenv("CODEX_HOME", filepath.Join(home, "codex"))
	if got := openInterpreterHooksPath(home); got != filepath.Join(custom, "hooks.json") {
		t.Fatalf("CODEX_HOME must not affect Open Interpreter path: %q", got)
	}
	t.Setenv("INTERPRETER_HOME", "~/literal-interpreter")
	if got, want := openInterpreterHooksPath(home), filepath.Join(filepath.Clean("~/literal-interpreter"), "hooks.json"); got != want {
		t.Fatalf("literal tilde INTERPRETER_HOME=%q want %q", got, want)
	}
}
