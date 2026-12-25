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

func clearTraeEnv(t *testing.T) {
	t.Helper()
	t.Setenv("TRAE_HOME", "")
	t.Setenv("TRAECLI_HOME", "")
}

func TestTraeInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearTraeEnv(t)
	dir := t.TempDir()
	hooksPath := filepath.Join(dir, ".trae", "cli", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{"foreign":"keep","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}]}}`
	if err := os.WriteFile(hooksPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("trae-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallTrae(hooksPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "trae-install-secret") || !strings.Contains(text, `"foreign": "keep"`) ||
		!strings.Contains(text, "echo pre-keep") || !strings.Contains(text, "echo post-keep") {
		t.Fatalf("trae config token/foreign handling wrong: %s", text)
	}
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if !strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) || !strings.Contains(text, encodedPrompt) {
		t.Fatalf("trae hooks missing encoded endpoint/token file: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("trae PreToolUse entries=%d want 2: %s", len(pre), text)
	}
	managed := false
	for _, entry := range pre {
		if !containsMarkerValue(entry) {
			continue
		}
		managed = true
		group, _ := entry.(map[string]any)
		if group["matcher"] != "*" {
			t.Fatalf("trae PreToolUse matcher wrong: %+v", group)
		}
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("trae PreToolUse inner hooks wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		if h["type"] != "command" || h["timeout"] != float64(10) || h["onFailure"] != "block" ||
			!strings.Contains(fmt.Sprint(h["command"]), encodedToken) {
			t.Fatalf("trae PreToolUse hook wrong: %+v", h)
		}
	}
	if !managed {
		t.Fatalf("trae managed PreToolUse missing: %s", text)
	}
	promptEntries, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptEntries) != 1 {
		t.Fatalf("trae UserPromptSubmit entries=%d want 1: %s", len(promptEntries), text)
	}
	adapter := adapterByID(t, "trae")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != hooksPath {
		t.Fatalf("trae status after install: %+v err=%v", status, err)
	}
	if err := InstallTrae(hooksPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(hooksPath)
	json.Unmarshal(data, &doc)
	hooks, _ = doc["hooks"].(map[string]any)
	pre, _ = hooks["PreToolUse"].([]any)
	promptEntries, _ = hooks["UserPromptSubmit"].([]any)
	if len(pre) != 2 || len(promptEntries) != 1 {
		t.Fatalf("reinstall duplicated trae hooks: %s", data)
	}
	if _, err := os.Stat(hooksPath + ".aperture.bak"); err != nil {
		t.Fatalf("trae backup missing: %v", err)
	}
	if err := UninstallTrae(hooksPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(hooksPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, "echo pre-keep") ||
		!strings.Contains(text, "echo post-keep") || !strings.Contains(text, `"foreign": "keep"`) {
		t.Fatalf("trae uninstall handling wrong: %s", text)
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("trae status after uninstall: %+v err=%v", status, err)
	}
}

func TestTraeRefusesMalformedConfig(t *testing.T) {
	clearTraeEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hooks.json")
	seed := `{"hooks":`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallTrae(path, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("malformed trae hooks.json must be refused")
	}
	got, _ := os.ReadFile(path)
	if string(got) != seed {
		t.Fatalf("malformed trae config was modified: %s", got)
	}
}

func TestTraeGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("trae-script-secret\n"), 0o600); err != nil {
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
		if r.URL.Path == "/decide" {
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			switch req["command"] {
			case "ls":
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			case "hold-me":
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
			}
			return
		}
		if r.URL.Path == "/scan-prompt" {
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			if req["prompt"] == "please refactor auth" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"},
			})
		}
	}))
	defer srv.Close()

	decisionCmd := buildTraeDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildPromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "trae-script-secret") || strings.Contains(promptCmd, "trae-script-secret") {
		t.Fatal("raw token embedded in generated trae scripts")
	}
	denyOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	if err != nil {
		t.Fatalf("trae deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("trae deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "Aperture class:dangerous") {
		t.Fatalf("trae deny response wrong: %s", denyOut)
	}
	allowOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil {
		t.Fatalf("trae allow failed: %v out=%s", err, allowOut)
	}
	var allowResp map[string]any
	if err := json.Unmarshal(allowOut, &allowResp); err != nil {
		t.Fatalf("trae allow output invalid: %q err=%v", allowOut, err)
	}
	holdOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"hold-me"}}`)
	if err != nil {
		t.Fatalf("trae hold failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	json.Unmarshal(holdOut, &holdResp)
	holdHSO, _ := holdResp["hookSpecificOutput"].(map[string]any)
	if holdHSO["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(holdHSO["permissionDecisionReason"]), "STEP_UP") {
		t.Fatalf("trae hold response wrong: %s", holdOut)
	}
	deadOut, err := runGeneratedHook(t, buildTraeDecisionCommand("http://127.0.0.1:1", tokenFile),
		`{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(deadOut)), "fail closed") {
		t.Fatalf("trae unreachable must exit 2 fail closed: err=%v out=%s", err, deadOut)
	}
	if out, err := runGeneratedHook(t, decisionCmd,
		`{"tool_name":"Read","tool_input":{"file_path":"/etc/shadow"}}`); err != nil {
		t.Fatalf("trae read deny failed: %v out=%s", err, out)
	}

	promptHoldOut, err := runGeneratedHook(t, promptCmd, `{"prompt":"my canary prompt"}`)
	if err != nil {
		t.Fatalf("trae prompt hold script failed: %v out=%s", err, promptHoldOut)
	}
	var promptResp map[string]any
	if err := json.Unmarshal(promptHoldOut, &promptResp); err != nil || promptResp["decision"] != "block" ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "test_credential") ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "vault-push") ||
		strings.Contains(string(promptHoldOut), "canary") {
		t.Fatalf("trae prompt hold response wrong: %s err=%v", promptHoldOut, err)
	}
	if out, err := runGeneratedHook(t, promptCmd, `{"prompt":"please refactor auth"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("trae prompt allow must stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runGeneratedHook(t, buildPromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("trae prompt outage must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer trae-script-secret" {
			t.Fatalf("trae hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	for _, needle := range []string{
		`"agentId": "trae:default"`, `"toolName": "Bash"`, `"command": "rm -rf /"`,
		`"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(bodies, needle) {
			t.Fatalf("trae hook request missing %q: %s", needle, bodies)
		}
	}
}

func TestTraeConfigPathResolution(t *testing.T) {
	clearTraeEnv(t)
	home := t.TempDir()
	wantDefault := filepath.Join(home, ".trae", "cli", "hooks.json")
	if got := traeCLIConfigFile(home); got != wantDefault {
		t.Fatalf("default trae hooks path=%q want %q", got, wantDefault)
	}
	traeHome := filepath.Join(home, "custom-trae")
	t.Setenv("TRAE_HOME", traeHome)
	wantHome := filepath.Join(traeHome, "cli", "hooks.json")
	if got := traeCLIConfigFile(home); got != wantHome {
		t.Fatalf("TRAE_HOME trae hooks path=%q want %q", got, wantHome)
	}
	cliHome := filepath.Join(home, "custom-cli")
	t.Setenv("TRAECLI_HOME", cliHome)
	wantCLI := filepath.Join(cliHome, "hooks.json")
	if got := traeCLIConfigFile(home); got != wantCLI {
		t.Fatalf("TRAECLI_HOME trae hooks path=%q want %q", got, wantCLI)
	}
	t.Setenv("TRAECLI_HOME", "~/tilde-cli")
	if got := traeCLIConfigFile(home); got != filepath.Join(home, "tilde-cli", "hooks.json") {
		t.Fatalf("tilde TRAECLI_HOME trae hooks path=%q", got)
	}
}
