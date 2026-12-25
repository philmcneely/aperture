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

func TestQoderInstallLifecycleAndForeignPreservation(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".qoder", "settings.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{
  "model": "keep",
  "mcpServers": {"foreign": {"command": "echo"}},
  "hooks": {
    "PreToolUse": [{"matcher":"Write","hooks":[{"type":"command","command":"echo foreign-pre"}]}],
    "UserPromptSubmit": [{"matcher":"*","hooks":[{"type":"command","command":"echo foreign-prompt"}]}],
    "Stop": [{"matcher":"*","hooks":[{"type":"command","command":"echo foreign-stop"}]}]
  }
}`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("qoder-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallQoder(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["model"] != "keep" {
		t.Fatalf("foreign setting lost: %v", doc["model"])
	}
	hooks := doc["hooks"].(map[string]any)
	if len(hooks["PreToolUse"].([]any)) != 2 || len(hooks["UserPromptSubmit"].([]any)) != 2 || len(hooks["Stop"].([]any)) != 1 {
		t.Fatalf("foreign hooks lost: %+v", hooks)
	}
	if strings.Contains(string(data), "qoder-install-secret") {
		t.Fatal("raw token embedded in config")
	}
	if !configStringContains(data, pyEncodedString(endpoint+"/decide")) || !configStringContains(data, pyEncodedString(endpoint+"/scan-prompt")) {
		t.Fatalf("generated qoder hooks missing encoded endpoint: %s", data)
	}
	if !configStringContains(data, "TOKEN_FILE="+pyEncodedString(tokenFile)) {
		t.Fatalf("generated qoder hooks missing token file reference: %s", data)
	}
	if !strings.Contains(string(data), "echo foreign-pre") || !strings.Contains(string(data), "echo foreign-prompt") || !strings.Contains(string(data), "echo foreign-stop") {
		t.Fatalf("foreign hook entries lost: %s", data)
	}

	adapter := adapterByID(t, "qoder")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != configPath {
		t.Fatalf("qoder status after install: %+v err=%v", status, err)
	}
	if err := InstallQoder(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Count(string(data), marker) != 2 {
		t.Fatalf("reinstall duplicated qoder hooks: %s", data)
	}
	if err := UninstallQoder(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Contains(string(data), marker) {
		t.Fatalf("qoder hooks not removed: %s", data)
	}
	if !strings.Contains(string(data), "echo foreign-pre") || !strings.Contains(string(data), "echo foreign-stop") || !strings.Contains(string(data), `"model": "keep"`) {
		t.Fatalf("foreign config lost after uninstall: %s", data)
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("qoder status after uninstall: %+v err=%v", status, err)
	}
}

func TestQoderRefusesMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(configPath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallQoder(configPath, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("broken qoder settings must be refused")
	}
	got, _ := os.ReadFile(configPath)
	if string(got) != "{broken" {
		t.Fatalf("broken config was modified: %s", got)
	}
}

func TestQoderGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("qoder-script-secret\n"), 0o600); err != nil {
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
			if req["command"] == "ls" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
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

	decisionCmd := buildQoderDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildQoderPromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "qoder-script-secret") || strings.Contains(promptCmd, "qoder-script-secret") {
		t.Fatal("raw token embedded in generated qoder scripts")
	}

	denyOut, err := runGeneratedHook(t, decisionCmd, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	if err != nil {
		t.Fatalf("qoder deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("qoder deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(hso["permissionDecisionReason"].(string), "Aperture class:dangerous") {
		t.Fatalf("qoder deny response wrong: %s", denyOut)
	}
	allowOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("qoder allow must stay quiet: err=%v out=%q", err, allowOut)
	}
	deadOut, err := runGeneratedHook(t, buildQoderDecisionCommand("http://127.0.0.1:1", tokenFile), `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil {
		t.Fatalf("qoder unreachable script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	if err := json.Unmarshal(deadOut, &deadResp); err != nil {
		t.Fatalf("qoder unreachable output invalid: %q err=%v", deadOut, err)
	}
	deadHSO, _ := deadResp["hookSpecificOutput"].(map[string]any)
	if deadHSO["permissionDecision"] != "deny" || !strings.Contains(strings.ToLower(deadHSO["permissionDecisionReason"].(string)), "fail closed") {
		t.Fatalf("qoder unreachable response wrong: %s", deadOut)
	}

	holdOut, err := runGeneratedHook(t, promptCmd, `{"hook_event_name":"UserPromptSubmit","prompt":"my canary prompt"}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("qoder prompt hold must exit 2: err=%v out=%s", err, holdOut)
	}
	if !strings.Contains(string(holdOut), "test_credential") || !strings.Contains(string(holdOut), "vault-push") || strings.Contains(string(holdOut), "canary") {
		t.Fatalf("qoder prompt hold reason wrong: %s", holdOut)
	}
	if out, err := runGeneratedHook(t, promptCmd, `{"prompt":"please refactor auth"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("qoder prompt allow must stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runGeneratedHook(t, buildQoderPromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("qoder prompt outage must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer qoder-script-secret" {
			t.Fatalf("qoder hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	if !strings.Contains(bodies, `"command"`) || !strings.Contains(bodies, "rm -rf /") {
		t.Fatalf("qoder decide request missing command: %s", bodies)
	}
}
