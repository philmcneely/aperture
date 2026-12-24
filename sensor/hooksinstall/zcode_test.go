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

func runZCodeScript(t *testing.T, script, input string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("python3", "-c", script)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"ALL_PROXY=http://127.0.0.1:1",
		"NO_PROXY=",
		"no_proxy=",
	)
	return cmd.CombinedOutput()
}

func TestZCodeInstallLifecycleAndForeignPreservation(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".zcode", "cli", "config.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{
  "theme": "keep",
  "hooks": {
    "enabled": false,
    "timeoutMs": 12000,
    "events": {
      "PreToolUse": [{"matcher":"Write","hooks":[{"type":"command","command":"echo foreign-pre"}]}],
      "UserPromptSubmit": [{"matcher":"*","hooks":[{"type":"command","command":"echo foreign-prompt"}]}],
      "Stop": [{"matcher":"*","hooks":[{"type":"command","command":"echo foreign-stop"}]}]
    }
  }
}`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("zcode-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallZCode(configPath, endpoint, tokenFile); err != nil {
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
	if doc["theme"] != "keep" {
		t.Fatalf("foreign top-level setting lost: %v", doc["theme"])
	}
	hooks := doc["hooks"].(map[string]any)
	if hooks["enabled"] != true || hooks["timeoutMs"] != float64(12000) {
		t.Fatalf("hooks block lost settings: %+v", hooks)
	}
	events := hooks["events"].(map[string]any)
	if len(events["PreToolUse"].([]any)) != 2 || len(events["UserPromptSubmit"].([]any)) != 2 {
		t.Fatalf("foreign hooks lost: %+v", events)
	}
	if !strings.Contains(string(data), "echo foreign-pre") || !strings.Contains(string(data), "echo foreign-prompt") || !strings.Contains(string(data), "echo foreign-stop") {
		t.Fatalf("foreign hook entries lost: %s", data)
	}
	if strings.Contains(string(data), "zcode-install-secret") {
		t.Fatal("raw token embedded in config")
	}
	if !configReferencesTokenFile(data, tokenFile) || !configStringContains(data, pyEncodedString(endpoint+"/decide")) || !configStringContains(data, pyEncodedString(endpoint+"/scan-prompt")) {
		t.Fatalf("generated zcode hooks missing encoded endpoint/token file: %s", data)
	}
	// PreToolUse process hook is fail-closed; UserPromptSubmit stays fail-open.
	foundDenyOnError := false
	foundPromptNoOnError := false
	for _, item := range events["PreToolUse"].([]any) {
		if !containsMarkerValue(item) {
			continue
		}
		hook := item.(map[string]any)["hooks"].([]any)[0].(map[string]any)
		if hook["type"] == "process" && hook["command"] == "python3" && hook["onError"] == "deny" && hook["timeoutMs"] == float64(10000) {
			args, _ := hook["args"].([]any)
			if len(args) == 2 && args[0] == "-c" && strings.Contains(args[1].(string), marker) {
				foundDenyOnError = true
			}
		}
	}
	for _, item := range events["UserPromptSubmit"].([]any) {
		if !containsMarkerValue(item) {
			continue
		}
		hook := item.(map[string]any)["hooks"].([]any)[0].(map[string]any)
		args, _ := hook["args"].([]any)
		if hook["type"] == "process" && hook["command"] == "python3" && hook["onError"] == nil &&
			len(args) == 2 && args[0] == "-c" && strings.Contains(args[1].(string), marker) {
			foundPromptNoOnError = true
		}
	}
	if !foundDenyOnError || !foundPromptNoOnError {
		t.Fatalf("zcode hook entries wrong: pre=%v prompt=%v", foundDenyOnError, foundPromptNoOnError)
	}

	adapter := adapterByID(t, "zcode")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != configPath {
		t.Fatalf("zcode status after install: %+v err=%v", status, err)
	}
	// Idempotent reinstall does not duplicate entries.
	if err := InstallZCode(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Count(string(data), marker) != 2 {
		t.Fatalf("reinstall duplicated zcode hooks: %s", data)
	}

	if err := UninstallZCode(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Contains(string(data), marker) {
		t.Fatalf("zcode hooks not removed: %s", data)
	}
	if !strings.Contains(string(data), "echo foreign-pre") || !strings.Contains(string(data), "echo foreign-stop") || !strings.Contains(string(data), `"theme": "keep"`) {
		t.Fatalf("foreign config lost after uninstall: %s", data)
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("zcode status after uninstall: %+v err=%v", status, err)
	}
}

func TestZCodeRefusesMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	seed := []byte(`{"hooks":{"events":"not-an-object"}}`)
	if err := os.WriteFile(configPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallZCode(configPath, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("malformed zcode hooks.events must be refused")
	}
	got, _ := os.ReadFile(configPath)
	if string(got) != string(seed) {
		t.Fatalf("malformed config was modified: %s", got)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallZCode(broken, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("broken JSON must be refused")
	}
	got, _ = os.ReadFile(broken)
	if string(got) != "{broken" {
		t.Fatalf("broken config was modified: %s", got)
	}
}

func TestZCodeGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("zcode-script-secret\n"), 0o600); err != nil {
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

	decisionScript := buildZCodeDecisionScript(srv.URL, tokenFile)
	promptScript := buildZCodePromptScript(srv.URL, tokenFile)
	if strings.Contains(decisionScript, "zcode-script-secret") || strings.Contains(promptScript, "zcode-script-secret") {
		t.Fatal("raw token embedded in generated zcode scripts")
	}

	denyOut, err := runZCodeScript(t, decisionScript, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"},"tool_use_id":"call_z"}`)
	if err != nil {
		t.Fatalf("zcode deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("zcode deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(hso["permissionDecisionReason"].(string), "Aperture class:dangerous") {
		t.Fatalf("zcode deny response wrong: %s", denyOut)
	}

	allowOut, err := runZCodeScript(t, decisionScript, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("zcode allow must stay quiet: err=%v out=%q", err, allowOut)
	}

	deadOut, err := runZCodeScript(t, buildZCodeDecisionScript("http://127.0.0.1:1", tokenFile), `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if err != nil {
		t.Fatalf("zcode unreachable script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	if err := json.Unmarshal(deadOut, &deadResp); err != nil {
		t.Fatalf("zcode unreachable output invalid: %q err=%v", deadOut, err)
	}
	deadHSO, _ := deadResp["hookSpecificOutput"].(map[string]any)
	if deadHSO["permissionDecision"] != "deny" || !strings.Contains(strings.ToLower(deadHSO["permissionDecisionReason"].(string)), "fail closed") {
		t.Fatalf("zcode unreachable response wrong: %s", deadOut)
	}

	holdOut, err := runZCodeScript(t, promptScript, `{"hook_event_name":"UserPromptSubmit","prompt":"my canary prompt"}`)
	if err != nil {
		t.Fatalf("zcode prompt script failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	if err := json.Unmarshal(holdOut, &holdResp); err != nil {
		t.Fatalf("zcode prompt output invalid: %q err=%v", holdOut, err)
	}
	if holdResp["decision"] != "block" || !strings.Contains(holdResp["reason"].(string), "test_credential") ||
		!strings.Contains(holdResp["reason"].(string), "vault-push") || strings.Contains(string(holdOut), "canary") {
		t.Fatalf("zcode prompt hold response wrong: %s", holdOut)
	}
	if out, err := runZCodeScript(t, promptScript, `{"prompt":"please refactor auth"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("zcode prompt allow must stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runZCodeScript(t, buildZCodePromptScript("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("zcode prompt outage must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer zcode-script-secret" {
			t.Fatalf("zcode hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	if !strings.Contains(bodies, `"command"`) || !strings.Contains(bodies, "rm -rf /") {
		t.Fatalf("zcode decide request missing command: %s", bodies)
	}
}
