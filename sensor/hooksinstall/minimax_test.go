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

func clearMinimaxEnv(t *testing.T) {
	t.Helper()
	t.Setenv("MINIMAX_DATA_DIR", "")
	t.Setenv("MAVIS_DATA_DIR", "")
	t.Setenv("MINIMAX_PROFILE", "")
}

func TestMinimaxInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearMinimaxEnv(t)
	home := t.TempDir()
	dataDir := filepath.Join(home, ".minimax")
	configPath := filepath.Join(dataDir, "hooks.json")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{
  "enabled": true,
  "foreign": "keep",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "name": "foreign-pre", "command": "echo pre-keep", "timeout": 5}]},
      {"matcher": "*", "hooks": [
        {"type": "command", "name": "mixed-keep", "command": "echo mixed-keep", "timeout": 5},
        {"type": "command", "name": "old-managed", "command": "echo aperture-decision-hook old", "timeout": 5}
      ]}
    ],
    "UserPromptSubmit": [
      {"hooks": [{"type": "command", "command": "echo prompt-keep", "timeout": 5}]}
    ],
    "PostToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "echo post-keep", "timeout": 5}]}
    ]
  }
}
`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("minimax-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallMinimax(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "minimax-install-secret") || !containsMarker(text) {
		t.Fatalf("MiniMax config token/marker wrong: %s", text)
	}
	for _, keep := range []string{
		"\"foreign\": \"keep\"", "echo pre-keep", "echo mixed-keep",
		"echo prompt-keep", "echo post-keep", "\"enabled\": true",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("MiniMax install lost foreign content %q: %s", keep, text)
		}
	}
	if strings.Contains(text, "echo aperture-decision-hook old") {
		t.Fatalf("MiniMax install did not replace stale managed hook: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("MiniMax config invalid JSON: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	preGroups, _ := hooks["PreToolUse"].([]any)
	if len(preGroups) != 3 {
		t.Fatalf("PreToolUse groups=%d want 3: %s", len(preGroups), text)
	}
	managedPre := false
	mixedKept := false
	for _, rawGroup := range preGroups {
		group, _ := rawGroup.(map[string]any)
		inner, _ := group["hooks"].([]any)
		for _, rawHandler := range inner {
			h, _ := rawHandler.(map[string]any)
			cmd, _ := h["command"].(string)
			if h["name"] == "mixed-keep" && strings.Contains(cmd, "echo mixed-keep") {
				mixedKept = true
			}
			if h["name"] == "aperture-policy-pre-tool" {
				managedPre = true
				scriptPath := filepath.Join(dataDir, "hooks", minimaxPreToolScript)
				if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
					!strings.HasPrefix(cmd, "python3 ") || !strings.Contains(cmd, minimaxShellArg(scriptPath)) {
					t.Fatalf("managed PreToolUse hook wrong: group=%+v handler=%+v", group, h)
				}
			}
		}
	}
	if !managedPre || !mixedKept {
		t.Fatalf("PreToolUse managed=%v mixedKept=%v: %s", managedPre, mixedKept, text)
	}
	promptGroups, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptGroups) != 2 {
		t.Fatalf("UserPromptSubmit groups=%d want 2: %s", len(promptGroups), text)
	}
	managedPrompt := false
	for _, rawGroup := range promptGroups {
		group, _ := rawGroup.(map[string]any)
		inner, _ := group["hooks"].([]any)
		for _, rawHandler := range inner {
			h, _ := rawHandler.(map[string]any)
			if h["name"] == "aperture-policy-prompt" {
				managedPrompt = true
				scriptPath := filepath.Join(dataDir, "hooks", minimaxPromptScript)
				cmd, _ := h["command"].(string)
				if _, hasMatcher := group["matcher"]; hasMatcher || h["type"] != "command" || h["timeout"] != float64(10) ||
					!strings.HasPrefix(cmd, "python3 ") || !strings.Contains(cmd, minimaxShellArg(scriptPath)) {
					t.Fatalf("managed UserPromptSubmit hook wrong: group=%+v handler=%+v", group, h)
				}
			}
		}
	}
	if !managedPrompt {
		t.Fatalf("managed UserPromptSubmit hook missing: %s", text)
	}
	for _, name := range []string{minimaxPreToolScript, minimaxPromptScript} {
		scriptPath := filepath.Join(dataDir, "hooks", name)
		script, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(script), "minimax-install-secret") || !containsMarker(string(script)) {
			t.Fatalf("MiniMax script %s token/marker wrong", name)
		}
		if name == minimaxPreToolScript && !strings.Contains(string(script), "minimax-code:default") {
			t.Fatalf("MiniMax script %s agent id missing", name)
		}
	}
	preScript, _ := os.ReadFile(filepath.Join(dataDir, "hooks", minimaxPreToolScript))
	if !strings.Contains(string(preScript), base64.StdEncoding.EncodeToString([]byte(endpoint+"/decide"))) ||
		!strings.Contains(string(preScript), base64.StdEncoding.EncodeToString([]byte(tokenFile))) {
		t.Fatalf("MiniMax pre script missing encoded endpoint/token file: %s", preScript)
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("MiniMax backup missing: %v", err)
	}
	adapter := adapterByID(t, "minimax")
	status, err := adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || !status.Installed || status.Degraded || len(status.Warnings) != 0 || status.Path != configPath {
		t.Fatalf("MiniMax status after install: %+v err=%v", status, err)
	}
	if err := InstallMinimax(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	doc = map[string]any{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ = doc["hooks"].(map[string]any)
	preGroups, _ = hooks["PreToolUse"].([]any)
	promptGroups, _ = hooks["UserPromptSubmit"].([]any)
	if len(preGroups) != 3 || len(promptGroups) != 2 {
		t.Fatalf("MiniMax repeat install duplicated entries: %s", data)
	}
	if err := UninstallMinimax(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || strings.Contains(text, "aperture-policy-pre-tool") || strings.Contains(text, "aperture-policy-prompt") {
		t.Fatalf("MiniMax uninstall left managed entries: %s", text)
	}
	for _, keep := range []string{
		"\"foreign\": \"keep\"", "echo pre-keep", "echo mixed-keep",
		"echo prompt-keep", "echo post-keep", "\"enabled\": true",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("MiniMax uninstall lost foreign content %q: %s", keep, text)
		}
	}
	for _, name := range []string{minimaxPreToolScript, minimaxPromptScript} {
		if _, err := os.Stat(filepath.Join(dataDir, "hooks", name)); !os.IsNotExist(err) {
			t.Fatalf("MiniMax uninstall left script %s", name)
		}
	}
	status, err = adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || status.Installed {
		t.Fatalf("MiniMax status after uninstall: %+v err=%v", status, err)
	}
}

func TestMinimaxInstallFreshAndDisabledScope(t *testing.T) {
	clearMinimaxEnv(t)
	home := t.TempDir()
	tokenFile := filepath.Join(home, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(home, ".minimax", "hooks.json")
	if err := InstallMinimax(configPath, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(configPath)
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["enabled"] != true {
		t.Fatalf("fresh MiniMax config must enable hook scope: %s", data)
	}
	if err := UninstallMinimax(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Contains(string(data), marker) {
		t.Fatalf("fresh MiniMax uninstall left managed content: %s", data)
	}

	// Disabled scope with no foreign handlers may be enabled safely.
	disabledEmpty := filepath.Join(home, "disabled-empty", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(disabledEmpty), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disabledEmpty, []byte(`{"enabled":false,"hooks":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallMinimax(disabledEmpty, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatalf("disabled empty scope should install: %v", err)
	}

	// Disabled scope with a foreign handler is refused unchanged.
	disabledForeign := filepath.Join(home, "disabled-foreign", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(disabledForeign), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{"enabled":false,"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo keep"}]}]}}`
	if err := os.WriteFile(disabledForeign, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallMinimax(disabledForeign, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("disabled scope with foreign hooks must be refused")
	}
	got, _ := os.ReadFile(disabledForeign)
	if string(got) != seed {
		t.Fatalf("refused disabled config was modified: %s", got)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(disabledForeign), "hooks", minimaxPreToolScript)); !os.IsNotExist(err) {
		t.Fatal("refused disabled config created a hook script")
	}
}

func TestMinimaxRefusesMalformedOrConflictingConfig(t *testing.T) {
	clearMinimaxEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	cases := []struct {
		name string
		seed string
	}{
		{"invalid json", `{"enabled":true,"hooks":`},
		{"null document", `null`},
		{"hooks array", `{"enabled":true,"hooks":[]}`},
		{"event not array", `{"enabled":true,"hooks":{"PreToolUse":{}}}`},
		{"group not object", `{"enabled":true,"hooks":{"PreToolUse":[1]}}`},
		{"group missing hooks", `{"enabled":true,"hooks":{"PreToolUse":[{"matcher":"*"}]}}`},
		{"enabled not boolean", `{"enabled":"yes","hooks":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallMinimax(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused MiniMax config modified for %s: %s", tc.name, got)
			}
		})
	}
	t.Run("foreign script", func(t *testing.T) {
		path := filepath.Join(dir, "foreign-script.json")
		seed := `{"enabled":true,"hooks":{}}`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		scriptPath := filepath.Join(dir, "hooks", minimaxPreToolScript)
		if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(scriptPath, []byte("#!/usr/bin/env python3\n# foreign script\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallMinimax(path, endpoint, tokenFile); err == nil {
			t.Fatal("foreign MiniMax hook script must be refused")
		}
		if err := UninstallMinimax(path); err == nil {
			t.Fatal("foreign MiniMax hook script must not be removed")
		}
		got, _ := os.ReadFile(scriptPath)
		if !strings.Contains(string(got), "foreign script") {
			t.Fatalf("foreign MiniMax script modified: %s", got)
		}
		cfg, _ := os.ReadFile(path)
		if string(cfg) != seed {
			t.Fatalf("foreign script refusal modified config: %s", cfg)
		}
	})
	t.Run("symlink config", func(t *testing.T) {
		target := filepath.Join(dir, "real-config.json")
		seed := `{"enabled":true,"hooks":{}}`
		if err := os.WriteFile(target, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "linked-config.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallMinimax(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked MiniMax config must be refused")
		}
		got, _ := os.ReadFile(target)
		if string(got) != seed {
			t.Fatalf("symlinked config target modified: %s", got)
		}
	})
}

func TestMinimaxGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("minimax-script-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	var gotDecideBodies []string
	var gotPromptBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		if r.URL.Path == "/scan-prompt" {
			gotPromptBodies = append(gotPromptBodies, string(body))
		} else {
			gotDecideBodies = append(gotDecideBodies, r.URL.Path+" "+string(body))
		}
		mu.Unlock()
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		switch r.URL.Path {
		case "/scan-prompt":
			prompt, _ := req["prompt"].(string)
			if strings.Contains(prompt, "SECRET") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "patterns": []string{"github_pat"}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			}
		default:
			switch req["command"] {
			case "ls":
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			case "hold-me":
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
			}
		}
	}))
	defer srv.Close()

	configPath := filepath.Join(dir, "hooks.json")
	if err := InstallMinimax(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	prePath := minimaxScriptPath(configPath, minimaxPreToolScript)
	promptPath := minimaxScriptPath(configPath, minimaxPromptScript)
	preScript, _ := os.ReadFile(prePath)
	promptScript, _ := os.ReadFile(promptPath)
	if strings.Contains(string(preScript), "minimax-script-secret") || strings.Contains(string(promptScript), "minimax-script-secret") {
		t.Fatal("raw token embedded in MiniMax script")
	}
	if !strings.Contains(string(preScript), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/decide"))) ||
		!strings.Contains(string(promptScript), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/scan-prompt"))) {
		t.Fatal("MiniMax script endpoint encoding wrong")
	}

	runScript := func(path, stdin string) ([]byte, error) {
		cmd := exec.Command("python3", path)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=http://127.0.0.1:1",
			"HTTPS_PROXY=http://127.0.0.1:1",
			"ALL_PROXY=http://127.0.0.1:1",
			"NO_PROXY=", "no_proxy=",
		)
		return cmd.CombinedOutput()
	}
	denyOut, err := runScript(prePath, `{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"bash","tool_input":{"command":"rm -rf /"},"tool_use_id":"c1"}`)
	if err != nil {
		t.Fatalf("MiniMax deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("MiniMax deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "Aperture class:dangerous") {
		t.Fatalf("MiniMax deny response wrong: %s", denyOut)
	}
	if out, err := runScript(prePath, `{"tool_name":"bash","tool_input":{"command":"ls"}}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("MiniMax allow must stay quiet: err=%v out=%q", err, out)
	}
	holdOut, err := runScript(prePath, `{"tool_name":"bash","tool_input":{"command":"hold-me"}}`)
	if err != nil {
		t.Fatalf("MiniMax hold script failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	_ = json.Unmarshal(holdOut, &holdResp)
	holdHSO, _ := holdResp["hookSpecificOutput"].(map[string]any)
	if holdHSO["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(holdHSO["permissionDecisionReason"]), "STEP_UP") {
		t.Fatalf("MiniMax hold response wrong: %s", holdOut)
	}
	readOut, err := runScript(prePath, `{"tool_name":"read","tool_input":{"path":"/etc/shadow"}}`)
	if err != nil || !strings.Contains(string(readOut), `"permissionDecision": "deny"`) {
		t.Fatalf("MiniMax read deny wrong: err=%v out=%s", err, readOut)
	}
	invalidOut, err := runScript(prePath, `not-json`)
	if err != nil || !strings.Contains(strings.ToLower(string(invalidOut)), "fail closed") {
		t.Fatalf("MiniMax invalid input must fail closed: err=%v out=%s", err, invalidOut)
	}

	promptOut, err := runScript(promptPath, `{"hook_event_name":"UserPromptSubmit","session_id":"s1","cwd":"/tmp","prompt":"my SECRET here"}`)
	if err != nil {
		t.Fatalf("MiniMax prompt script failed: %v out=%s", err, promptOut)
	}
	var promptResp map[string]any
	if err := json.Unmarshal(promptOut, &promptResp); err != nil {
		t.Fatalf("MiniMax prompt output invalid: %q err=%v", promptOut, err)
	}
	if promptResp["decision"] != "block" || !strings.Contains(fmt.Sprint(promptResp["reason"]), "github_pat") ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "vault-push") {
		t.Fatalf("MiniMax prompt hold response wrong: %s", promptOut)
	}
	if strings.Contains(string(promptOut), "my SECRET here") {
		t.Fatal("MiniMax prompt hook echoed the prompt")
	}
	if out, err := runScript(promptPath, `{"prompt":"clean prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("MiniMax clean prompt must stay quiet: err=%v out=%q", err, out)
	}

	deadConfig := filepath.Join(dir, "dead", "hooks.json")
	if err := InstallMinimax(deadConfig, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	deadOut, err := runScript(minimaxScriptPath(deadConfig, minimaxPreToolScript), `{"tool_name":"bash","tool_input":{"command":"ls"}}`)
	if err != nil {
		t.Fatalf("MiniMax unreachable pre script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	_ = json.Unmarshal(deadOut, &deadResp)
	deadHSO, _ := deadResp["hookSpecificOutput"].(map[string]any)
	if deadHSO["permissionDecision"] != "deny" || !strings.Contains(strings.ToLower(fmt.Sprint(deadHSO["permissionDecisionReason"])), "fail closed") {
		t.Fatalf("MiniMax unreachable pre response wrong: %s", deadOut)
	}
	deadPromptOut, err := runScript(minimaxScriptPath(deadConfig, minimaxPromptScript), `{"prompt":"anything"}`)
	if err != nil || strings.TrimSpace(string(deadPromptOut)) != "" {
		t.Fatalf("MiniMax unreachable prompt must fail open silently: err=%v out=%q", err, deadPromptOut)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer minimax-script-secret" {
			t.Fatalf("MiniMax hook did not read token file: %q", auth)
		}
	}
	decide := strings.Join(gotDecideBodies, "\n")
	for _, needle := range []string{
		`"agentId": "minimax-code:default"`, `"toolName": "bash"`,
		`"command": "rm -rf /"`, `"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(decide, needle) {
			t.Fatalf("MiniMax decide request missing %q: %s", needle, decide)
		}
	}
	if len(gotPromptBodies) != 2 || !strings.Contains(gotPromptBodies[0], `"prompt": "my SECRET here"`) ||
		!strings.Contains(gotPromptBodies[1], `"prompt": "clean prompt"`) {
		t.Fatalf("MiniMax scan-prompt bodies wrong: %+v", gotPromptBodies)
	}
	if strings.Contains(strings.Join(gotDecideBodies, "\n"), "minimax-script-secret") {
		t.Fatal("MiniMax hook sent raw token in body")
	}
}

func TestMinimaxConfigPathResolution(t *testing.T) {
	clearMinimaxEnv(t)
	home := t.TempDir()
	if got := minimaxConfigFile(home); got != filepath.Join(home, ".minimax", "hooks.json") {
		t.Fatalf("default MiniMax config path=%q", got)
	}
	custom := filepath.Join(home, "custom-minimax")
	t.Setenv("MINIMAX_DATA_DIR", custom)
	if got := minimaxConfigFile(home); got != filepath.Join(custom, "hooks.json") {
		t.Fatalf("MINIMAX_DATA_DIR config path=%q", got)
	}
	t.Setenv("MINIMAX_DATA_DIR", "")
	legacy := filepath.Join(home, "legacy-mavis")
	t.Setenv("MAVIS_DATA_DIR", legacy)
	if got := minimaxConfigFile(home); got != filepath.Join(legacy, "hooks.json") {
		t.Fatalf("MAVIS_DATA_DIR config path=%q", got)
	}
	t.Setenv("MAVIS_DATA_DIR", "")
	t.Setenv("MINIMAX_PROFILE", "work")
	if got := minimaxConfigFile(home); got != filepath.Join(home, ".minimax-work", "hooks.json") {
		t.Fatalf("MINIMAX_PROFILE config path=%q", got)
	}
	t.Setenv("MINIMAX_PROFILE", "default")
	if got := minimaxConfigFile(home); got != filepath.Join(home, ".minimax", "hooks.json") {
		t.Fatalf("default profile config path=%q", got)
	}
	t.Setenv("MINIMAX_PROFILE", "")
	t.Setenv("MINIMAX_DATA_DIR", "~/tilde-minimax")
	if got := minimaxConfigFile(home); got != filepath.Join(home, "tilde-minimax", "hooks.json") {
		t.Fatalf("tilde MINIMAX_DATA_DIR config path=%q", got)
	}
}
