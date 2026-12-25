package hooksinstall

import (
	"bytes"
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

func TestIflowInstallLifecycleAndForeignPreservation(t *testing.T) {
	home := t.TempDir()
	configPath := filepath.Join(home, ".iflow", "settings.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{
  "theme": "dark",
  "model": "keep",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre-keep", "timeout": 5}]},
      {"matcher": "*", "hooks": [{"type": "command", "command": "echo aperture-decision-hook old", "timeout": 5}]}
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
	if err := os.WriteFile(tokenFile, []byte("iflow-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallIflow(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "iflow-install-secret") || !containsMarker(text) {
		t.Fatalf("iFlow config token/marker wrong: %s", text)
	}
	for _, keep := range []string{
		`"theme": "dark"`, `"model": "keep"`, "echo pre-keep", "echo post-keep",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("iFlow install lost foreign content %q: %s", keep, text)
		}
	}
	if strings.Contains(text, "echo aperture-decision-hook old") {
		t.Fatalf("iFlow install did not replace stale managed hook: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("iFlow config invalid JSON: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	preGroups, _ := hooks["PreToolUse"].([]any)
	if len(preGroups) != 2 {
		t.Fatalf("PreToolUse groups=%d want 2: %s", len(preGroups), text)
	}
	postGroups, _ := hooks["PostToolUse"].([]any)
	if len(postGroups) != 1 {
		t.Fatalf("PostToolUse groups=%d want 1: %s", len(postGroups), text)
	}
	promptGroups, _ := hooks["UserPromptSubmit"].([]any)
	if len(promptGroups) != 1 {
		t.Fatalf("UserPromptSubmit groups=%d want 1: %s", len(promptGroups), text)
	}
	prePath := iflowScriptPath(configPath, iflowPreToolScript)
	promptPath := iflowScriptPath(configPath, iflowPromptScript)
	managedPre := false
	for _, rawGroup := range preGroups {
		if !containsMarkerValue(rawGroup) {
			continue
		}
		managedPre = true
		group, _ := rawGroup.(map[string]any)
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("managed PreToolUse handlers wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		cmd, _ := h["command"].(string)
		if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
			cmd != "python3 "+iflowShellArg(prePath) {
			t.Fatalf("managed PreToolUse hook wrong: group=%+v handler=%+v", group, h)
		}
	}
	if !managedPre {
		t.Fatalf("managed PreToolUse hook missing: %s", text)
	}
	managedPrompt := false
	for _, rawGroup := range promptGroups {
		if !containsMarkerValue(rawGroup) {
			continue
		}
		managedPrompt = true
		group, _ := rawGroup.(map[string]any)
		inner, _ := group["hooks"].([]any)
		if len(inner) != 1 {
			t.Fatalf("managed UserPromptSubmit handlers wrong: %+v", group)
		}
		h, _ := inner[0].(map[string]any)
		cmd, _ := h["command"].(string)
		if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
			cmd != "python3 "+iflowShellArg(promptPath) {
			t.Fatalf("managed UserPromptSubmit hook wrong: group=%+v handler=%+v", group, h)
		}
	}
	if !managedPrompt {
		t.Fatalf("managed UserPromptSubmit hook missing: %s", text)
	}
	for _, item := range []struct {
		name string
		path string
	}{
		{iflowPreToolScript, prePath},
		{iflowPromptScript, promptPath},
	} {
		script, err := os.ReadFile(item.path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(script), "iflow-install-secret") || !containsMarker(string(script)) {
			t.Fatalf("iFlow script %s token/marker wrong", item.name)
		}
		if strings.Contains(string(script), "aperture-decision-hook") == false {
			t.Fatalf("iFlow script %s missing marker", item.name)
		}
		if item.name == iflowPreToolScript {
			if !strings.Contains(string(script), "iflow-cli:default") {
				t.Fatalf("iFlow pre script agent id missing")
			}
			if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(endpoint+"/decide"))) ||
				!strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(tokenFile))) {
				t.Fatalf("iFlow pre script encoded endpoint/token missing")
			}
		} else if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(endpoint+"/scan-prompt"))) {
			t.Fatalf("iFlow prompt script encoded endpoint missing")
		}
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("iFlow backup missing: %v", err)
	}
	adapter := adapterByID(t, "iflow")
	status, err := adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || !status.Installed || status.Degraded || len(status.Warnings) != 0 || status.Path != configPath {
		t.Fatalf("iFlow status after install: %+v err=%v", status, err)
	}
	if err := InstallIflow(configPath, endpoint, tokenFile); err != nil {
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
	if len(preGroups) != 2 || len(promptGroups) != 1 {
		t.Fatalf("iFlow repeat install duplicated entries: %s", data)
	}
	if err := UninstallIflow(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || strings.Contains(text, "PreToolUse") && strings.Contains(text, "aperture-decision-hook") {
		t.Fatalf("iFlow uninstall left managed entries: %s", text)
	}
	for _, keep := range []string{
		`"theme": "dark"`, `"model": "keep"`, "echo pre-keep", "echo post-keep",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("iFlow uninstall lost foreign content %q: %s", keep, text)
		}
	}
	for _, path := range []string{prePath, promptPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("iFlow uninstall left script %s", path)
		}
	}
	if _, err := os.Stat(filepath.Dir(prePath)); !os.IsNotExist(err) {
		t.Fatal("iFlow uninstall left hooks directory behind")
	}
	status, err = adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || status.Installed {
		t.Fatalf("iFlow status after uninstall: %+v err=%v", status, err)
	}
}

func TestIflowRefusesMalformedOrConflictingConfig(t *testing.T) {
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
		{"invalid json", `{"hooks":`},
		{"json comments", `{"hooks":{ /* comment */ }}`},
		{"null document", `null`},
		{"hooks array", `{"hooks":[]}`},
		{"event not array", `{"hooks":{"PreToolUse":{}}}`},
		{"group not object", `{"hooks":{"PreToolUse":[1]}}`},
		{"group missing hooks", `{"hooks":{"PreToolUse":[{"matcher":"*"}]}}`},
		{"non-target event malformed", `{"hooks":{"PostToolUse":[{"hooks":"bad"}]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallIflow(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			if _, err := os.Stat(filepath.Join(dir, "hooks", iflowPreToolScript)); !os.IsNotExist(err) {
				t.Fatalf("refused config created a hook script for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused iFlow config modified for %s: %s", tc.name, got)
			}
		})
	}
	t.Run("foreign script", func(t *testing.T) {
		path := filepath.Join(dir, "foreign-script.json")
		seed := `{"hooks":{}}`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		scriptPath := filepath.Join(dir, "hooks", iflowPreToolScript)
		if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(scriptPath, []byte("#!/usr/bin/env python3\n# foreign script\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallIflow(path, endpoint, tokenFile); err == nil {
			t.Fatal("foreign iFlow hook script must be refused")
		}
		if err := UninstallIflow(path); err == nil {
			t.Fatal("foreign iFlow hook script must not be removed")
		}
		got, _ := os.ReadFile(scriptPath)
		if !strings.Contains(string(got), "foreign script") {
			t.Fatalf("foreign iFlow script modified: %s", got)
		}
		cfg, _ := os.ReadFile(path)
		if string(cfg) != seed {
			t.Fatalf("foreign script refusal modified config: %s", cfg)
		}
	})
	t.Run("symlink config", func(t *testing.T) {
		target := filepath.Join(dir, "real-settings.json")
		seed := `{"hooks":{}}`
		if err := os.WriteFile(target, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "linked-settings.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallIflow(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked iFlow settings must be refused")
		}
		got, _ := os.ReadFile(target)
		if string(got) != seed {
			t.Fatalf("symlinked settings target modified: %s", got)
		}
	})
	t.Run("status warnings for missing script", func(t *testing.T) {
		sub := t.TempDir()
		path := filepath.Join(sub, "missing-script.json")
		if err := InstallIflow(path, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		scriptPath := iflowScriptPath(path, iflowPromptScript)
		if err := os.Remove(scriptPath); err != nil {
			t.Fatal(err)
		}
		status, err := adapterByID(t, "iflow").Status(filepath.Dir(path), InstallOptions{SettingsPath: path, TokenFile: tokenFile})
		if err != nil || !status.Installed || !status.Degraded || len(status.Warnings) == 0 {
			t.Fatalf("expected degraded warning for missing iFlow script: %+v err=%v", status, err)
		}
		if err := UninstallIflow(path); err != nil {
			t.Fatal(err)
		}
	})
}

func TestIflowGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("iflow-script-secret\n"), 0o600); err != nil {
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

	configPath := filepath.Join(dir, "settings.json")
	if err := InstallIflow(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	prePath := iflowScriptPath(configPath, iflowPreToolScript)
	promptPath := iflowScriptPath(configPath, iflowPromptScript)
	preScript, _ := os.ReadFile(prePath)
	promptScript, _ := os.ReadFile(promptPath)
	if strings.Contains(string(preScript), "iflow-script-secret") || strings.Contains(string(promptScript), "iflow-script-secret") {
		t.Fatal("raw token embedded in iFlow script")
	}
	if !strings.Contains(string(preScript), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/decide"))) ||
		!strings.Contains(string(promptScript), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/scan-prompt"))) {
		t.Fatal("iFlow script endpoint encoding wrong")
	}

	runScript := func(path, stdin string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("python3", path)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=http://127.0.0.1:1",
			"HTTPS_PROXY=http://127.0.0.1:1",
			"ALL_PROXY=http://127.0.0.1:1",
			"NO_PROXY=", "no_proxy=",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			ee, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("run script %s: %v", path, err)
			}
			code = ee.ExitCode()
		}
		return stdout.String(), stderr.String(), code
	}

	denyOut, denyErr, code := runScript(prePath, `{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"run_shell_command","tool_input":{"command":"rm -rf /"}}`)
	if code != 0 || strings.TrimSpace(denyErr) != "" {
		t.Fatalf("iFlow deny script exit=%d stderr=%q", code, denyErr)
	}
	var denyResp map[string]any
	if err := json.Unmarshal([]byte(denyOut), &denyResp); err != nil {
		t.Fatalf("iFlow deny output invalid: %q err=%v", denyOut, err)
	}
	if denyResp["decision"] != "block" || !strings.Contains(fmt.Sprint(denyResp["reason"]), "Aperture class:dangerous") {
		t.Fatalf("iFlow deny top-level decision wrong: %s", denyOut)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" ||
		!strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "Aperture class:dangerous") {
		t.Fatalf("iFlow deny nested response wrong: %s", denyOut)
	}
	if out, errOut, c := runScript(prePath, `{"hook_event_name":"PreToolUse","tool_name":"run_shell_command","tool_input":{"command":"ls"}}`); c != 0 || strings.TrimSpace(out) != "" || strings.TrimSpace(errOut) != "" {
		t.Fatalf("iFlow allow must stay quiet: exit=%d out=%q err=%q", c, out, errOut)
	}
	holdOut, holdErr, holdCode := runScript(prePath, `{"hook_event_name":"PreToolUse","tool_name":"run_shell_command","tool_input":{"command":"hold-me"}}`)
	if holdCode != 0 || strings.TrimSpace(holdErr) != "" {
		t.Fatalf("iFlow hold script exit=%d stderr=%q", holdCode, holdErr)
	}
	var holdResp map[string]any
	_ = json.Unmarshal([]byte(holdOut), &holdResp)
	if holdResp["decision"] != "block" || !strings.Contains(fmt.Sprint(holdResp["reason"]), "STEP_UP") {
		t.Fatalf("iFlow hold response wrong: %s", holdOut)
	}
	holdHSO, _ := holdResp["hookSpecificOutput"].(map[string]any)
	if holdHSO["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(holdHSO["permissionDecisionReason"]), "STEP_UP") {
		t.Fatalf("iFlow hold nested response wrong: %s", holdOut)
	}
	readOut, _, readCode := runScript(prePath, `{"hook_event_name":"PreToolUse","tool_name":"read_file","tool_input":{"path":"/etc/shadow"}}`)
	if readCode != 0 || !strings.Contains(readOut, `"permissionDecision": "deny"`) || !strings.Contains(readOut, `"decision": "block"`) {
		t.Fatalf("iFlow read deny wrong: exit=%d out=%s", readCode, readOut)
	}
	invalidOut, _, invalidCode := runScript(prePath, `not-json`)
	if invalidCode != 0 || !strings.Contains(strings.ToLower(invalidOut), "fail closed") || !strings.Contains(invalidOut, `"decision": "block"`) {
		t.Fatalf("iFlow invalid input must fail closed: exit=%d out=%s", invalidCode, invalidOut)
	}

	promptOut, promptErr, promptCode := runScript(promptPath, `{"hook_event_name":"UserPromptSubmit","session_id":"s1","cwd":"/tmp","prompt":"my SECRET here"}`)
	if promptCode != 2 || strings.TrimSpace(promptOut) != "" {
		t.Fatalf("iFlow prompt hold exit=%d stdout=%q want exit 2 with empty stdout", promptCode, promptOut)
	}
	if !strings.Contains(promptErr, "github_pat") || !strings.Contains(promptErr, "vault-push") {
		t.Fatalf("iFlow prompt hold stderr wrong: %q", promptErr)
	}
	if strings.Contains(promptErr, "my SECRET here") || strings.Contains(promptOut, "my SECRET here") {
		t.Fatal("iFlow prompt hook echoed the prompt")
	}
	if out, errOut, c := runScript(promptPath, `{"prompt":"clean prompt"}`); c != 0 || strings.TrimSpace(out) != "" || strings.TrimSpace(errOut) != "" {
		t.Fatalf("iFlow clean prompt must stay quiet: exit=%d out=%q err=%q", c, out, errOut)
	}

	deadConfig := filepath.Join(dir, "dead", "settings.json")
	if err := InstallIflow(deadConfig, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	deadOut, _, deadCode := runScript(iflowScriptPath(deadConfig, iflowPreToolScript), `{"tool_name":"run_shell_command","tool_input":{"command":"ls"}}`)
	if deadCode != 0 {
		t.Fatalf("iFlow unreachable pre exit=%d", deadCode)
	}
	var deadResp map[string]any
	_ = json.Unmarshal([]byte(deadOut), &deadResp)
	if deadResp["decision"] != "block" || !strings.Contains(strings.ToLower(fmt.Sprint(deadResp["reason"])), "fail closed") {
		t.Fatalf("iFlow unreachable pre response wrong: %s", deadOut)
	}
	deadHSO, _ := deadResp["hookSpecificOutput"].(map[string]any)
	if deadHSO["permissionDecision"] != "deny" {
		t.Fatalf("iFlow unreachable pre nested response wrong: %s", deadOut)
	}
	deadPromptOut, deadPromptErr, deadPromptCode := runScript(iflowScriptPath(deadConfig, iflowPromptScript), `{"prompt":"anything"}`)
	if deadPromptCode != 0 || strings.TrimSpace(deadPromptOut) != "" || strings.TrimSpace(deadPromptErr) != "" {
		t.Fatalf("iFlow unreachable prompt must fail open silently: exit=%d out=%q err=%q", deadPromptCode, deadPromptOut, deadPromptErr)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer iflow-script-secret" {
			t.Fatalf("iFlow hook did not read token file: %q", auth)
		}
	}
	decide := strings.Join(gotDecideBodies, "\n")
	for _, needle := range []string{
		`"agentId": "iflow-cli:default"`, `"toolName": "run_shell_command"`,
		`"command": "rm -rf /"`, `"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(decide, needle) {
			t.Fatalf("iFlow decide request missing %q: %s", needle, decide)
		}
	}
	if len(gotPromptBodies) != 2 || !strings.Contains(gotPromptBodies[0], `"prompt": "my SECRET here"`) ||
		!strings.Contains(gotPromptBodies[1], `"prompt": "clean prompt"`) {
		t.Fatalf("iFlow scan-prompt bodies wrong: %+v", gotPromptBodies)
	}
	if strings.Contains(strings.Join(gotDecideBodies, "\n"), "iflow-script-secret") {
		t.Fatal("iFlow hook sent raw token in body")
	}
}
