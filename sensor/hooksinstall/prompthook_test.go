package hooksinstall

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPromptHookInstalledAndRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte(`{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo other-prompt-hook"}]}]}}`), 0o600)

	if err := InstallClaude(path, "http://127.0.0.1:8790", ""); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var doc map[string]any
	json.Unmarshal(data, &doc)
	hooks := doc["hooks"].(map[string]any)
	sub := hooks["UserPromptSubmit"].([]any)
	if len(sub) != 2 {
		t.Fatalf("expected other hook + ours, got %d", len(sub))
	}
	if !configStringContains(data, pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
		t.Fatal("prompt hook must call scan-prompt")
	}
	if !strings.Contains(string(data), "vault-push") {
		t.Fatal("block reason must guide to vault-push")
	}
	// Idempotent reinstall.
	InstallClaude(path, "http://127.0.0.1:8790", "")
	data, _ = os.ReadFile(path)
	json.Unmarshal(data, &doc)
	sub = doc["hooks"].(map[string]any)["UserPromptSubmit"].([]any)
	if len(sub) != 2 {
		t.Fatalf("reinstall must not duplicate: %d", len(sub))
	}
	// Uninstall removes both our hooks, keeps others.
	if err := UninstallClaude(path); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), marker) {
		t.Fatal("our hooks must be removed")
	}
	if !strings.Contains(string(data), "echo other-prompt-hook") {
		t.Fatal("other hooks must survive")
	}
}

func TestPromptHookParityAcrossAdapters(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	cases := []struct {
		name    string
		adapter string
		event   string
		preseed string
		install func(path, endpoint, tokenFile string) error
		needles []string
	}{
		{
			name:    "codex",
			adapter: "codex",
			event:   "UserPromptSubmit",
			preseed: `{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo prompt-other"}]}]}}`,
			install: InstallCodex,
			needles: []string{`"timeout": 10`},
		},
		{
			name:    "gemini",
			adapter: "gemini",
			event:   "BeforeAgent",
			preseed: `{"hooks":{"BeforeAgent":[{"matcher":"*","hooks":[{"type":"command","command":"echo prompt-other"}]}]}}`,
			install: InstallGemini,
			needles: []string{`"name": "aperture-prompt-secret"`, `"timeout": 10000`},
		},
		{
			name:    "qwen",
			adapter: "qwen",
			event:   "UserPromptSubmit",
			preseed: `{"hooks":{"UserPromptSubmit":[{"matcher":"*","hooks":[{"type":"command","command":"echo prompt-other"}]}]}}`,
			install: InstallQwen,
			needles: []string{`"name": "aperture-prompt-secret"`, `"timeout": 10000`},
		},
		{
			name:    "cursor",
			adapter: "cursor",
			event:   "beforeSubmitPrompt",
			preseed: `{"version":1,"hooks":{"beforeSubmitPrompt":[{"command":"echo prompt-other"}]}}`,
			install: InstallCursor,
		},
		{
			name:    "windsurf",
			adapter: "windsurf",
			event:   "pre_user_prompt",
			preseed: `{"hooks":{"pre_user_prompt":[{"command":"echo prompt-other"}]}}`,
			install: InstallWindsurf,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			tokenFile := filepath.Join(dir, "enforce.token")
			if err := os.WriteFile(tokenFile, []byte("prompt-parity-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.preseed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.install(path, endpoint, tokenFile); err != nil {
				t.Fatal(err)
			}
			// Reinstall must replace only our entry and never duplicate it.
			if err := tc.install(path, endpoint, tokenFile); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !configStringContains(data, pyEncodedString(endpoint+"/scan-prompt")) {
				t.Fatalf("%s prompt hook must call scan-prompt", tc.name)
			}
			if !configReferencesTokenFile(data, tokenFile) {
				t.Fatalf("%s prompt hook must reference token file", tc.name)
			}
			if strings.Contains(string(data), "prompt-parity-token") {
				t.Fatalf("%s embedded raw token value", tc.name)
			}
			for _, needle := range tc.needles {
				if !strings.Contains(string(data), needle) {
					t.Fatalf("%s missing config shape %s", tc.name, needle)
				}
			}
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			entries, ok := doc["hooks"].(map[string]any)[tc.event].([]any)
			if !ok || len(entries) != 2 {
				t.Fatalf("%s expected foreign + Aperture entry for %s, got %#v", tc.name, tc.event, entries)
			}
			owned, foreign := 0, 0
			for _, entry := range entries {
				if containsMarkerValue(entry) {
					owned++
				} else {
					foreign++
				}
			}
			if owned != 1 || foreign != 1 {
				t.Fatalf("%s expected one owned and one foreign entry, got owned=%d foreign=%d", tc.name, owned, foreign)
			}
			adapter := adapterByID(t, tc.adapter)
			foundEvent := false
			for _, event := range adapter.Info().Events {
				if event == tc.event {
					foundEvent = true
				}
			}
			if !foundEvent {
				t.Fatalf("%s adapter info does not declare %s: %v", tc.name, tc.event, adapter.Info().Events)
			}
			status, err := adapter.Status(dir, InstallOptions{
				Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: path,
			})
			if err != nil || !status.Installed {
				t.Fatalf("%s status=%+v err=%v", tc.name, status, err)
			}
			if _, err := adapter.Uninstall(dir, InstallOptions{
				Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: path,
			}); err != nil {
				t.Fatal(err)
			}
			data, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), marker) {
				t.Fatalf("%s uninstall left Aperture hook behind", tc.name)
			}
			if !strings.Contains(string(data), "echo prompt-other") {
				t.Fatalf("%s uninstall removed foreign prompt hook", tc.name)
			}
		})
	}
}

func TestPromptHookRenderers(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("prompt-render-secret\n"), 0o600); err != nil {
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
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body})
		mu.Unlock()
		prompt, _ := body["prompt"].(string)
		if prompt == "please refactor auth" {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"},
		})
	}))
	defer srv.Close()

	const canary = "my-canary-prompt-123"
	cases := []struct {
		name string
		cmd  string
		mode string
	}{
		{"claude", buildPromptCommand(srv.URL, tokenFile), "block"},
		{"codex", buildPromptCommand(srv.URL, tokenFile), "block"},
		{"qwen", buildPromptCommand(srv.URL, tokenFile), "block"},
		{"gemini", buildGeminiPromptCommand(srv.URL, tokenFile), "deny"},
		{"cursor", buildCursorPromptCommand(srv.URL, tokenFile), "continue"},
		{"windsurf", buildWindsurfPromptCommand(srv.URL, tokenFile), "exit2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.cmd, "prompt-render-secret") {
				t.Fatal("raw token leaked into generated prompt hook")
			}
			mu.Lock()
			calls = nil
			mu.Unlock()
			holdPrompt := `{"prompt":"` + canary + `"}`
			allowPrompt := `{"prompt":"please refactor auth"}`
			if tc.mode == "exit2" {
				// Windsurf passes the prompt inside tool_info.user_prompt.
				holdPrompt = `{"tool_info":{"user_prompt":"` + canary + `"}}`
				allowPrompt = `{"tool_info":{"user_prompt":"please refactor auth"}}`
			}
			out, err := runGeneratedHook(t, tc.cmd, holdPrompt)
			if tc.mode == "exit2" {
				ee, ok := err.(*exec.ExitError)
				if !ok || ee.ExitCode() != 2 {
					t.Fatalf("windsurf hold must exit 2: err=%v out=%s", err, out)
				}
			} else if err != nil {
				t.Fatalf("%s hold hook failed: %v out=%s", tc.name, err, out)
			}
			switch tc.mode {
			case "block":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil {
					t.Fatalf("%s block output invalid: %q err=%v", tc.name, out, err)
				}
				if resp["decision"] != "block" || !strings.Contains(fmt.Sprint(resp["reason"]), "test_credential") || !strings.Contains(fmt.Sprint(resp["reason"]), "vault-push") {
					t.Fatalf("%s block response wrong: %s", tc.name, out)
				}
			case "deny":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil {
					t.Fatalf("%s deny output invalid: %q err=%v", tc.name, out, err)
				}
				if resp["decision"] != "deny" || !strings.Contains(fmt.Sprint(resp["reason"]), "test_credential") || !strings.Contains(fmt.Sprint(resp["reason"]), "vault-push") {
					t.Fatalf("%s deny response wrong: %s", tc.name, out)
				}
			case "continue":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil {
					t.Fatalf("%s continue output invalid: %q err=%v", tc.name, out, err)
				}
				if resp["continue"] != false || !strings.Contains(fmt.Sprint(resp["user_message"]), "test_credential") || !strings.Contains(fmt.Sprint(resp["user_message"]), "vault-push") {
					t.Fatalf("%s continue response wrong: %s", tc.name, out)
				}
			}
			if strings.Contains(string(out), canary) {
				t.Fatalf("%s hook echoed prompt content: %s", tc.name, out)
			}

			// All prompt hooks fail open if the loopback endpoint is unreachable.
			dead := "http://127.0.0.1:1"
			var deadCmd string
			switch tc.name {
			case "claude", "codex", "qwen":
				deadCmd = buildPromptCommand(dead, tokenFile)
			case "gemini":
				deadCmd = buildGeminiPromptCommand(dead, tokenFile)
			case "cursor":
				deadCmd = buildCursorPromptCommand(dead, tokenFile)
			case "windsurf":
				deadCmd = buildWindsurfPromptCommand(dead, tokenFile)
			}
			deadOut, deadErr := runGeneratedHook(t, deadCmd, holdPrompt)
			if deadErr != nil {
				t.Fatalf("%s prompt hook must fail open on outage: err=%v out=%s", tc.name, deadErr, deadOut)
			}
			if tc.mode != "continue" && strings.Contains(string(deadOut), `"decision"`) {
				t.Fatalf("%s dead endpoint must not emit a block decision: %s", tc.name, deadOut)
			}
			if tc.mode == "continue" {
				var resp map[string]any
				if err := json.Unmarshal(deadOut, &resp); err != nil || resp["continue"] != true {
					t.Fatalf("%s dead endpoint must continue cleanly: %s err=%v", tc.name, deadOut, deadErr)
				}
			}

			out, err = runGeneratedHook(t, tc.cmd, allowPrompt)
			if err != nil {
				t.Fatalf("%s allow hook failed: %v out=%s", tc.name, err, out)
			}
			if tc.mode == "continue" {
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil || resp["continue"] != true {
					t.Fatalf("%s allow response wrong: %s err=%v", tc.name, out, err)
				}
			} else if strings.TrimSpace(string(out)) != "" {
				t.Fatalf("%s allow hook must stay quiet: %s", tc.name, out)
			}

			// Hold + allow calls must hit /scan-prompt with token-file auth and
			// only carry the bounded prompt field (no raw content persisted).
			mu.Lock()
			recorded := append([]call(nil), calls...)
			mu.Unlock()
			if len(recorded) != 2 {
				t.Fatalf("%s expected two endpoint calls, got %d", tc.name, len(recorded))
			}
			for i, c := range recorded {
				if c.path != "/scan-prompt" || c.auth != "Bearer prompt-render-secret" {
					t.Fatalf("%s call %d path=%q auth=%q", tc.name, i, c.path, c.auth)
				}
				if _, ok := c.body["prompt"]; !ok {
					t.Fatalf("%s call %d missing prompt field: %+v", tc.name, i, c.body)
				}
			}
		})
	}
}
