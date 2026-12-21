package hooksinstall

import (
	"encoding/base64"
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
		{"kimi", buildKimiPromptCommand(srv.URL, tokenFile), "hookdeny"},
		{"cline", buildClinePromptScript(srv.URL, tokenFile), "cline"},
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
			if tc.mode == "cline" {
				holdPrompt = `{"userPromptSubmit":{"prompt":"` + canary + `"}}`
				allowPrompt = `{"userPromptSubmit":{"prompt":"please refactor auth"}}`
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
			case "hookdeny":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil {
					t.Fatalf("%s hookdeny output invalid: %q err=%v", tc.name, out, err)
				}
				hso, _ := resp["hookSpecificOutput"].(map[string]any)
				if hso["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "test_credential") || !strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "vault-push") {
					t.Fatalf("%s hookdeny response wrong: %s", tc.name, out)
				}
			case "cline":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil {
					t.Fatalf("%s cline output invalid: %q err=%v", tc.name, out, err)
				}
				if resp["cancel"] != true || !strings.Contains(fmt.Sprint(resp["errorMessage"]), "test_credential") || !strings.Contains(fmt.Sprint(resp["errorMessage"]), "vault-push") {
					t.Fatalf("%s cline response wrong: %s", tc.name, out)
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
			case "kimi":
				deadCmd = buildKimiPromptCommand(dead, tokenFile)
			case "cline":
				deadCmd = buildClinePromptScript(dead, tokenFile)
			}
			deadOut, deadErr := runGeneratedHook(t, deadCmd, holdPrompt)
			if deadErr != nil {
				t.Fatalf("%s prompt hook must fail open on outage: err=%v out=%s", tc.name, deadErr, deadOut)
			}
			switch tc.mode {
			case "continue":
				var resp map[string]any
				if err := json.Unmarshal(deadOut, &resp); err != nil || resp["continue"] != true {
					t.Fatalf("%s dead endpoint must continue cleanly: %s err=%v", tc.name, deadOut, deadErr)
				}
			case "cline":
				var resp map[string]any
				if err := json.Unmarshal(deadOut, &resp); err != nil || resp["cancel"] != false {
					t.Fatalf("%s dead endpoint must continue cleanly: %s err=%v", tc.name, deadOut, deadErr)
				}
			default:
				if strings.TrimSpace(string(deadOut)) != "" {
					t.Fatalf("%s dead endpoint must stay quiet: %s", tc.name, deadOut)
				}
			}

			out, err = runGeneratedHook(t, tc.cmd, allowPrompt)
			if err != nil {
				t.Fatalf("%s allow hook failed: %v out=%s", tc.name, err, out)
			}
			switch tc.mode {
			case "continue":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil || resp["continue"] != true {
					t.Fatalf("%s allow response wrong: %s err=%v", tc.name, out, err)
				}
			case "cline":
				var resp map[string]any
				if err := json.Unmarshal(out, &resp); err != nil || resp["cancel"] != false {
					t.Fatalf("%s allow response wrong: %s err=%v", tc.name, out, err)
				}
			default:
				if strings.TrimSpace(string(out)) != "" {
					t.Fatalf("%s allow hook must stay quiet: %s", tc.name, out)
				}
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

func TestTier1PromptHookParity(t *testing.T) {
	for _, tc := range []struct {
		adapter string
		event   string
	}{
		{"kimi", "UserPromptSubmit"},
		{"cline", "UserPromptSubmit"},
		{"pi", "input"},
		{"openclaw", "before_agent_run"},
	} {
		found := false
		for _, event := range adapterByID(t, tc.adapter).Info().Events {
			if event == tc.event {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s adapter info does not declare %s", tc.adapter, tc.event)
		}
	}
	const endpoint = "http://127.0.0.1:8790"
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("prompt-parity-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	encodedTokenPath := base64.StdEncoding.EncodeToString([]byte(tokenFile))

	t.Run("kimi", func(t *testing.T) {
		path := filepath.Join(dir, "kimi.toml")
		if err := os.WriteFile(path, []byte("model = \"keep\"\n\n[[hooks]]\nevent = \"Notification\"\ncommand = \"echo keep\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installKimiOpt(path, endpoint, tokenFile, false); err != nil {
			t.Fatal(err)
		}
		if changed, err := installKimiOpt(path, endpoint, tokenFile, false); err != nil || changed {
			t.Fatalf("kimi repeat install must be idempotent: changed=%v err=%v", changed, err)
		}
		data, _ := os.ReadFile(path)
		text := string(data)
		for _, needle := range []string{
			kimiBlockBegin, kimiBlockEnd, marker,
			`event = "PreToolUse"`, `event = "UserPromptSubmit"`,
			encodedTokenPath, `model = "keep"`, `command = "echo keep"`,
		} {
			if !strings.Contains(text, needle) {
				t.Fatalf("kimi config missing %q", needle)
			}
		}
		if strings.Contains(text, "prompt-parity-token") {
			t.Fatal("kimi config embedded raw token")
		}
		status, err := adapterByID(t, "kimi").Status(dir, InstallOptions{
			Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: path,
		})
		if err != nil || !status.Installed {
			t.Fatalf("kimi status=%+v err=%v", status, err)
		}
		if err := UninstallKimi(path); err != nil {
			t.Fatal(err)
		}
		data, _ = os.ReadFile(path)
		if strings.Contains(string(data), marker) || !strings.Contains(string(data), `command = "echo keep"`) {
			t.Fatalf("kimi uninstall removed wrong entries: %s", data)
		}
	})

	t.Run("cline", func(t *testing.T) {
		hooksDir := filepath.Join(dir, "cline-hooks")
		if err := InstallCline(hooksDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		if changed, err := installClineOpt(hooksDir, endpoint, tokenFile, false); err != nil || changed {
			t.Fatalf("cline repeat install must be idempotent: changed=%v err=%v", changed, err)
		}
		for _, name := range clineHookScripts {
			script, err := os.ReadFile(filepath.Join(hooksDir, name))
			if err != nil {
				t.Fatal(err)
			}
			text := string(script)
			if !containsMarker(text) || !strings.Contains(text, encodedTokenPath) || strings.Contains(text, "prompt-parity-token") {
				t.Fatalf("cline %s script wrong", name)
			}
			if name == "UserPromptSubmit.sh" && !strings.Contains(text, pyEncodedString(endpoint+"/scan-prompt")) {
				t.Fatalf("cline prompt script does not call scan-prompt")
			}
			if name == "PreToolUse.sh" && !strings.Contains(text, pyEncodedString(endpoint+"/decide")) {
				t.Fatalf("cline tool script does not call decide")
			}
		}
		status, err := adapterByID(t, "cline").Status(dir, InstallOptions{
			Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksDir,
		})
		if err != nil || !status.Installed {
			t.Fatalf("cline status=%+v err=%v", status, err)
		}
		if err := UninstallCline(hooksDir); err != nil {
			t.Fatal(err)
		}
		for _, name := range clineHookScripts {
			if _, err := os.Stat(filepath.Join(hooksDir, name)); !os.IsNotExist(err) {
				t.Fatalf("cline uninstall left %s", name)
			}
		}
	})

	t.Run("pi", func(t *testing.T) {
		extDir := filepath.Join(dir, "pi-extensions")
		if err := InstallPi(extDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		ext, err := os.ReadFile(filepath.Join(extDir, "aperture-decision.js"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(ext)
		for _, needle := range []string{marker, `pi.on("input"`, `pi.on("tool_call"`, `/scan-prompt`, jsB64String(tokenFile)} {
			if !strings.Contains(text, needle) {
				t.Fatalf("pi extension missing %q", needle)
			}
		}
		if strings.Contains(text, "prompt-parity-token") {
			t.Fatal("pi extension embedded raw token")
		}
		status, err := adapterByID(t, "pi").Status(dir, InstallOptions{
			Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: extDir,
		})
		if err != nil || !status.Installed {
			t.Fatalf("pi status=%+v err=%v", status, err)
		}
		if err := UninstallPi(extDir); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(extDir, "aperture-decision.js")); !os.IsNotExist(err) {
			t.Fatal("pi uninstall left extension behind")
		}
	})

	t.Run("openclaw", func(t *testing.T) {
		pluginDir := filepath.Join(dir, "openclaw", "aperture-policy")
		if err := InstallOpenClaw(pluginDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		index, err := os.ReadFile(filepath.Join(pluginDir, "index.js"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(index)
		for _, needle := range []string{marker, `api.on("before_agent_run"`, `api.on("before_tool_call"`, `/scan-prompt`, jsB64String(tokenFile)} {
			if !strings.Contains(text, needle) {
				t.Fatalf("openclaw plugin missing %q", needle)
			}
		}
		if strings.Contains(text, "prompt-parity-token") {
			t.Fatal("openclaw plugin embedded raw token")
		}
		manifestData, err := os.ReadFile(filepath.Join(pluginDir, "openclaw.plugin.json"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest map[string]any
		if err := json.Unmarshal(manifestData, &manifest); err != nil {
			t.Fatalf("openclaw manifest invalid JSON: %v", err)
		}
		contracts, _ := manifest["contracts"].(map[string]any)
		access, _ := contracts["conversationAccess"].([]any)
		if len(access) != 1 || access[0] != "read" {
			t.Fatalf("openclaw manifest missing conversationAccess read: %+v", manifest)
		}
		status, err := adapterByID(t, "openclaw").Status(dir, InstallOptions{
			Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: pluginDir,
		})
		if err != nil || !status.Installed {
			t.Fatalf("openclaw status=%+v err=%v", status, err)
		}
		if err := UninstallOpenClaw(pluginDir); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(pluginDir, "index.js")); !os.IsNotExist(err) {
			t.Fatal("openclaw uninstall left plugin behind")
		}
	})
}

func TestPromptHookNodeRenderers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("node-prompt-secret\n"), 0o600); err != nil {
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

	const canary = "my-node-canary-prompt-123"

	// Pi: the input handler consumes secret-shaped prompts with a warning and
	// fails open when the endpoint is unavailable.
	piRunner := filepath.Join(dir, "run-pi-prompt.mjs")
	if err := os.WriteFile(piRunner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const handlers = {};
const notes = [];
const ctx = { ui: { notify: (msg, level) => notes.push({ msg, level }) } };
mod.default({ on: (name, fn) => { handlers[name] = fn; } });
const result = await handlers.input(JSON.parse(process.argv[3]), ctx);
process.stdout.write(JSON.stringify({ result: result === undefined ? null : result, notes }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	runNode := func(runner, module, payload string) []byte {
		t.Helper()
		cmd := exec.Command(node, runner, module, payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node hook failed: %v out=%s", err, out)
		}
		return out
	}
	piDir := filepath.Join(dir, "pi")
	if err := InstallPi(piDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	piModule := filepath.Join(piDir, "aperture-decision.js")
	out := runNode(piRunner, piModule, `{"text":"`+canary+`","source":"interactive"}`)
	var piResp struct {
		Result map[string]any   `json:"result"`
		Notes  []map[string]any `json:"notes"`
	}
	if err := json.Unmarshal(out, &piResp); err != nil {
		t.Fatalf("pi input output invalid: %s err=%v", out, err)
	}
	if piResp.Result["action"] != "handled" || len(piResp.Notes) != 1 {
		t.Fatalf("pi secret prompt must be handled with a warning: %s", out)
	}
	noteText := fmt.Sprint(piResp.Notes[0]["msg"])
	if piResp.Notes[0]["level"] != "warning" || !strings.Contains(noteText, "test_credential") || !strings.Contains(noteText, "vault-push") || strings.Contains(noteText, canary) {
		t.Fatalf("pi prompt warning wrong: %s", out)
	}
	out = runNode(piRunner, piModule, `{"text":"please refactor auth","source":"interactive"}`)
	piResp = struct {
		Result map[string]any   `json:"result"`
		Notes  []map[string]any `json:"notes"`
	}{}
	if err := json.Unmarshal(out, &piResp); err != nil || piResp.Result["action"] != "continue" || len(piResp.Notes) != 0 {
		t.Fatalf("pi clean prompt must continue: %s err=%v", out, err)
	}
	piDeadDir := filepath.Join(dir, "pi-dead")
	if err := InstallPi(piDeadDir, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	out = runNode(piRunner, filepath.Join(piDeadDir, "aperture-decision.js"), `{"text":"`+canary+`"}`)
	if err := json.Unmarshal(out, &piResp); err != nil || piResp.Result["action"] != "continue" {
		t.Fatalf("pi prompt hook must fail open on outage: %s err=%v", out, err)
	}

	// OpenClaw: before_agent_run blocks secret-shaped prompts with a safe
	// internal reason and user-facing message; fail-open on outage.
	mockPkg := filepath.Join(dir, "node_modules", "openclaw")
	if err := os.MkdirAll(filepath.Join(mockPkg, "plugin-sdk"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mockPkg, "package.json"), []byte(`{"name":"openclaw","version":"1.0.0","type":"module","exports":{"./plugin-sdk/plugin-entry":"./plugin-sdk/plugin-entry.js"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mockPkg, "plugin-sdk", "plugin-entry.js"), []byte(`export function definePluginEntry(entry) { return entry; }`), 0o600); err != nil {
		t.Fatal(err)
	}
	ocRunner := filepath.Join(dir, "run-openclaw-prompt.mjs")
	if err := os.WriteFile(ocRunner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const handlers = {};
mod.default.register({ on: (name, fn) => { handlers[name] = fn; } });
const result = await handlers.before_agent_run(JSON.parse(process.argv[3]), {});
process.stdout.write(JSON.stringify(result === undefined ? null : result));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	ocDir := filepath.Join(dir, "openclaw", "aperture-policy")
	if err := InstallOpenClaw(ocDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	ocModule := filepath.Join(ocDir, "index.js")
	out = runNode(ocRunner, ocModule, `{"prompt":"`+canary+`"}`)
	var ocResp map[string]any
	if err := json.Unmarshal(out, &ocResp); err != nil {
		t.Fatalf("openclaw prompt output invalid: %s err=%v", out, err)
	}
	if ocResp["outcome"] != "block" || ocResp["reason"] != "secret_shaped_prompt" || !strings.Contains(fmt.Sprint(ocResp["message"]), "test_credential") || !strings.Contains(fmt.Sprint(ocResp["message"]), "vault-push") || strings.Contains(fmt.Sprint(ocResp), canary) {
		t.Fatalf("openclaw prompt block response wrong: %s", out)
	}
	out = runNode(ocRunner, ocModule, `{"prompt":"please refactor auth"}`)
	ocResp = nil
	if err := json.Unmarshal(out, &ocResp); err != nil || ocResp["outcome"] != "pass" {
		t.Fatalf("openclaw clean prompt must pass: %s err=%v", out, err)
	}
	ocDeadDir := filepath.Join(dir, "openclaw-dead", "aperture-policy")
	if err := InstallOpenClaw(ocDeadDir, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	out = runNode(ocRunner, filepath.Join(ocDeadDir, "index.js"), `{"prompt":"`+canary+`"}`)
	ocResp = nil
	if err := json.Unmarshal(out, &ocResp); err != nil || ocResp["outcome"] != "pass" {
		t.Fatalf("openclaw prompt hook must fail open on outage: %s err=%v", out, err)
	}

	// Two live hosts x hold + allow = four /scan-prompt calls with token auth.
	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 4 {
		t.Fatalf("expected four scan-prompt calls, got %d", len(recorded))
	}
	for i, c := range recorded {
		if c.path != "/scan-prompt" || c.auth != "Bearer node-prompt-secret" {
			t.Fatalf("call %d path=%q auth=%q", i, c.path, c.auth)
		}
		if _, ok := c.body["prompt"]; !ok {
			t.Fatalf("call %d missing prompt field: %+v", i, c.body)
		}
	}
	for _, generated := range []string{buildPiExtension(srv.URL, tokenFile), buildOpenClawIndex(srv.URL, tokenFile)} {
		if strings.Contains(generated, "node-prompt-secret") {
			t.Fatal("raw token leaked into generated node prompt hook")
		}
	}
}
