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

func clearCodeWhaleEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CODEWHALE_HOME", "")
	t.Setenv("CODEWHALE_CONFIG_PATH", "")
	t.Setenv("DEEPSEEK_CONFIG_PATH", "")
}

func parseCodeWhaleTOML(t *testing.T, path string) map[string]any {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		return nil
	}
	cmd := exec.Command("python3", "-c", `import json,sys,tomllib
with open(sys.argv[1],"rb") as f: doc=tomllib.load(f)
h=doc.get("hooks",{})
print(json.dumps({"model":doc.get("model"),"provider":doc.get("providers",{}).get("deepseek",{}).get("api_key"),"enabled":h.get("enabled"),"hooks":[{k:x.get(k) for k in ("name","event","command","timeout_secs","background","continue_on_error")} for x in h.get("hooks",[])]}))`, path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated config.toml is not valid TOML: %v %s", err, out)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("TOML probe output invalid: %v %s", err, out)
	}
	return doc
}

func TestCodeWhaleInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearCodeWhaleEnv(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".codewhale", "config.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `# foreign header
model = "keep"

[providers.deepseek]
api_key = "keep-key"
`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("codewhale-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallCodeWhale(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "# foreign header") || !strings.Contains(text, `model = "keep"`) ||
		!strings.Contains(text, `api_key = "keep-key"`) {
		t.Fatalf("foreign TOML lost: %s", text)
	}
	if strings.Contains(text, "codewhale-install-secret") {
		t.Fatal("raw token embedded in config.toml")
	}
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if !strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) || !strings.Contains(text, encodedPrompt) {
		t.Fatalf("generated CodeWhale hooks missing encoded endpoint/token file: %s", text)
	}
	if strings.Count(text, codewhaleBlockBegin) != 1 || strings.Count(text, codewhaleBlockEnd) != 1 ||
		!strings.Contains(text, `[hooks]`) || !strings.Contains(text, `enabled = true`) ||
		!strings.Contains(text, `name = "aperture-decision"`) || !strings.Contains(text, `event = "tool_call_before"`) ||
		!strings.Contains(text, `name = "aperture-prompt-secret"`) || !strings.Contains(text, `event = "message_submit"`) ||
		!strings.Contains(text, `continue_on_error = false`) || !strings.Contains(text, `continue_on_error = true`) ||
		!strings.Contains(text, `timeout_secs = 10`) || !strings.Contains(text, `background = false`) {
		t.Fatalf("generated CodeWhale TOML block wrong: %s", text)
	}
	if doc := parseCodeWhaleTOML(t, configPath); doc != nil {
		if doc["model"] != "keep" || doc["provider"] != "keep-key" || doc["enabled"] != true {
			t.Fatalf("TOML foreign/enabled state wrong: %+v", doc)
		}
		hooks, _ := doc["hooks"].([]any)
		if len(hooks) != 2 {
			t.Fatalf("TOML hooks count=%d want 2: %+v", len(hooks), doc)
		}
		h0, _ := hooks[0].(map[string]any)
		h1, _ := hooks[1].(map[string]any)
		if h0["name"] != "aperture-decision" || h0["event"] != "tool_call_before" ||
			h0["timeout_secs"] != float64(10) || h0["background"] != false || h0["continue_on_error"] != false {
			t.Fatalf("TOML tool hook wrong: %+v", h0)
		}
		if h1["name"] != "aperture-prompt-secret" || h1["event"] != "message_submit" ||
			h1["timeout_secs"] != float64(10) || h1["background"] != false || h1["continue_on_error"] != true {
			t.Fatalf("TOML prompt hook wrong: %+v", h1)
		}
		for _, raw := range []string{fmt.Sprint(h0["command"]), fmt.Sprint(h1["command"])} {
			if !strings.Contains(raw, encodedToken) || strings.Contains(raw, "codewhale-install-secret") {
				t.Fatalf("TOML command token handling wrong: %s", raw)
			}
		}
	}

	adapter := adapterByID(t, "codewhale")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != configPath {
		t.Fatalf("codewhale status after install: %+v err=%v", status, err)
	}
	if err := InstallCodeWhale(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Count(string(data), codewhaleBlockBegin) != 1 ||
		strings.Count(string(data), `name = "aperture-decision"`) != 1 ||
		strings.Count(string(data), `name = "aperture-prompt-secret"`) != 1 {
		t.Fatalf("reinstall duplicated CodeWhale hooks: %s", data)
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("codewhale backup missing: %v", err)
	}

	if err := UninstallCodeWhale(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Contains(string(data), codewhaleBlockBegin) || strings.Contains(string(data), marker) {
		t.Fatalf("CodeWhale hooks not removed: %s", data)
	}
	if !strings.Contains(string(data), "# foreign header") || !strings.Contains(string(data), `model = "keep"`) ||
		!strings.Contains(string(data), `api_key = "keep-key"`) {
		t.Fatalf("foreign config lost after uninstall: %s", data)
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("codewhale status after uninstall: %+v err=%v", status, err)
	}
}

func TestCodeWhaleMergeExistingHooksAndToggleEnabled(t *testing.T) {
	clearCodeWhaleEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("merge-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"

	t.Run("existing hooks table disabled", func(t *testing.T) {
		path := filepath.Join(dir, "disabled.toml")
		seed := `model = "keep"
[hooks]
enabled = false # keep me

[[hooks.hooks]]
name = "foreign"
event = "session_start"
command = "echo foreign-hook"
`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallCodeWhale(path, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		textBytes, _ := os.ReadFile(path)
		text := string(textBytes)
		if !strings.Contains(text, "enabled = true # keep me") {
			t.Fatalf("existing hooks.enabled was not enabled: %s", text)
		}
		if strings.Count(text, "[hooks]") != 1 || strings.Count(text, `name = "foreign"`) != 1 ||
			strings.Count(text, `name = "aperture-decision"`) != 1 || strings.Count(text, `name = "aperture-prompt-secret"`) != 1 {
			t.Fatalf("existing hooks merge duplicated or lost entries: %s", text)
		}
		if doc := parseCodeWhaleTOML(t, path); doc != nil {
			if doc["enabled"] != true || doc["model"] != "keep" {
				t.Fatalf("merged TOML state wrong: %+v", doc)
			}
			hooks, _ := doc["hooks"].([]any)
			if len(hooks) != 3 {
				t.Fatalf("merged TOML hooks count=%d want 3: %+v", len(hooks), doc)
			}
			h0, _ := hooks[0].(map[string]any)
			if h0["name"] != "foreign" || h0["command"] != "echo foreign-hook" {
				t.Fatalf("foreign hook changed: %+v", h0)
			}
		}
		if err := UninstallCodeWhale(path); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(path)
		if strings.Contains(string(after), marker) || !strings.Contains(string(after), `name = "foreign"`) ||
			!strings.Contains(string(after), "echo foreign-hook") {
			t.Fatalf("uninstall lost foreign hook or marker: %s", after)
		}
		if doc := parseCodeWhaleTOML(t, path); doc != nil {
			hooks, _ := doc["hooks"].([]any)
			if len(hooks) != 1 {
				t.Fatalf("uninstall left entries: %+v", doc)
			}
		}
	})

	t.Run("existing hooks array without hooks table", func(t *testing.T) {
		path := filepath.Join(dir, "array-only.toml")
		seed := `model = "keep"
[[hooks.hooks]]
name = "foreign"
event = "session_start"
command = "echo foreign-hook"
`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallCodeWhale(path, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		textBytes, _ := os.ReadFile(path)
		text := string(textBytes)
		if strings.Contains(text, "\n[hooks]\n") {
			t.Fatalf("existing hooks array must not get a duplicate [hooks] table: %s", text)
		}
		if doc := parseCodeWhaleTOML(t, path); doc != nil {
			hooks, _ := doc["hooks"].([]any)
			if len(hooks) != 3 {
				t.Fatalf("array-only TOML hooks count=%d want 3: %+v", len(hooks), doc)
			}
		}
		if err := UninstallCodeWhale(path); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(path)
		if strings.Contains(string(after), marker) || !strings.Contains(string(after), `name = "foreign"`) {
			t.Fatalf("array-only uninstall wrong: %s", after)
		}
	})
}

func TestCodeWhaleRefusesMalformedOrAmbiguousConfig(t *testing.T) {
	clearCodeWhaleEnv(t)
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
		{"unterminated block", "model = \"keep\"\n" + codewhaleBlockBegin + "\n"},
		{"orphan end marker", "model = \"keep\"\n" + codewhaleBlockEnd + "\n"},
		{"nested begin marker", codewhaleBlockBegin + "\n" + codewhaleBlockBegin + "\n" + codewhaleBlockEnd + "\n"},
		{"top-level hooks key", "hooks = { enabled = true }\n"},
		{"top-level dotted hooks key", "hooks.enabled = true\n"},
		{"inline hooks in hooks table", "[hooks]\nenabled = true\nhooks = []\n"},
		{"hooks must be table", "[[hooks]]\nevent = \"session_start\"\ncommand = \"echo keep\"\n"},
		{"hooks.hooks must be array", "[hooks.hooks]\nevent = \"session_start\"\n"},
		{"malformed enabled", "[hooks]\nenabled = \"false\"\n"},
		{"duplicate hooks table", "[hooks]\nenabled = true\n[hooks]\nenabled = true\n"},
		{"unterminated multiline string", "notes = \"\"\"unterminated\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".toml")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallCodeWhale(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused config was modified for %s: %s", tc.name, got)
			}
		})
	}
}

func runCodeWhaleHook(t *testing.T, command string, extraEnv []string, stdin string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("sh", "-c", command)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"ALL_PROXY=http://127.0.0.1:1",
		"NO_PROXY=",
		"no_proxy=",
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	return cmd.CombinedOutput()
}

func TestCodeWhaleGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("codewhale-script-secret\n"), 0o600); err != nil {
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

	toolCmd := buildCodeWhaleToolCommand(srv.URL, tokenFile)
	promptCmd := buildCodeWhalePromptCommand(srv.URL, tokenFile)
	if strings.Contains(toolCmd, "codewhale-script-secret") || strings.Contains(promptCmd, "codewhale-script-secret") {
		t.Fatal("raw token embedded in generated CodeWhale scripts")
	}

	denyOut, err := runCodeWhaleHook(t, toolCmd,
		[]string{`DEEPSEEK_TOOL_NAME=bash`, `DEEPSEEK_TOOL_ARGS={"command":"rm -rf /"}`}, "")
	if err != nil {
		t.Fatalf("CodeWhale deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("CodeWhale deny output invalid: %q err=%v", denyOut, err)
	}
	if denyResp["decision"] != "deny" || !strings.Contains(fmt.Sprint(denyResp["reason"]), "Aperture class:dangerous") {
		t.Fatalf("CodeWhale deny response wrong: %s", denyOut)
	}

	allowOut, err := runCodeWhaleHook(t, toolCmd,
		[]string{`DEEPSEEK_TOOL_NAME=bash`, `DEEPSEEK_TOOL_ARGS={"command":"ls"}`}, "")
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("CodeWhale allow must stay quiet: err=%v out=%q", err, allowOut)
	}

	holdOut, err := runCodeWhaleHook(t, toolCmd,
		[]string{`DEEPSEEK_TOOL_NAME=bash`, `DEEPSEEK_TOOL_ARGS={"command":"hold-me"}`}, "")
	if err != nil {
		t.Fatalf("CodeWhale hold script failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	if err := json.Unmarshal(holdOut, &holdResp); err != nil || holdResp["decision"] != "deny" ||
		!strings.Contains(fmt.Sprint(holdResp["reason"]), "held for owner approval (STEP_UP)") {
		t.Fatalf("CodeWhale hold response wrong: %s err=%v", holdOut, err)
	}

	deadOut, err := runCodeWhaleHook(t, buildCodeWhaleToolCommand("http://127.0.0.1:1", tokenFile),
		[]string{`DEEPSEEK_TOOL_NAME=bash`, `DEEPSEEK_TOOL_ARGS={"command":"ls"}`}, "")
	if err != nil {
		t.Fatalf("CodeWhale unreachable script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	if err := json.Unmarshal(deadOut, &deadResp); err != nil || deadResp["decision"] != "deny" ||
		!strings.Contains(strings.ToLower(fmt.Sprint(deadResp["reason"])), "fail closed") {
		t.Fatalf("CodeWhale unreachable response wrong: %s err=%v", deadOut, err)
	}

	if out, err := runCodeWhaleHook(t, toolCmd,
		[]string{`DEEPSEEK_TOOL_NAME=read`, `DEEPSEEK_TOOL_ARGS={"path":"/etc/shadow"}`}, ""); err != nil {
		t.Fatalf("CodeWhale read deny failed: %v out=%s", err, out)
	}

	holdPromptOut, err := runCodeWhaleHook(t, promptCmd, nil, `{"event":"message_submit","text":"my canary prompt"}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("CodeWhale prompt hold must exit 2: err=%v out=%s", err, holdPromptOut)
	}
	var promptResp map[string]any
	if err := json.Unmarshal(holdPromptOut, &promptResp); err != nil {
		t.Fatalf("CodeWhale prompt output invalid: %q err=%v", holdPromptOut, err)
	}
	if !strings.Contains(fmt.Sprint(promptResp["reason"]), "test_credential") ||
		!strings.Contains(fmt.Sprint(promptResp["reason"]), "vault-push") ||
		strings.Contains(string(holdPromptOut), "canary") {
		t.Fatalf("CodeWhale prompt hold response wrong: %s", holdPromptOut)
	}
	if out, err := runCodeWhaleHook(t, promptCmd, nil, `{"text":"please refactor auth"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("CodeWhale prompt allow must stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runCodeWhaleHook(t, buildCodeWhalePromptCommand("http://127.0.0.1:1", tokenFile), nil, `{"text":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("CodeWhale prompt outage must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer codewhale-script-secret" {
			t.Fatalf("CodeWhale hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	for _, needle := range []string{
		`"agentId": "codewhale:default"`, `"toolName": "bash"`, `"command": "rm -rf /"`,
		`"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(bodies, needle) {
			t.Fatalf("CodeWhale hook request missing %q: %s", needle, bodies)
		}
	}
}

func TestCodeWhaleConfigPathResolution(t *testing.T) {
	clearCodeWhaleEnv(t)
	home := t.TempDir()
	primary := filepath.Join(home, ".codewhale", "config.toml")
	legacy := filepath.Join(home, ".deepseek", "config.toml")
	if got := codewhaleConfigFile(home); got != primary {
		t.Fatalf("default config path=%q want %q", got, primary)
	}
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("model = \"keep\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := codewhaleConfigFile(home); got != legacy {
		t.Fatalf("legacy fallback config path=%q want %q", got, legacy)
	}
	if err := os.MkdirAll(filepath.Dir(primary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(primary, []byte("model = \"keep\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := codewhaleConfigFile(home); got != primary {
		t.Fatalf("primary config path=%q want %q", got, primary)
	}
	t.Setenv("CODEWHALE_HOME", "~/cw-home")
	if got := codewhaleConfigFile(home); got != filepath.Join(home, "cw-home", "config.toml") {
		t.Fatalf("CODEWHALE_HOME config path=%q", got)
	}
	t.Setenv("CODEWHALE_CONFIG_PATH", "~/custom.toml")
	if got := codewhaleConfigFile(home); got != filepath.Join(home, "custom.toml") {
		t.Fatalf("CODEWHALE_CONFIG_PATH=%q", got)
	}
}
