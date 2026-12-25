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

func clearJcodeEnv(t *testing.T) {
	t.Helper()
	t.Setenv("JCODE_HOME", "")
}

func parseJcodeTOML(t *testing.T, path string) map[string]any {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		return nil
	}
	cmd := exec.Command("python3", "-c", `import json,sys,tomllib
with open(sys.argv[1],"rb") as f: doc=tomllib.load(f)
print(json.dumps({"model":doc.get("model"),"hooks":doc.get("hooks",{})}))`, path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated jcode config is not valid TOML: %v %s", err, out)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("jcode TOML probe invalid: %v %s", err, out)
	}
	return doc
}

func TestJcodeInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearJcodeEnv(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".jcode", "config.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `# foreign jcode config
model = "keep"

[hooks]
turn_end = "echo turn-keep"
pre_tool_timeout_ms = 7000
`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("jcode-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallJcode(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "jcode-install-secret") || !strings.Contains(text, "# foreign jcode config") ||
		!strings.Contains(text, `model = "keep"`) || !strings.Contains(text, `turn_end = "echo turn-keep"`) ||
		!strings.Contains(text, `pre_tool_timeout_ms = 7000`) {
		t.Fatalf("jcode config foreign content lost: %s", text)
	}
	if strings.Count(text, "[hooks]") != 1 || strings.Count(text, jcodeBlockBegin) != 1 || strings.Count(text, jcodeBlockEnd) != 1 ||
		!strings.Contains(text, `pre_tool = "python3 \"`) || !strings.Contains(text, "aperture_pre_tool.py") {
		t.Fatalf("jcode config hook block wrong: %s", text)
	}
	scriptPath := filepath.Join(filepath.Dir(configPath), "hooks", "aperture_pre_tool.py")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	scriptText := string(script)
	if strings.Contains(scriptText, "jcode-install-secret") || !containsMarker(scriptText) {
		t.Fatal("jcode script token/marker wrong")
	}
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	if !strings.Contains(scriptText, encodedEndpoint) || !strings.Contains(scriptText, encodedToken) {
		t.Fatalf("jcode script missing encoded endpoint/token file: %s", scriptText)
	}
	if doc := parseJcodeTOML(t, configPath); doc != nil {
		if doc["model"] != "keep" {
			t.Fatalf("jcode model lost: %+v", doc)
		}
		hooks, _ := doc["hooks"].(map[string]any)
		if hooks["turn_end"] != "echo turn-keep" || hooks["pre_tool_timeout_ms"] != float64(7000) {
			t.Fatalf("jcode foreign hooks lost: %+v", hooks)
		}
		cmd, _ := hooks["pre_tool"].(string)
		if !strings.HasPrefix(cmd, "python3 ") || !strings.Contains(cmd, jcodeHookArg(scriptPath)) {
			t.Fatalf("jcode pre_tool command wrong: %q", cmd)
		}
	}
	adapter := adapterByID(t, "jcode")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != configPath {
		t.Fatalf("jcode status after install: %+v err=%v", status, err)
	}
	if err := InstallJcode(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Count(string(data), jcodeBlockBegin) != 1 || strings.Count(string(data), "[hooks]") != 1 {
		t.Fatalf("reinstall duplicated jcode hooks: %s", data)
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("jcode backup missing: %v", err)
	}
	if err := UninstallJcode(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) || !strings.Contains(text, `model = "keep"`) ||
		!strings.Contains(text, `turn_end = "echo turn-keep"`) || !strings.Contains(text, `pre_tool_timeout_ms = 7000`) {
		t.Fatalf("jcode uninstall lost foreign config: %s", text)
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatal("jcode uninstall left hook script")
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("jcode status after uninstall: %+v err=%v", status, err)
	}
}

func TestJcodeInstallCreatesFreshHooksTable(t *testing.T) {
	clearJcodeEnv(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte("model = \"keep\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallJcode(configPath, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	if doc := parseJcodeTOML(t, configPath); doc != nil {
		hooks, _ := doc["hooks"].(map[string]any)
		cmd, _ := hooks["pre_tool"].(string)
		if cmd == "" || doc["model"] != "keep" {
			t.Fatalf("fresh jcode config wrong: %+v", doc)
		}
	}
	if err := UninstallJcode(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(configPath)
	if strings.Contains(string(data), marker) || !strings.Contains(string(data), `model = "keep"`) {
		t.Fatalf("fresh jcode uninstall wrong: %s", data)
	}
}

func TestJcodeRefusesMalformedOrConflictingConfig(t *testing.T) {
	clearJcodeEnv(t)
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
		{"unterminated block", "model = \"keep\"\n" + jcodeBlockBegin + "\n"},
		{"orphan end marker", "model = \"keep\"\n" + jcodeBlockEnd + "\n"},
		{"existing pre_tool", "[hooks]\npre_tool = \"echo foreign\"\n"},
		{"top-level hooks key", "hooks = { pre_tool = \"echo foreign\" }\n"},
		{"hooks must be table", "[[hooks]]\npre_tool = \"echo foreign\"\n"},
		{"hooks subtable", "[hooks.other]\nx = 1\n"},
		{"duplicate hooks table", "[hooks]\n[hooks]\n"},
		{"unterminated multiline string", "notes = \"\"\"unterminated\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".toml")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallJcode(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused jcode config was modified for %s: %s", tc.name, got)
			}
		})
	}
	t.Run("foreign script", func(t *testing.T) {
		path := filepath.Join(dir, "foreign-script.toml")
		if err := os.WriteFile(path, []byte("model = \"keep\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		scriptPath := jcodeHookScriptPath(path)
		if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(scriptPath, []byte("#!/usr/bin/env python3\n# foreign script\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallJcode(path, endpoint, tokenFile); err == nil {
			t.Fatal("foreign jcode script must be refused")
		}
		if err := UninstallJcode(path); err == nil {
			t.Fatal("foreign jcode script must not be removed")
		}
		got, _ := os.ReadFile(scriptPath)
		if !strings.Contains(string(got), "foreign script") {
			t.Fatalf("foreign jcode script modified: %s", got)
		}
		cfg, _ := os.ReadFile(path)
		if string(cfg) != "model = \"keep\"\n" {
			t.Fatalf("foreign script refusal modified config: %s", cfg)
		}
	})
}

func TestJcodeGeneratedHookScript(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("jcode-script-secret\n"), 0o600); err != nil {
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
		switch req["command"] {
		case "ls":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	configPath := filepath.Join(dir, "config.toml")
	if err := InstallJcode(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	scriptPath := jcodeHookScriptPath(configPath)
	script, _ := os.ReadFile(scriptPath)
	if strings.Contains(string(script), "jcode-script-secret") {
		t.Fatal("raw token embedded in jcode script")
	}
	runHook := func(path, tool, stdin string) ([]byte, error) {
		cmd := exec.Command("python3", path)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=http://127.0.0.1:1",
			"HTTPS_PROXY=http://127.0.0.1:1",
			"ALL_PROXY=http://127.0.0.1:1",
			"NO_PROXY=", "no_proxy=",
			"JCODE_HOOK_EVENT=pre_tool",
			"JCODE_HOOK_TOOL_NAME="+tool,
		)
		return cmd.CombinedOutput()
	}
	denyOut, err := runHook(scriptPath, "bash", `{"command":"rm -rf /"}`)
	if err != nil {
		t.Fatalf("jcode deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("jcode deny output invalid: %q err=%v", denyOut, err)
	}
	hso, _ := denyResp["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(hso["permissionDecisionReason"]), "Aperture class:dangerous") {
		t.Fatalf("jcode deny response wrong: %s", denyOut)
	}
	if out, err := runHook(scriptPath, "bash", `{"command":"ls"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("jcode allow must stay quiet: err=%v out=%q", err, out)
	}
	holdOut, err := runHook(scriptPath, "bash", `{"command":"hold-me"}`)
	if err != nil {
		t.Fatalf("jcode hold script failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	json.Unmarshal(holdOut, &holdResp)
	holdHSO, _ := holdResp["hookSpecificOutput"].(map[string]any)
	if holdHSO["permissionDecision"] != "deny" || !strings.Contains(fmt.Sprint(holdHSO["permissionDecisionReason"]), "STEP_UP") {
		t.Fatalf("jcode hold response wrong: %s", holdOut)
	}
	if out, err := runHook(scriptPath, "read", `{"file_path":"/etc/shadow"}`); err != nil {
		t.Fatalf("jcode read deny failed: %v out=%s", err, out)
	}

	deadConfig := filepath.Join(dir, "dead", "config.toml")
	if err := InstallJcode(deadConfig, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	deadOut, err := runHook(jcodeHookScriptPath(deadConfig), "bash", `{"command":"ls"}`)
	if err != nil {
		t.Fatalf("jcode unreachable script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	json.Unmarshal(deadOut, &deadResp)
	deadHSO, _ := deadResp["hookSpecificOutput"].(map[string]any)
	if deadHSO["permissionDecision"] != "deny" || !strings.Contains(strings.ToLower(fmt.Sprint(deadHSO["permissionDecisionReason"])), "fail closed") {
		t.Fatalf("jcode unreachable response wrong: %s", deadOut)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer jcode-script-secret" {
			t.Fatalf("jcode hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	for _, needle := range []string{
		`"agentId": "jcode:default"`, `"toolName": "bash"`, `"command": "rm -rf /"`,
		`"targetPath": "/etc/shadow"`,
	} {
		if !strings.Contains(bodies, needle) {
			t.Fatalf("jcode hook request missing %q: %s", needle, bodies)
		}
	}
}

func TestJcodeConfigPathResolution(t *testing.T) {
	clearJcodeEnv(t)
	home := t.TempDir()
	if got := jcodeConfigFile(home); got != filepath.Join(home, ".jcode", "config.toml") {
		t.Fatalf("default jcode config path=%q", got)
	}
	custom := filepath.Join(home, "custom-jcode")
	t.Setenv("JCODE_HOME", custom)
	if got := jcodeConfigFile(home); got != filepath.Join(custom, "config.toml") {
		t.Fatalf("JCODE_HOME config path=%q", got)
	}
	t.Setenv("JCODE_HOME", "~/tilde-jcode")
	if got := jcodeConfigFile(home); got != filepath.Join(home, "tilde-jcode", "config.toml") {
		t.Fatalf("tilde JCODE_HOME config path=%q", got)
	}
}
