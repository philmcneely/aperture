package hooksinstall

import (
	"encoding/base64"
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

func TestVibeInstallLifecycleAndForeignPreservation(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".vibe", "hooks.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `# foreign header
[[hooks]]
name = "foreign-guard"
type = "pre_tool"
command = "echo foreign-hook"
timeout = 5.0
`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("vibe-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallVibe(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "# foreign header") || !strings.Contains(text, `name = "foreign-guard"`) || !strings.Contains(text, "echo foreign-hook") {
		t.Fatalf("foreign TOML lost: %s", text)
	}
	if strings.Contains(text, "vibe-install-secret") {
		t.Fatal("raw token embedded in hooks.toml")
	}
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if !strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) || !strings.Contains(text, encodedPrompt) {
		t.Fatalf("generated vibe hooks missing encoded endpoint/token file: %s", text)
	}
	if strings.Count(text, vibeBlockBegin) != 1 || strings.Count(text, vibeBlockEnd) != 1 ||
		!strings.Contains(text, `type = "pre_tool"`) || !strings.Contains(text, `strict = true`) ||
		!strings.Contains(text, `type = "pre_agent"`) || !strings.Contains(text, `match = "main"`) ||
		!strings.Contains(text, `strict = false`) {
		t.Fatalf("generated vibe TOML block wrong: %s", text)
	}
	if out, err := exec.LookPath("python3"); err == nil {
		_ = out
		parser := exec.Command("python3", "-c", `import json,sys,tomllib
with open(sys.argv[1],"rb") as f: doc=tomllib.load(f)
hooks=doc.get("hooks",[])
print(json.dumps([{k:h.get(k) for k in ("name","type","match","strict","timeout")} for h in hooks]))`, configPath)
		parsed, err := parser.CombinedOutput()
		if err != nil {
			t.Fatalf("generated hooks.toml is not valid TOML: %v %s", err, parsed)
		}
		var hooks []map[string]any
		if err := json.Unmarshal(parsed, &hooks); err != nil || len(hooks) != 3 {
			t.Fatalf("TOML hooks parse wrong: %v %s", err, parsed)
		}
		if hooks[0]["name"] != "foreign-guard" || hooks[1]["name"] != "aperture-pre-tool" || hooks[1]["strict"] != true ||
			hooks[2]["name"] != "aperture-pre-agent" || hooks[2]["match"] != "main" || hooks[2]["strict"] != false {
			t.Fatalf("TOML hook entries wrong: %+v", hooks)
		}
	}

	adapter := adapterByID(t, "vibe")
	status, err := adapter.Status(dir, InstallOptions{})
	if err != nil || !status.Installed || status.Path != configPath {
		t.Fatalf("vibe status after install: %+v err=%v", status, err)
	}
	if err := InstallVibe(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Count(string(data), vibeBlockBegin) != 1 ||
		strings.Count(string(data), `name = "aperture-pre-tool"`) != 1 ||
		strings.Count(string(data), `name = "aperture-pre-agent"`) != 1 {
		t.Fatalf("reinstall duplicated vibe hooks: %s", data)
	}

	if err := UninstallVibe(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	if strings.Contains(string(data), vibeBlockBegin) || strings.Contains(string(data), marker) {
		t.Fatalf("vibe hooks not removed: %s", data)
	}
	if !strings.Contains(string(data), `name = "foreign-guard"`) || !strings.Contains(string(data), "echo foreign-hook") {
		t.Fatalf("foreign config lost after uninstall: %s", data)
	}
	status, err = adapter.Status(dir, InstallOptions{})
	if err != nil || status.Installed {
		t.Fatalf("vibe status after uninstall: %+v err=%v", status, err)
	}
}

func TestVibeRefusesMalformedMarkerBlock(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "hooks.toml")
	seed := vibeBlockBegin + "\n[[hooks]]\nname=\"x\"\n"
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallVibe(configPath, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("unterminated vibe block must be refused")
	}
	got, _ := os.ReadFile(configPath)
	if string(got) != seed {
		t.Fatalf("malformed vibe config was modified: %s", got)
	}
}

func TestVibeGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("vibe-script-secret\n"), 0o600); err != nil {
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

	decisionCmd := buildVibeDecisionCommand(srv.URL, tokenFile)
	promptCmd := buildVibePromptCommand(srv.URL, tokenFile)
	if strings.Contains(decisionCmd, "vibe-script-secret") || strings.Contains(promptCmd, "vibe-script-secret") {
		t.Fatal("raw token embedded in generated vibe scripts")
	}

	denyOut, err := runGeneratedHook(t, decisionCmd, `{"hook_event_name":"pre_tool","tool_name":"file_system.bash","tool_input":{"command":"rm -rf /"},"tool_call_id":"call_v"}`)
	if err != nil {
		t.Fatalf("vibe deny script failed: %v out=%s", err, denyOut)
	}
	var denyResp map[string]any
	if err := json.Unmarshal(denyOut, &denyResp); err != nil {
		t.Fatalf("vibe deny output invalid: %q err=%v", denyOut, err)
	}
	if denyResp["decision"] != "deny" || !strings.Contains(denyResp["reason"].(string), "Aperture class:dangerous") {
		t.Fatalf("vibe deny response wrong: %s", denyOut)
	}

	allowOut, err := runGeneratedHook(t, decisionCmd, `{"tool_name":"file_system.bash","tool_input":{"command":"ls"}}`)
	if err != nil || strings.TrimSpace(string(allowOut)) != "" {
		t.Fatalf("vibe allow must stay quiet: err=%v out=%q", err, allowOut)
	}

	deadOut, err := runGeneratedHook(t, buildVibeDecisionCommand("http://127.0.0.1:1", tokenFile), `{"tool_name":"file_system.bash","tool_input":{"command":"ls"}}`)
	if err != nil {
		t.Fatalf("vibe unreachable script failed: %v out=%s", err, deadOut)
	}
	var deadResp map[string]any
	if err := json.Unmarshal(deadOut, &deadResp); err != nil {
		t.Fatalf("vibe unreachable output invalid: %q err=%v", deadOut, err)
	}
	if deadResp["decision"] != "deny" || !strings.Contains(strings.ToLower(deadResp["reason"].(string)), "fail closed") {
		t.Fatalf("vibe unreachable response wrong: %s", deadOut)
	}

	holdOut, err := runGeneratedHook(t, promptCmd, `{"hook_event_name":"pre_agent","agent_name":"main","prompt":"my canary prompt"}`)
	if err != nil {
		t.Fatalf("vibe prompt script failed: %v out=%s", err, holdOut)
	}
	var holdResp map[string]any
	if err := json.Unmarshal(holdOut, &holdResp); err != nil {
		t.Fatalf("vibe prompt output invalid: %q err=%v", holdOut, err)
	}
	if holdResp["decision"] != "deny" || !strings.Contains(holdResp["reason"].(string), "test_credential") ||
		!strings.Contains(holdResp["reason"].(string), "vault-push") || strings.Contains(string(holdOut), "canary") {
		t.Fatalf("vibe prompt hold response wrong: %s", holdOut)
	}
	if out, err := runGeneratedHook(t, promptCmd, `{"prompt":"please refactor auth"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("vibe prompt allow must stay quiet: err=%v out=%q", err, out)
	}
	if out, err := runGeneratedHook(t, buildVibePromptCommand("http://127.0.0.1:1", tokenFile), `{"prompt":"my canary prompt"}`); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("vibe prompt outage must fail open quietly: err=%v out=%q", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer vibe-script-secret" {
			t.Fatalf("vibe hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	if !strings.Contains(bodies, `"command"`) || !strings.Contains(bodies, "rm -rf /") {
		t.Fatalf("vibe decide request missing command: %s", bodies)
	}
}
