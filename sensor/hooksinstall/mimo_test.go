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

func clearMimoEnv(t *testing.T) {
	t.Helper()
	t.Setenv("MIMOCODE_HOME", "")
	t.Setenv("MIMOCODE_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
}

func TestMimoAdapterLifecycleAndRefusals(t *testing.T) {
	clearMimoEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("mimo-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginsDir := filepath.Join(dir, "mimo-plugin")
	if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(pluginsDir, "foreign.ts")
	if err := os.WriteFile(foreign, []byte("// keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "mimo")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: pluginsDir,
	}
	pluginPath := filepath.Join(pluginsDir, mimoPluginFile)
	before := pathSnapshot(t, pluginsDir)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("mimo dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, pluginsDir); before != after {
		t.Fatal("mimo dry-run wrote plugin")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("mimo install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("mimo repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790"))
	if !containsMarker(text) || strings.Contains(text, "mimo-secret-token") ||
		!strings.Contains(text, encodedToken) || !strings.Contains(text, encodedEndpoint) ||
		!strings.Contains(text, `"/scan-prompt"`) || !strings.Contains(text, `"/decide"`) ||
		!strings.Contains(text, `id: "aperture-policy"`) ||
		!strings.Contains(text, `"tool.execute.before"`) || !strings.Contains(text, `"session.userQuery.pre"`) {
		t.Fatalf("mimo plugin content wrong: %s", text)
	}
	if strings.Contains(text, `"http://127.0.0.1:8790"`) {
		t.Fatal("mimo plugin must encode endpoint literal")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded || status.Path != pluginsDir {
		t.Fatalf("mimo status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("mimo uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatal("mimo uninstall left plugin behind")
	}
	if data, err := os.ReadFile(foreign); err != nil || string(data) != "// keep\n" {
		t.Fatalf("mimo uninstall touched foreign plugin: %v %q", err, data)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("mimo still reports installed after uninstall")
	}

	foreignDir := filepath.Join(dir, "mimo-foreign")
	if err := os.MkdirAll(foreignDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(foreignDir, mimoPluginFile)
	if err := os.WriteFile(owned, []byte("// user plugin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installMimoOpt(foreignDir, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("foreign mimo plugin must be refused")
	}
	if err := UninstallMimo(foreignDir); err == nil {
		t.Fatal("foreign mimo plugin must not be removed")
	}
	if data, _ := os.ReadFile(owned); string(data) != "// user plugin\n" {
		t.Fatal("foreign mimo plugin was modified")
	}
	if err := UninstallMimo(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing mimo plugin uninstall should be a no-op: %v", err)
	}
	t.Run("symlinked plugin file refused", func(t *testing.T) {
		linkDir := filepath.Join(dir, "mimo-link")
		if err := os.MkdirAll(linkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "outside.ts")
		if err := os.WriteFile(target, []byte("// outside\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(linkDir, mimoPluginFile)); err != nil {
			t.Fatal(err)
		}
		if err := InstallMimo(linkDir, "http://127.0.0.1:8790", tokenFile); err == nil {
			t.Fatal("symlinked mimo plugin must be refused")
		}
		if err := UninstallMimo(linkDir); err == nil {
			t.Fatal("symlinked mimo plugin must not be removed")
		}
		if got, _ := os.ReadFile(target); string(got) != "// outside\n" {
			t.Fatalf("symlink target modified: %q", got)
		}
	})
	t.Run("symlinked plugin dir refused", func(t *testing.T) {
		realDir := filepath.Join(dir, "mimo-real-plugin")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "mimo-plugin-link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallMimo(link, "http://127.0.0.1:8790", tokenFile); err == nil {
			t.Fatal("symlinked mimo plugin directory must be refused")
		}
		if _, err := os.Stat(filepath.Join(realDir, mimoPluginFile)); !os.IsNotExist(err) {
			t.Fatal("symlinked plugin directory target modified")
		}
	})
}

func TestMimoPluginEncodesLiteralPaths(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	plugin := buildMimoPlugin(unsafeEndpoint, winToken)
	if strings.Contains(plugin, `C:\Users`) || strings.Contains(plugin, "O'Brien") ||
		strings.Contains(plugin, unsafeEndpoint) || strings.Contains(plugin, "a'b") {
		t.Fatal("mimo plugin embeds unsafe raw path or endpoint")
	}
	for _, needle := range []string{jsB64String(winToken), jsB64String(unsafeEndpoint)} {
		if !strings.Contains(plugin, needle) {
			t.Fatalf("mimo plugin missing encoded literal %q", needle)
		}
	}
}

func TestMimoPluginRuntime(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	clearMimoEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("mimo-script-secret\n"), 0o600); err != nil {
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
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: decoded})
		mu.Unlock()
		if r.URL.Path == "/scan-prompt" {
			if decoded["prompt"] == "please refactor auth" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"github_pat"}})
			}
			return
		}
		cmd, _ := decoded["command"].(string)
		if strings.Contains(cmd, "rm -rf") {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
			return
		}
		if strings.Contains(cmd, "hold-me") {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "policy:command"})
			return
		}
		if tool, _ := decoded["toolName"].(string); tool == "apply_patch" {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:edit"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
	}))
	defer srv.Close()

	runner := filepath.Join(dir, "run-mimo.mjs")
	if err := os.WriteFile(runner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const hooks = await mod.default.server({});
const handler = process.argv[3];
const input = JSON.parse(process.argv[4]);
const output = JSON.parse(process.argv[5]);
let threw = "";
try { await hooks[handler](input, output); }
catch (e) { threw = e && e.message ? String(e.message) : String(e); }
process.stdout.write(JSON.stringify({ threw, output }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(module, handler, input, output string) map[string]any {
		t.Helper()
		cmd := exec.Command(node, runner, module, handler, input, output)
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1",
			"NO_PROXY=", "no_proxy=",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("mimo plugin runner failed: %v out=%s", err, out)
		}
		var resp map[string]any
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("mimo plugin runner output invalid: %q err=%v", out, err)
		}
		return resp
	}
	moduleFor := func(name, endpoint string) string {
		t.Helper()
		pluginsDir := filepath.Join(dir, name)
		if err := InstallMimo(pluginsDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(pluginsDir, mimoPluginFile))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "mimo-script-secret") {
			t.Fatal("raw token embedded in generated mimo plugin")
		}
		return filepath.Join(pluginsDir, mimoPluginFile)
	}

	live := moduleFor("mimo-live", srv.URL)
	deny := run(live, "tool.execute.before", `{"tool":"bash"}`, `{"args":{"command":"rm -rf /"}}`)
	if threw := toTestString(deny["threw"]); !strings.Contains(threw, "Aperture class:dangerous") {
		t.Fatalf("mimo deny must throw block reason, got %+v", deny)
	}
	if out, _ := deny["output"].(map[string]any); out["cancel"] != true || !strings.Contains(toTestString(out["cancelReason"]), "Aperture class:dangerous") {
		t.Fatalf("mimo deny must set output.cancel/cancelReason: %+v", deny)
	}
	hold := run(live, "tool.execute.before", `{"tool":"bash"}`, `{"args":{"command":"hold-me"}}`)
	if threw := toTestString(hold["threw"]); !strings.Contains(threw, "STEP_UP") {
		t.Fatalf("mimo hold must throw STEP_UP reason, got %+v", hold)
	}
	allow := run(live, "tool.execute.before", `{"tool":"bash"}`, `{"args":{"command":["bash","-lc","echo hi"]}}`)
	if toTestString(allow["threw"]) != "" {
		t.Fatalf("mimo allow must not throw, got %+v", allow)
	}
	if out, _ := allow["output"].(map[string]any); out["cancel"] == true {
		t.Fatalf("mimo allow must not cancel: %+v", allow)
	}
	patch := run(live, "tool.execute.before", `{"tool":"apply_patch"}`, `{"args":{"patch_text":"*** Begin Patch\n*** Update File: /repo/a.ts\n*** End Patch"}}`)
	if threw := toTestString(patch["threw"]); !strings.Contains(threw, "Aperture class:edit") {
		t.Fatalf("mimo apply_patch deny wrong: %+v", patch)
	}
	dead := moduleFor("mimo-dead", "http://127.0.0.1:1")
	deadTool := run(dead, "tool.execute.before", `{"tool":"bash"}`, `{"args":{"command":"ls"}}`)
	if threw := strings.ToLower(toTestString(deadTool["threw"])); !strings.Contains(threw, "fail closed") {
		t.Fatalf("mimo wire outage must fail closed: %+v", deadTool)
	}
	if out, _ := deadTool["output"].(map[string]any); out["cancel"] != true {
		t.Fatalf("mimo wire outage must set cancel: %+v", deadTool)
	}

	promptHold := run(live, "session.userQuery.pre", `{"query":"my canary prompt"}`, `{}`)
	if toTestString(promptHold["threw"]) != "" {
		t.Fatalf("mimo prompt hold must not throw: %+v", promptHold)
	}
	if out, _ := promptHold["output"].(map[string]any); out["cancel"] != true ||
		!strings.Contains(toTestString(out["cancelReason"]), "github_pat") ||
		!strings.Contains(toTestString(out["cancelReason"]), "vault-push") ||
		strings.Contains(toTestString(out["cancelReason"]), "canary") {
		t.Fatalf("mimo prompt hold response wrong: %+v", promptHold)
	}
	promptClean := run(live, "session.userQuery.pre", `{"query":"please refactor auth"}`, `{}`)
	if toTestString(promptClean["threw"]) != "" {
		t.Fatalf("mimo prompt clean must not throw: %+v", promptClean)
	}
	if out, _ := promptClean["output"].(map[string]any); out["cancel"] == true {
		t.Fatalf("mimo prompt clean must not cancel: %+v", promptClean)
	}
	deadPrompt := run(dead, "session.userQuery.pre", `{"query":"my canary prompt"}`, `{}`)
	if toTestString(deadPrompt["threw"]) != "" {
		t.Fatalf("mimo prompt outage must fail open, got %+v", deadPrompt)
	}
	if out, _ := deadPrompt["output"].(map[string]any); out["cancel"] == true {
		t.Fatalf("mimo prompt outage must not cancel: %+v", deadPrompt)
	}

	mu.Lock()
	defer mu.Unlock()
	seenPrompt := false
	for _, c := range calls {
		if c.auth != "Bearer mimo-script-secret" {
			t.Fatalf("mimo plugin did not read token file: %+v", c)
		}
		if c.path == "/scan-prompt" {
			if c.body["prompt"] != "my canary prompt" && c.body["prompt"] != "please refactor auth" {
				t.Fatalf("mimo prompt body wrong: %+v", c)
			}
			seenPrompt = true
		}
		if c.body["agentId"] != nil && c.body["agentId"] != "mimo-code:default" {
			t.Fatalf("mimo agentId wrong: %+v", c.body)
		}
	}
	if !seenPrompt {
		t.Fatalf("mimo prompt endpoint not called: %+v", calls)
	}
	var bodies []string
	for _, c := range calls {
		blob, _ := json.Marshal(c.body)
		bodies = append(bodies, c.path+" "+string(blob))
	}
	joined := strings.Join(bodies, "\n")
	for _, needle := range []string{
		`"toolName":"bash"`, `"command":"rm -rf /"`, `"command":"hold-me"`, `"command":"echo hi"`,
		`"toolName":"apply_patch"`, `"targetPath":"/repo/a.ts"`,
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("mimo hook request missing %q: %s", needle, joined)
		}
	}
	if strings.Contains(joined, "mimo-script-secret") {
		t.Fatal("mimo hook sent raw token in request body")
	}
}

func TestMimoConfigPathResolution(t *testing.T) {
	clearMimoEnv(t)
	home := t.TempDir()
	if got := mimoPluginDir(home); got != filepath.Join(home, ".config", "mimocode", "plugin") {
		t.Fatalf("default mimo plugin dir=%q", got)
	}
	xdg := filepath.Join(home, "xdg-config")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got := mimoPluginDir(home); got != filepath.Join(xdg, "mimocode", "plugin") {
		t.Fatalf("XDG_CONFIG_HOME mimo plugin dir=%q", got)
	}
	extra := filepath.Join(home, "mimo-extra")
	t.Setenv("MIMOCODE_CONFIG_DIR", extra)
	if got := mimoPluginDir(home); got != filepath.Join(extra, "plugin") {
		t.Fatalf("MIMOCODE_CONFIG_DIR mimo plugin dir=%q", got)
	}
	mimoHome := filepath.Join(home, "mimo-home")
	t.Setenv("MIMOCODE_HOME", mimoHome)
	if got := mimoPluginDir(home); got != filepath.Join(mimoHome, "config", "plugin") {
		t.Fatalf("MIMOCODE_HOME mimo plugin dir=%q", got)
	}
	t.Setenv("MIMOCODE_HOME", "relative-home")
	if got := mimoPluginDir(home); got != filepath.Join(extra, "plugin") {
		t.Fatalf("relative MIMOCODE_HOME should be ignored by adapter path resolution: %q", got)
	}
}
