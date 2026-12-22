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

func TestAmpAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("amp-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginsDir := filepath.Join(dir, "amp-plugins")
	if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(pluginsDir, "foreign.ts")
	if err := os.WriteFile(foreign, []byte("// keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "amp")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: pluginsDir,
	}
	pluginPath := filepath.Join(pluginsDir, ampPluginFile)
	before := pathSnapshot(t, pluginsDir)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("amp dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, pluginsDir); before != after {
		t.Fatal("amp dry-run wrote plugin")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("amp install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("amp repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !containsMarker(text) ||
		strings.Contains(text, "amp-secret-token") ||
		!strings.Contains(text, jsB64String(tokenFile)) ||
		!strings.Contains(text, `amp.on("tool.call"`) ||
		!strings.Contains(text, `amp.on("agent.start"`) {
		t.Fatalf("amp plugin content wrong: %s", text)
	}
	if strings.Contains(text, `"http://127.0.0.1:8790"`) {
		t.Fatal("amp plugin must encode endpoint literal")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("amp status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("amp uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatal("amp uninstall left plugin behind")
	}
	if data, err := os.ReadFile(foreign); err != nil || string(data) != "// keep\n" {
		t.Fatalf("amp uninstall touched foreign plugin: %v %q", err, data)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("amp still reports installed after uninstall")
	}

	// Foreign plugin at the owned path is refused untouched.
	foreignDir := filepath.Join(dir, "amp-foreign")
	if err := os.MkdirAll(foreignDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(foreignDir, ampPluginFile)
	if err := os.WriteFile(owned, []byte("// user plugin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installAmpOpt(foreignDir, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("foreign amp plugin must be refused")
	}
	if err := UninstallAmp(foreignDir); err == nil {
		t.Fatal("foreign amp plugin must not be removed")
	}
	if data, _ := os.ReadFile(owned); string(data) != "// user plugin\n" {
		t.Fatal("foreign amp plugin was modified")
	}
	if err := UninstallAmp(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing amp plugin uninstall should be a no-op: %v", err)
	}
}

func TestAmpPluginEncodesLiteralPaths(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	plugin := buildAmpPlugin(unsafeEndpoint, winToken)
	if strings.Contains(plugin, `C:\Users`) || strings.Contains(plugin, "O'Brien") ||
		strings.Contains(plugin, unsafeEndpoint) || strings.Contains(plugin, "a'b") {
		t.Fatal("amp plugin embeds unsafe raw path or endpoint")
	}
	for _, needle := range []string{jsB64String(winToken), jsB64String(unsafeEndpoint)} {
		if !strings.Contains(plugin, needle) {
			t.Fatalf("amp plugin missing encoded literal %q", needle)
		}
	}
}

func TestAmpPluginRuntime(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("amp-secret-token\n"), 0o600); err != nil {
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
		if r.URL.Path == "/decide" {
			if cmd, _ := decoded["command"].(string); strings.Contains(cmd, "rm -rf") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		if prompt, _ := decoded["prompt"].(string); prompt == "please refactor auth" {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"},
		})
	}))
	defer srv.Close()

	runner := filepath.Join(dir, "run-amp.mjs")
	if err := os.WriteFile(runner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const handlers = {};
const mockAmp = {
  helpers: {
    shellCommandFromToolCall: (event) => event && event.tool === "shell_command" && event.input && typeof event.input.command === "string" ? { command: event.input.command } : null,
  },
  on: (name, fn) => { handlers[name] = fn; },
};
mod.default(mockAmp);
let canceled = false;
const notes = [];
const ctx = {
  thread: { id: "T-1", cancel: async () => { canceled = true; } },
  ui: { notify: async (message) => { notes.push(message); } },
};
const event = JSON.parse(process.argv[3]);
const result = await handlers[process.argv[4]](event, ctx);
process.stdout.write(JSON.stringify({ result: result === undefined ? null : result, canceled, notes }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleFor := func(name, endpoint string) string {
		t.Helper()
		pluginsDir := filepath.Join(dir, name)
		if err := InstallAmp(pluginsDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(pluginsDir, ampPluginFile))
		if err != nil {
			t.Fatal(err)
		}
		modulePath := filepath.Join(dir, name+".mjs")
		if err := os.WriteFile(modulePath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return modulePath
	}
	type runResult struct {
		Result   map[string]any `json:"result"`
		Canceled bool           `json:"canceled"`
		Notes    []string       `json:"notes"`
	}
	run := func(modulePath, handler, payload string) runResult {
		t.Helper()
		cmd := exec.Command(node, runner, modulePath, payload, handler)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("amp %s failed: %v out=%s", handler, err, out)
		}
		var got runResult
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("amp %s output invalid: %s err=%v", handler, out, err)
		}
		return got
	}

	live := moduleFor("amp-live", srv.URL)
	got := run(live, "tool.call", `{"tool":"shell_command","toolUseID":"tu1","input":{"command":"rm -rf /"},"thread":{"id":"T-1"}}`)
	if got.Result["action"] != "reject-and-continue" || !strings.Contains(resultMessage(got.Result), "Aperture class:dangerous") || got.Canceled || len(got.Notes) != 0 {
		t.Fatalf("amp tool deny wrong: %+v", got)
	}
	got = run(live, "tool.call", `{"tool":"Read","toolUseID":"tu2","input":{"file_path":"/tmp/proj/notes.txt"},"thread":{"id":"T-1"}}`)
	if got.Result["action"] != "allow" {
		t.Fatalf("amp tool allow wrong: %+v", got)
	}

	const canary = "amp-canary-prompt-123"
	got = run(live, "agent.start", `{"message":"`+canary+`","thread":{"id":"T-1"}}`)
	if !got.Canceled || len(got.Notes) != 1 {
		t.Fatalf("amp secret prompt must cancel with one note: %+v", got)
	}
	note := got.Notes[0]
	if !strings.Contains(note, "test_credential") || !strings.Contains(note, "vault-push") || strings.Contains(note, canary) {
		t.Fatalf("amp prompt note wrong: %q", note)
	}
	got = run(live, "agent.start", `{"message":"please refactor auth","thread":{"id":"T-1"}}`)
	if got.Canceled || len(got.Notes) != 0 {
		t.Fatalf("amp clean prompt must proceed: %+v", got)
	}

	dead := moduleFor("amp-dead", "http://127.0.0.1:1")
	got = run(dead, "tool.call", `{"tool":"shell_command","toolUseID":"tu3","input":{"command":"rm -rf /"},"thread":{"id":"T-1"}}`)
	if got.Result["action"] != "reject-and-continue" || !strings.Contains(resultMessage(got.Result), "fail closed") {
		t.Fatalf("amp tool outage must fail closed: %+v", got)
	}
	got = run(dead, "agent.start", `{"message":"`+canary+`","thread":{"id":"T-1"}}`)
	if got.Canceled || len(got.Notes) != 0 {
		t.Fatalf("amp prompt outage must fail open: %+v", got)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 4 {
		t.Fatalf("expected 4 amp endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.auth != "Bearer amp-secret-token" {
			t.Fatalf("amp hook auth=%q", c.auth)
		}
		if c.path != "/decide" && c.path != "/scan-prompt" {
			t.Fatalf("unexpected amp hook path %q", c.path)
		}
	}
	if recorded[0].path != "/decide" || recorded[0].body["agentId"] != "amp:default" ||
		recorded[0].body["toolName"] != "shell_command" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("amp tool request body wrong: %+v", recorded[0])
	}
	if recorded[1].path != "/decide" || recorded[1].body["toolName"] != "Read" ||
		recorded[1].body["command"] != "" || recorded[1].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("amp target request body wrong: %+v", recorded[1])
	}
	if recorded[2].path != "/scan-prompt" || recorded[2].body["prompt"] != canary {
		t.Fatalf("amp prompt request body wrong: %+v", recorded[2])
	}
	if recorded[3].path != "/scan-prompt" || recorded[3].body["prompt"] != "please refactor auth" {
		t.Fatalf("amp clean prompt request body wrong: %+v", recorded[3])
	}
}

func resultMessage(m map[string]any) string {
	s, _ := m["message"].(string)
	return s
}
