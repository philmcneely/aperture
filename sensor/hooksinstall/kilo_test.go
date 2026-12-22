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

func TestKiloAdapterLifecycle(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("kilo-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginsDir := filepath.Join(dir, "kilo-plugin")
	if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(pluginsDir, "foreign.ts")
	if err := os.WriteFile(foreign, []byte("// keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "kilo")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: pluginsDir,
	}
	pluginPath := filepath.Join(pluginsDir, kiloPluginFile)
	before := pathSnapshot(t, pluginsDir)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("kilo dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, pluginsDir); before != after {
		t.Fatal("kilo dry-run wrote plugin")
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("kilo install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("kilo repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !containsMarker(text) ||
		strings.Contains(text, "kilo-secret-token") ||
		!strings.Contains(text, jsB64String(tokenFile)) ||
		!strings.Contains(text, `"tool.execute.before"`) ||
		!strings.Contains(text, `id: "aperture-policy"`) ||
		strings.Contains(text, `"chat.message"`) {
		t.Fatalf("kilo plugin content wrong: %s", text)
	}
	if strings.Contains(text, `"http://127.0.0.1:8790"`) {
		t.Fatal("kilo plugin must encode endpoint literal")
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded {
		t.Fatalf("kilo status=%+v err=%v", status, err)
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("kilo uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatal("kilo uninstall left plugin behind")
	}
	if data, err := os.ReadFile(foreign); err != nil || string(data) != "// keep\n" {
		t.Fatalf("kilo uninstall touched foreign plugin: %v %q", err, data)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("kilo still reports installed after uninstall")
	}

	foreignDir := filepath.Join(dir, "kilo-foreign")
	if err := os.MkdirAll(foreignDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(foreignDir, kiloPluginFile)
	if err := os.WriteFile(owned, []byte("// user plugin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installKiloOpt(foreignDir, "http://127.0.0.1:8790", tokenFile, false); err == nil {
		t.Fatal("foreign kilo plugin must be refused")
	}
	if err := UninstallKilo(foreignDir); err == nil {
		t.Fatal("foreign kilo plugin must not be removed")
	}
	if data, _ := os.ReadFile(owned); string(data) != "// user plugin\n" {
		t.Fatal("foreign kilo plugin was modified")
	}
	if err := UninstallKilo(filepath.Join(dir, "missing")); err != nil {
		t.Fatalf("missing kilo plugin uninstall should be a no-op: %v", err)
	}
}

func TestKiloPluginEncodesLiteralPaths(t *testing.T) {
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c`
	plugin := buildKiloPlugin(unsafeEndpoint, winToken)
	if strings.Contains(plugin, `C:\Users`) || strings.Contains(plugin, "O'Brien") ||
		strings.Contains(plugin, unsafeEndpoint) || strings.Contains(plugin, "a'b") {
		t.Fatal("kilo plugin embeds unsafe raw path or endpoint")
	}
	for _, needle := range []string{jsB64String(winToken), jsB64String(unsafeEndpoint)} {
		if !strings.Contains(plugin, needle) {
			t.Fatalf("kilo plugin missing encoded literal %q", needle)
		}
	}
}

func TestKiloPluginRuntime(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("kilo-secret-token\n"), 0o600); err != nil {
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
		if cmd, _ := decoded["command"].(string); strings.Contains(cmd, "rm -rf") {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
			return
		}
		if cmd, _ := decoded["command"].(string); strings.Contains(cmd, "hold-me") {
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "policy:command"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
	}))
	defer srv.Close()

	runner := filepath.Join(dir, "run-kilo.mjs")
	if err := os.WriteFile(runner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const hooks = await mod.default.server({});
const input = JSON.parse(process.argv[3]);
const output = JSON.parse(process.argv[4]);
let threw = "";
try { await hooks["tool.execute.before"](input, output); }
catch (e) { threw = e && e.message ? String(e.message) : String(e); }
process.stdout.write(JSON.stringify({ threw }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleFor := func(name, endpoint string) string {
		t.Helper()
		pluginsDir := filepath.Join(dir, name)
		if err := InstallKilo(pluginsDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(pluginsDir, kiloPluginFile))
		if err != nil {
			t.Fatal(err)
		}
		modulePath := filepath.Join(dir, name+".mjs")
		if err := os.WriteFile(modulePath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return modulePath
	}
	run := func(modulePath, input, output string) string {
		t.Helper()
		cmd := exec.Command(node, runner, modulePath, input, output)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kilo plugin failed: %v out=%s", err, out)
		}
		var got struct {
			Threw string `json:"threw"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("kilo output invalid: %s err=%v", out, err)
		}
		return got.Threw
	}

	live := moduleFor("kilo-live", srv.URL)
	threw := run(live, `{"tool":"bash","sessionID":"s1","callID":"c1"}`, `{"args":{"command":"rm -rf /"}}`)
	if !strings.Contains(threw, "Aperture class:dangerous") {
		t.Fatalf("kilo deny must throw block reason, got %q", threw)
	}
	threw = run(live, `{"tool":"bash","sessionID":"s1","callID":"c2"}`, `{"args":{"command":"hold-me now"}}`)
	if !strings.Contains(threw, "Aperture policy:command") || !strings.Contains(threw, "STEP_UP") {
		t.Fatalf("kilo hold must throw STEP_UP reason, got %q", threw)
	}
	threw = run(live, `{"tool":"read","sessionID":"s1","callID":"c3"}`, `{"args":{"filePath":"/tmp/proj/notes.txt"}}`)
	if threw != "" {
		t.Fatalf("kilo allow must not throw, got %q", threw)
	}

	dead := moduleFor("kilo-dead", "http://127.0.0.1:1")
	threw = run(dead, `{"tool":"bash","sessionID":"s1","callID":"c4"}`, `{"args":{"command":"rm -rf /"}}`)
	if !strings.Contains(threw, "fail closed") {
		t.Fatalf("kilo outage must fail closed, got %q", threw)
	}

	mu.Lock()
	recorded := append([]call(nil), calls...)
	mu.Unlock()
	if len(recorded) != 3 {
		t.Fatalf("expected 3 kilo endpoint calls, got %d", len(recorded))
	}
	for _, c := range recorded {
		if c.path != "/decide" || c.auth != "Bearer kilo-secret-token" {
			t.Fatalf("kilo call path=%q auth=%q", c.path, c.auth)
		}
		if c.body["agentId"] != "kilo:default" {
			t.Fatalf("kilo request body wrong: %+v", c.body)
		}
	}
	if recorded[0].body["toolName"] != "bash" || recorded[0].body["command"] != "rm -rf /" {
		t.Fatalf("kilo deny request body wrong: %+v", recorded[0].body)
	}
	if recorded[1].body["command"] != "hold-me now" {
		t.Fatalf("kilo hold request body wrong: %+v", recorded[1].body)
	}
	if recorded[2].body["toolName"] != "read" || recorded[2].body["command"] != "" ||
		recorded[2].body["targetPath"] != "/tmp/proj/notes.txt" {
		t.Fatalf("kilo read request body wrong: %+v", recorded[2].body)
	}
}
