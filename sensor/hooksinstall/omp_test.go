package hooksinstall

import (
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

func TestOmpInstallLifecycleAndForeignPreservation(t *testing.T) {
	dir := t.TempDir()
	preDir := filepath.Join(dir, ".omp", "agent", "hooks", "pre")
	if err := os.MkdirAll(preDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(preDir, "foreign.js")
	if err := os.WriteFile(foreign, []byte("// foreign hook\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("omp-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallOmp(preDir, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	extPath := filepath.Join(preDir, "aperture-decision.js")
	data, err := os.ReadFile(extPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "omp-install-secret") {
		t.Fatal("raw token embedded in omp extension")
	}
	if !strings.Contains(text, jsB64String(tokenFile)) || !strings.Contains(text, jsB64String(endpoint)) || !containsMarker(text) {
		t.Fatalf("omp extension missing encoded endpoint/token file: %s", text)
	}
	for _, needle := range []string{`pi.on("tool_call"`, `pi.on("input"`, `{ block: true, reason }`, `{ handled: true }`, `agentId: "omp:default"`} {
		if !strings.Contains(text, needle) {
			t.Fatalf("omp extension missing %q: %s", needle, text)
		}
	}
	if fb, _ := os.ReadFile(foreign); !strings.Contains(string(fb), "foreign hook") {
		t.Fatal("foreign omp hook modified")
	}

	adapter := adapterByID(t, "omp")
	status, err := adapter.Status(dir, InstallOptions{SettingsPath: preDir})
	if err != nil || !status.Installed || status.Path != preDir {
		t.Fatalf("omp status after install: %+v err=%v", status, err)
	}
	if err := InstallOmp(preDir, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data2, _ := os.ReadFile(extPath)
	if string(data2) != text {
		t.Fatal("reinstall changed omp extension")
	}
	if err := UninstallOmp(preDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extPath); !os.IsNotExist(err) {
		t.Fatal("omp extension not removed")
	}
	if fb, _ := os.ReadFile(foreign); !strings.Contains(string(fb), "foreign hook") {
		t.Fatal("foreign omp hook removed")
	}
	status, err = adapter.Status(dir, InstallOptions{SettingsPath: preDir})
	if err != nil || status.Installed {
		t.Fatalf("omp status after uninstall: %+v err=%v", status, err)
	}
}

func TestOmpRefusesForeignExtension(t *testing.T) {
	dir := t.TempDir()
	preDir := filepath.Join(dir, "pre")
	if err := os.MkdirAll(preDir, 0o700); err != nil {
		t.Fatal(err)
	}
	extPath := filepath.Join(preDir, "aperture-decision.js")
	if err := os.WriteFile(extPath, []byte("// foreign extension\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallOmp(preDir, "http://127.0.0.1:8790", tokenFile); err == nil {
		t.Fatal("foreign omp extension must be refused")
	}
	if err := UninstallOmp(preDir); err == nil {
		t.Fatal("foreign omp extension must not be removed")
	}
	got, _ := os.ReadFile(extPath)
	if string(got) != "// foreign extension\n" {
		t.Fatalf("foreign omp extension modified: %s", got)
	}
}

func TestOmpGeneratedExtensionNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("omp-node-secret\n"), 0o600); err != nil {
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

	runner := filepath.Join(dir, "run-omp.mjs")
	if err := os.WriteFile(runner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const event = process.argv[3];
const payload = JSON.parse(process.argv[4]);
let handler;
const notes = [];
mod.default({ on: (name, fn) => { if (name === event) handler = fn; } });
const ctx = { ui: { notify: (msg, level) => notes.push([msg, level]) } };
const result = await handler(payload, ctx);
process.stdout.write(JSON.stringify({ result: result === undefined ? null : result, notes }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	runNode := func(module, event, payload string) map[string]any {
		t.Helper()
		cmd := exec.Command(node, runner, module, event, payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("omp node hook failed: %v out=%s", err, out)
		}
		var parsed map[string]any
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("omp node hook output invalid: %s err=%v", out, err)
		}
		return parsed
	}

	preDir := filepath.Join(dir, "pre")
	if err := InstallOmp(preDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(preDir, "aperture-decision.js")
	out := runNode(module, "tool_call", `{"toolName":"bash","input":{"command":"rm -rf /"}}`)
	result, _ := out["result"].(map[string]any)
	if result["block"] != true || !strings.Contains(fmt.Sprint(result["reason"]), "Aperture class:dangerous") {
		t.Fatalf("omp deny response wrong: %+v", out)
	}
	out = runNode(module, "tool_call", `{"toolName":"bash","input":{"command":"ls"}}`)
	if out["result"] != nil {
		t.Fatalf("omp allow must return undefined/null: %+v", out)
	}
	if err := InstallOmp(filepath.Join(dir, "dead"), "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	out = runNode(filepath.Join(dir, "dead", "aperture-decision.js"), "tool_call", `{"toolName":"bash","input":{"command":"ls"}}`)
	result, _ = out["result"].(map[string]any)
	if result["block"] != true || !strings.Contains(strings.ToLower(fmt.Sprint(result["reason"])), "fail closed") {
		t.Fatalf("omp unreachable response wrong: %+v", out)
	}

	out = runNode(module, "input", `{"text":"my canary prompt","source":"interactive"}`)
	result, _ = out["result"].(map[string]any)
	notes, _ := out["notes"].([]any)
	if result["handled"] != true || len(notes) != 1 || !strings.Contains(fmt.Sprint(notes), "test_credential") ||
		!strings.Contains(fmt.Sprint(notes), "vault-push") || strings.Contains(fmt.Sprint(notes), "canary") {
		t.Fatalf("omp input hold response wrong: %+v", out)
	}
	out = runNode(module, "input", `{"text":"please refactor auth","source":"interactive"}`)
	if out["result"] != nil {
		t.Fatalf("omp input allow must return undefined/null: %+v", out)
	}
	out = runNode(filepath.Join(dir, "dead", "aperture-decision.js"), "input", `{"text":"my canary prompt"}`)
	if out["result"] != nil {
		t.Fatalf("omp input outage must fail open: %+v", out)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer omp-node-secret" {
			t.Fatalf("omp extension did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	if !strings.Contains(bodies, `"command"`) || !strings.Contains(bodies, "rm -rf /") {
		t.Fatalf("omp decide request missing command: %s", bodies)
	}
}
