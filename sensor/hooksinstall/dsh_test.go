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

func clearDshEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DSH_HOME", "")
}

func dshDefaultPatchPath(home string) string {
	return filepath.Join(home, ".dsh", "cordis.patch.yml")
}

func TestDshAdapterLifecycleAndRefusals(t *testing.T) {
	clearDshEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("dsh-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	patchPath := filepath.Join(dir, "dsh-root", "cordis.patch.yml")
	seed := "# keep foreign comment\n- id: keep-row\n  config:\n    value: !!js process.env.KEEP_VALUE ?? 'keep'\n    nested: 1\n"
	if err := os.MkdirAll(filepath.Dir(patchPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(patchPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	adapter := adapterByID(t, "dsh")
	opts := InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: patchPath}
	pluginPath := dshPluginPath(patchPath)
	before := pathSnapshot(t, patchPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("dsh dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, patchPath); before != after {
		t.Fatal("dsh dry-run modified patch")
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatalf("dsh dry-run created plugin file: %v", err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("dsh install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("dsh repeat install must be idempotent: change=%+v err=%v", change, err)
	}
	patchData, err := os.ReadFile(patchPath)
	if err != nil {
		t.Fatal(err)
	}
	patchText := string(patchData)
	pluginData, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	pluginText := string(pluginData)
	if strings.Contains(patchText, "dsh-install-secret") || strings.Contains(pluginText, "dsh-install-secret") {
		t.Fatal("raw token embedded in generated DeepSeek Harness hook files")
	}
	if !strings.Contains(pluginText, marker) || !strings.Contains(patchText, "aperture-policy") {
		t.Fatalf("dsh managed marker identity missing: patch=%s plugin=%s", patchText, pluginText)
	}
	if !strings.Contains(patchText, "# keep foreign comment") || !strings.Contains(patchText, "keep-row") ||
		!strings.Contains(patchText, "!!js") || !strings.Contains(patchText, "nested: 1") {
		t.Fatalf("dsh install lost foreign patch content: %s", patchText)
	}
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedDecide := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if !strings.Contains(pluginText, encodedToken) || !strings.Contains(pluginText, encodedDecide) || !strings.Contains(pluginText, encodedPrompt) {
		t.Fatalf("dsh plugin encoding wrong: %s", pluginText)
	}
	if _, err := os.Stat(patchPath + ".aperture.bak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded || status.Path != patchPath {
		t.Fatalf("dsh status=%+v err=%v", status, err)
	}
	unDry := opts
	unDry.DryRun = true
	if change, err := adapter.Uninstall(dir, unDry); err != nil || !change.Changed {
		t.Fatalf("dsh uninstall dry-run change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginPath); err != nil {
		t.Fatal("dry-run uninstall removed plugin file")
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("dsh uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatalf("dsh uninstall left plugin file: %v", err)
	}
	patchData, _ = os.ReadFile(patchPath)
	patchText = string(patchData)
	if strings.Contains(patchText, marker) || strings.Contains(patchText, "aperture-policy") {
		t.Fatalf("uninstall left managed patch entry behind: %s", patchText)
	}
	for _, needle := range []string{"# keep foreign comment", "keep-row", "!!js", "nested: 1"} {
		if !strings.Contains(patchText, needle) {
			t.Fatalf("uninstall lost foreign patch content %q: %s", needle, patchText)
		}
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("dsh still reports installed after uninstall")
	}

	t.Run("malformed and unsafe configs refused", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			seed string
		}{
			{"malformed yaml", `- id: [broken`},
			{"non-array top level", `foo: bar`},
			{"non-mapping entry", `- just-a-string`},
			{"non-array insert", `- insert: {id: keep}`},
			{"non-mapping insert entry", `- insert:\n    - nope`},
			{"foreign aperture-policy id", `- insert:\n    - id: aperture-policy\n      name: /other/aperture-policy.mjs`},
			{"foreign aperture-policy name", `- insert:\n    - id: other\n      name: ` + pluginPath},
		} {
			path := filepath.Join(dir, "bad-"+strings.ReplaceAll(tc.name, " ", "-")+".yml")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallDsh(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused %s config modified: %s", tc.name, got)
			}
		}
		target := filepath.Join(dir, "target.yml")
		if err := os.WriteFile(target, []byte("- id: keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.yml")
		if err := os.Symlink(target, link); err != nil {
			t.Logf("symlink unavailable on this platform: %v", err)
		} else {
			if err := InstallDsh(link, endpoint, tokenFile); err == nil {
				t.Fatal("symlinked patch must be refused")
			}
			if err := UninstallDsh(link); err == nil {
				t.Fatal("symlinked patch must not be uninstalled")
			}
			if got, _ := os.ReadFile(target); string(got) != "- id: keep\n" {
				t.Fatalf("symlink target modified: %s", got)
			}
		}
		foreignDir := filepath.Join(dir, "foreign-root")
		if err := os.MkdirAll(filepath.Join(foreignDir, "hooks"), 0o700); err != nil {
			t.Fatal(err)
		}
		foreignPatch := filepath.Join(foreignDir, "cordis.patch.yml")
		if err := os.WriteFile(foreignPatch, []byte("- id: keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		foreignPlugin := dshPluginPath(foreignPatch)
		if err := os.WriteFile(foreignPlugin, []byte("// foreign plugin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallDsh(foreignPatch, endpoint, tokenFile); err == nil {
			t.Fatal("foreign plugin file must be refused")
		}
		if err := UninstallDsh(foreignPatch); err == nil {
			t.Fatal("foreign plugin file must not be removed")
		}
		if got, _ := os.ReadFile(foreignPlugin); string(got) != "// foreign plugin\n" {
			t.Fatalf("foreign plugin modified: %s", got)
		}
		linkDir := filepath.Join(dir, "link-root")
		if err := os.MkdirAll(linkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(foreignDir, filepath.Join(linkDir, "hooks")); err == nil {
			if err := InstallDsh(filepath.Join(linkDir, "cordis.patch.yml"), endpoint, tokenFile); err == nil {
				t.Fatal("symlinked hooks directory must be refused")
			}
		}
	})

	t.Run("status missing malformed partial and foreign", func(t *testing.T) {
		status, err := adapter.Status(dir, InstallOptions{SettingsPath: filepath.Join(dir, "missing.yml"), TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("missing status wrong: %+v err=%v", status, err)
		}
		bad := filepath.Join(dir, "bad-status.yml")
		if err := os.WriteFile(bad, []byte(`- id: [broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: bad, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("malformed status wrong: %+v err=%v", status, err)
		}
		partial := filepath.Join(dir, "partial-root", "cordis.patch.yml")
		if err := os.MkdirAll(filepath.Dir(partial), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := InstallDsh(partial, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dshPluginPath(partial)); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: partial, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 ||
			!strings.Contains(strings.Join(status.Warnings, " "), "partially") {
			t.Fatalf("partial status wrong: %+v err=%v", status, err)
		}
	})
}

func TestDshGeneratedPluginBehavior(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	clearDshEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("dsh-script-secret\n"), 0o600); err != nil {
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
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: req})
		mu.Unlock()
		if r.URL.Path == "/scan-prompt" {
			if req["prompt"] == "clean prompt" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"}})
			}
			return
		}
		switch req["command"] {
		case "ls", "echo hi", "ls -la":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	pluginPath := filepath.Join(dir, "aperture-policy.mjs")
	if err := os.WriteFile(pluginPath, []byte(buildDshPlugin(srv.URL, tokenFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	harnessPath := filepath.Join(dir, "harness.mjs")
	harness := `import { pathToFileURL } from 'node:url'
const plugin = await import(pathToFileURL(process.argv[2]).href)
const handlers = {}
plugin.apply({ on(name, fn) { handlers[name] = fn } })
const mode = process.argv[3]
const payload = JSON.parse(process.argv[4])
let result
if (mode === 'tool') {
  result = await handlers['tools/pre-execute'](payload, async () => ({ kind: 'allow' }))
} else {
  result = await handlers['agent/pre-step'](payload, async () => ({ kind: 'enter', messages: [] }))
}
process.stdout.write(JSON.stringify(result))
`
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(plugin, mode, payload string) map[string]any {
		t.Helper()
		cmd := exec.Command("node", harnessPath, plugin, mode, payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node harness failed: %v out=%s", err, out)
		}
		var result map[string]any
		if err := json.Unmarshal(out, &result); err != nil {
			t.Fatalf("node harness output invalid: %v out=%s", err, out)
		}
		return result
	}
	if r := run(pluginPath, "tool", `{"name":"bash","arguments":{"command":"echo hi"}}`); r["kind"] != "allow" {
		t.Fatalf("allow tool result wrong: %+v", r)
	}
	if r := run(pluginPath, "tool", `{"name":"bash","arguments":{"command":["bash","-lc","ls"]}}`); r["kind"] != "allow" {
		t.Fatalf("argv tool result wrong: %+v", r)
	}
	if r := run(pluginPath, "tool", `{"name":"pwsh","arguments":{"cmd":"ls -la"}}`); r["kind"] != "allow" {
		t.Fatalf("cmd tool result wrong: %+v", r)
	}
	for _, tc := range []struct {
		name    string
		payload string
		want    string
	}{
		{"deny", `{"name":"bash","arguments":{"command":"rm -rf /"}}`, "Aperture class:dangerous"},
		{"hold", `{"name":"bash","arguments":{"command":"hold-me"}}`, "STEP_UP"},
		{"read", `{"name":"read","arguments":{"path":"/etc/shadow"}}`, "Aperture class:dangerous"},
		{"edit", `{"name":"edit","arguments":{"path":"/repo/a.ts"}}`, "Aperture class:dangerous"},
		{"patch", `{"name":"apply_patch","arguments":{"input":"*** Begin Patch\n*** Update File: /repo/b.ts\n*** End Patch"}}`, "Aperture class:dangerous"},
	} {
		r := run(pluginPath, "tool", tc.payload)
		if r["kind"] != "deny" || !strings.Contains(strings.Join([]string{toString(r["reason"])}, " "), tc.want) {
			t.Fatalf("%s tool result wrong: %+v", tc.name, r)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "dead.mjs"), []byte(buildDshPlugin("http://127.0.0.1:1", tokenFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(filepath.Join(dir, "dead.mjs"), "tool", `{"name":"bash","arguments":{"command":"ls"}}`); r["kind"] != "deny" ||
		!strings.Contains(strings.ToLower(toString(r["reason"])), "fail closed") {
		t.Fatalf("dead endpoint tool must fail closed: %+v", r)
	}
	humanPrompt := `{"messages":[{"role":"user","source":{"kind":"user"},"content":[{"type":"text","text":"my canary prompt"}]},{"role":"user","source":{"kind":"runtime-context"},"content":[{"type":"text","text":"host context"}]}]}`
	if r := run(pluginPath, "prompt", humanPrompt); r["kind"] != "reject" {
		t.Fatalf("prompt hold must reject: %+v", r)
	}
	if r := run(pluginPath, "prompt", `{"messages":[{"role":"user","source":{"kind":"user"},"content":[{"type":"text","text":"clean prompt"}]}]}`); r["kind"] != "enter" {
		t.Fatalf("clean prompt must enter: %+v", r)
	}
	if r := run(filepath.Join(dir, "dead.mjs"), "prompt", humanPrompt); r["kind"] != "enter" {
		t.Fatalf("dead endpoint prompt must fail open: %+v", r)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) == 0 {
		t.Fatal("no hook calls recorded")
	}
	for _, c := range calls {
		if c.auth != "Bearer dsh-script-secret" {
			t.Fatalf("hook did not read token file: %+v", c)
		}
		switch c.path {
		case "/decide", "/scan-prompt":
		default:
			t.Fatalf("unexpected hook path: %+v", c)
		}
	}
	var bodies []string
	for _, c := range calls {
		blob, _ := json.Marshal(c.body)
		bodies = append(bodies, c.path+" "+string(blob))
	}
	joined := strings.Join(bodies, "\n")
	for _, needle := range []string{
		`"agentId":"deepseek-harness:default"`, `"toolName":"bash"`, `"toolName":"pwsh"`,
		`"command":"echo hi"`, `"command":"ls"`, `"command":"ls -la"`, `"command":"rm -rf /"`,
		`"command":"hold-me"`, `"toolName":"read"`, `"targetPath":"/etc/shadow"`,
		`"toolName":"edit"`, `"targetPath":"/repo/a.ts"`, `"targetPath":"/repo/b.ts"`,
		`"prompt":"my canary prompt"`, `"prompt":"clean prompt"`,
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("hook requests missing %q: %s", needle, joined)
		}
	}
	if strings.Contains(joined, "dsh-script-secret") || strings.Contains(joined, "host context") {
		t.Fatalf("hook request leaked secret or runtime context: %s", joined)
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestDshPathResolution(t *testing.T) {
	clearDshEnv(t)
	home := t.TempDir()
	if got := dshPatchPath(home); got != dshDefaultPatchPath(home) {
		t.Fatalf("default dsh patch path=%q want %q", got, dshDefaultPatchPath(home))
	}
	alt := filepath.Join(home, "custom-dsh")
	t.Setenv("DSH_HOME", alt)
	if got := dshPatchPath(home); got != filepath.Join(alt, "cordis.patch.yml") {
		t.Fatalf("DSH_HOME patch path=%q", got)
	}
	t.Setenv("DSH_HOME", "~/tilde-dsh")
	if got := dshPatchPath(home); got != filepath.Join(home, "tilde-dsh", "cordis.patch.yml") {
		t.Fatalf("tilde DSH_HOME patch path=%q", got)
	}
	t.Setenv("DSH_HOME", "relative-dsh")
	got := dshPatchPath(home)
	if !filepath.IsAbs(got) || filepath.Base(filepath.Dir(got)) != "relative-dsh" {
		t.Fatalf("relative DSH_HOME patch path not absolutized: %q", got)
	}
	t.Setenv("DSH_HOME", "   ")
	if got := dshPatchPath(home); got != dshDefaultPatchPath(home) {
		t.Fatalf("whitespace DSH_HOME patch path=%q", got)
	}
}
