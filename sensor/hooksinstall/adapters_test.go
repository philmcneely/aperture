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
	"runtime"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestAdapterRegistryAndManagedPaths(t *testing.T) {
	adapters := AllAdapters()
	if len(adapters) != 45 {
		t.Fatalf("expected 45 adapters, got %d", len(adapters))
	}
	seen := map[string]bool{}
	managed := 0
	for _, a := range adapters {
		info := a.Info()
		if info.ID == "" || info.Name == "" || len(info.Events) == 0 || len(info.Agents) == 0 {
			t.Fatalf("incomplete adapter info: %+v", info)
		}
		if seen[info.ID] {
			t.Fatalf("duplicate adapter %s", info.ID)
		}
		seen[info.ID] = true
		if SupportsScope(info, ScopeManaged) {
			managed++
		}
	}
	if managed != 7 {
		t.Fatalf("expected 7 managed-capable adapters, got %d", managed)
	}
	for _, id := range []string{"claude", "codex", "gemini", "cursor", "copilot", "windsurf", "qwen"} {
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if managedPathFor(goos, id) == "" {
				t.Fatalf("missing managed path for %s/%s", id, goos)
			}
		}
	}
	for _, id := range []string{"opencode", "cline", "cline-ide", "kimi", "openclaw", "pi", "goose", "droid", "kiro", "openhands", "amp", "kilo", "crush", "auggie", "devin", "junie", "grok", "antigravity", "muse", "hermes", "zcode", "vibe", "codebuddy", "codewhale", "trae", "jcode", "minimax", "iflow", "freehand", "tau", "open-interpreter", "mimo", "letta", "reasonix", "dsh", "paseo", "qoder", "omp"} {
		if managedPathFor("linux", id) != "" {
			t.Fatalf("%s must not claim an invented managed path", id)
		}
	}
	for _, id := range []string{"cline", "cline-ide", "kimi", "openclaw", "pi", "goose", "droid", "kiro", "openhands", "amp", "kilo", "crush", "auggie", "devin", "junie", "grok", "antigravity", "muse", "hermes", "zcode", "vibe", "codebuddy", "codewhale", "trae", "jcode", "minimax", "iflow", "freehand", "tau", "open-interpreter", "mimo", "letta", "reasonix", "dsh", "paseo", "qoder", "omp"} {
		if got := adapterByID(t, id).Info().ID; got != id {
			t.Fatalf("lookup failed for %s: %s", id, got)
		}
	}
	cursorInfo := adapterByID(t, "cursor").Info()
	if cursorInfo.ID != "cursor" {
		t.Fatalf("lookup failed: %s", cursorInfo.ID)
	}
	cursorAgents := map[string]bool{}
	for _, agent := range cursorInfo.Agents {
		cursorAgents[agent] = true
	}
	if !cursorAgents["cursor"] || !cursorAgents["cursor-cli"] {
		t.Fatalf("cursor adapter must cover Cursor IDE and Cursor CLI: %v", cursorInfo.Agents)
	}
	if _, ok := LookupAdapter("not-an-agent"); ok {
		t.Fatal("unknown adapter must not resolve")
	}
}

func pathSnapshot(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	if !info.IsDir() {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	var b strings.Builder
	if err := filepath.Walk(path, func(p string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			b.WriteString("D:" + rel + "\n")
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		b.WriteString(fmt.Sprintf("F:%s:%o:%s\n", rel, fi.Mode().Perm(), string(data)))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func adapterByID(t *testing.T, id string) Adapter {
	t.Helper()
	a, ok := LookupAdapter(id)
	if !ok {
		t.Fatalf("adapter %s not found (available: %s)", id, AdapterIDs())
	}
	return a
}

func TestAllAdaptersTransactionalLifecycle(t *testing.T) {
	directoryAdapters := map[string]bool{"opencode": true, "cline": true, "cline-ide": true, "pi": true, "omp": true, "openclaw": true, "goose": true, "amp": true, "kilo": true, "tau": true, "mimo": true}
	for _, a := range AllAdapters() {
		info := a.Info()
		t.Run(info.ID, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			tokenFile := filepath.Join(root, "enforce.token")
			if err := os.WriteFile(tokenFile, []byte("SECRET_HOOK_TOKEN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var settingsPath string
			switch {
			case info.ID == "opencode":
				settingsPath = filepath.Join(root, "opencode")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "opencode.json"), []byte(`{"model":"x","plugins":["foreign-plugin"]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "cline":
				settingsPath = filepath.Join(root, "cline-hooks")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "cline-ide":
				settingsPath = filepath.Join(root, "cline-ide-hooks")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "pi":
				settingsPath = filepath.Join(root, "pi-extensions")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.js"), []byte("// keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "omp":
				settingsPath = filepath.Join(root, "omp-hooks", "pre")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.js"), []byte("// keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "openclaw":
				settingsPath = filepath.Join(root, "openclaw-extensions", "aperture-policy")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "kiro":
				settingsPath = filepath.Join(root, "kiro-hooks", "aperture-policy.json")
			case info.ID == "goose":
				settingsPath = filepath.Join(root, "agents", "plugins", "aperture-policy")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "amp":
				settingsPath = filepath.Join(root, "amp-plugins")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "kilo":
				settingsPath = filepath.Join(root, "kilo-plugin")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "antigravity":
				settingsPath = filepath.Join(root, "gemini-config", "hooks.json")
				if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(settingsPath, []byte(`{"foreign":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"echo keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "hermes":
				settingsPath = filepath.Join(root, "hermes-config.yaml")
				if err := os.WriteFile(settingsPath, []byte("model: keep\nhooks:\n  post_tool_call:\n    - command: echo post-keep\n  pre_tool_call:\n    - command: echo pre-keep\n      matcher: terminal\n  pre_llm_call:\n    - command: echo prompt-keep\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "muse":
				settingsPath = filepath.Join(root, "muse-settings.json")
				if err := os.WriteFile(settingsPath, []byte(`{"schema_version":1,"model":"keep","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo pre-keep"}]}],"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo prompt-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "grok":
				settingsPath = filepath.Join(root, "grok-hooks", "aperture-policy.json")
			case info.ID == "junie":
				settingsPath = filepath.Join(root, "junie-config.json")
				if err := os.WriteFile(settingsPath, []byte(`{"model":"keep","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"UserPromptSubmit":[{"hooks":[{"type":"command","command":"echo prompt-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "devin":
				settingsPath = filepath.Join(root, "devin-config.json")
				if err := os.WriteFile(settingsPath, []byte(`{"model":"keep","permissions":{"exec":"ask"},"hooks":{"PreToolUse":[{"matcher":"exec","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "auggie":
				settingsPath = filepath.Join(root, "augment-settings.json")
				if err := os.WriteFile(settingsPath, []byte(`{"model":"keep","hooks":{"PreToolUse":[{"matcher":"bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "crush":
				settingsPath = filepath.Join(root, "crush.json")
				if err := os.WriteFile(settingsPath, []byte(`{"$schema":"https://charm.land/crush.json","model":"keep","hooks":{"PreToolUse":[{"name":"foreign","command":"echo pre-keep"}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "openhands":
				settingsPath = filepath.Join(root, "openhands-hooks.json")
				if err := os.WriteFile(settingsPath, []byte(`{"pre_tool_use":[{"matcher":"terminal","hooks":[{"type":"command","command":"echo pre-keep"}]}],"user_prompt_submit":[{"matcher":"*","hooks":[{"type":"command","command":"echo prompt-keep"}]}],"post_tool_use":[{"matcher":"*","hooks":[{"type":"command","command":"echo post-keep"}]}]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "codewhale":
				settingsPath = filepath.Join(root, "codewhale-config.toml")
				if err := os.WriteFile(settingsPath, []byte("# foreign codewhale\nmodel = \"keep\"\n\n[providers.deepseek]\napi_key = \"keep\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "jcode":
				settingsPath = filepath.Join(root, "jcode-config.toml")
				if err := os.WriteFile(settingsPath, []byte("# foreign jcode\nmodel = \"keep\"\n\n[hooks]\nturn_end = \"echo turn-keep\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "minimax":
				settingsPath = filepath.Join(root, "minimax-hooks.json")
				if err := os.WriteFile(settingsPath, []byte(`{"enabled":true,"foreign":"keep","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "iflow":
				settingsPath = filepath.Join(root, "iflow-settings.json")
				if err := os.WriteFile(settingsPath, []byte(`{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo pre-keep"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"echo post-keep"}]}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "freehand":
				settingsPath = filepath.Join(root, "freehand-config.json")
				if err := os.WriteFile(settingsPath, []byte(`{"provider":"openai-responses","model":"keep","hooks":{"pre_bash":["echo pre-keep"],"post_bash":["echo post-keep"]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "tau":
				settingsPath = filepath.Join(root, "tau-extensions")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.txt"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "mimo":
				settingsPath = filepath.Join(root, "mimo-plugin")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "foreign.ts"), []byte("// keep\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "kimi":
				settingsPath = filepath.Join(root, "kimi-config.toml")
				if err := os.WriteFile(settingsPath, []byte("model = \"keep\"\n\n[[hooks]]\nevent = \"Notification\"\ncommand = \"echo keep\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "vibe":
				settingsPath = filepath.Join(root, "vibe-hooks.toml")
				if err := os.WriteFile(settingsPath, []byte("# keep foreign\n[[hooks]]\nname = \"foreign\"\ntype = \"pre_tool\"\ncommand = \"echo keep\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "dsh":
				settingsPath = filepath.Join(root, "dsh-root", "cordis.patch.yml")
				if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(settingsPath, []byte("# keep foreign\n- id: keep-row\n  config:\n    value: !!js process.env.KEEP ?? 'keep'\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "paseo":
				settingsPath = filepath.Join(root, "paseo-root", "config.json")
				if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(settingsPath, []byte(`{"version":1,"foreign":"keep","pluginsEnabled":false,"plugins":{"keep-plugin":{"source":"directory","path":"/tmp/keep-plugin","enabled":true}}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case info.ID == "reasonix":
				settingsPath = filepath.Join(root, "reasonix-settings.json")
				if err := os.WriteFile(settingsPath, []byte(`{"model":"keep","foreign":"keep","hooks":{"PreToolUse":[{"match":"bash","command":"echo pre-keep","timeout":1000}],"UserPromptSubmit":[{"command":"echo prompt-keep"}],"PostToolUse":[{"command":"echo post-keep"}]}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				settingsPath = filepath.Join(root, info.ID+".json")
				if err := os.WriteFile(settingsPath, []byte(`{"foreign":"keep","hooks":{}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			opts := InstallOptions{
				Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile,
				Scope: ScopeUser, SettingsPath: settingsPath,
			}

			// Dry run reports a change without creating/modifying anything.
			before := pathSnapshot(t, settingsPath)
			dry := opts
			dry.DryRun = true
			change, err := a.Install(home, dry)
			if err != nil {
				t.Fatal(err)
			}
			if !change.Changed || !change.DryRun {
				t.Fatalf("dry run change=%+v", change)
			}
			if afterDry := pathSnapshot(t, settingsPath); before != afterDry {
				t.Fatal("dry run modified config")
			}

			change, err = a.Install(home, opts)
			if err != nil {
				t.Fatal(err)
			}
			if !change.Changed {
				t.Fatal("first install should change")
			}
			status, err := a.Status(home, opts)
			if err != nil || !status.Installed {
				t.Fatalf("status installed=%v err=%v", status.Installed, err)
			}
			// Repeat install is a no-op and leaves backup/config intact.
			change, err = a.Install(home, opts)
			if err != nil || change.Changed {
				t.Fatalf("repeat install should be idempotent: %+v err=%v", change, err)
			}

			switch info.ID {
			case "opencode":
				plugin, _ := os.ReadFile(filepath.Join(settingsPath, "plugin", "aperture-decision.js"))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !pluginReferencesTokenFile(plugin, tokenFile) {
					t.Fatal("opencode plugin must reference token file, not token")
				}
			case "cline":
				script, _ := os.ReadFile(filepath.Join(settingsPath, "PreToolUse.sh"))
				if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), pyEncodedString(tokenFile)) || !containsMarker(string(script)) {
					t.Fatal("cline script must reference token file, not raw token")
				}
				if runtime.GOOS != "windows" {
					if fi, err := os.Stat(filepath.Join(settingsPath, "PreToolUse.sh")); err != nil || fi.Mode().Perm()&0o100 == 0 {
						t.Fatalf("cline hook script must be executable: %v %v", fi, err)
					}
				}
			case "cline-ide":
				for _, name := range clineIDEHookScripts {
					script, _ := os.ReadFile(filepath.Join(settingsPath, name))
					if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), pyEncodedString(tokenFile)) || !containsMarker(string(script)) {
						t.Fatalf("cline-ide %s script must reference token file, not raw token", name)
					}
					if runtime.GOOS != "windows" {
						if fi, err := os.Stat(filepath.Join(settingsPath, name)); err != nil || fi.Mode().Perm()&0o100 == 0 {
							t.Fatalf("cline-ide %s hook must be executable: %v %v", name, fi, err)
						}
					}
				}
			case "pi":
				ext, _ := os.ReadFile(filepath.Join(settingsPath, "aperture-decision.js"))
				if strings.Contains(string(ext), "SECRET_HOOK_TOKEN") || !strings.Contains(string(ext), jsB64String(tokenFile)) || !containsMarker(string(ext)) {
					t.Fatal("pi extension must reference token file, not raw token")
				}
			case "omp":
				ext, _ := os.ReadFile(filepath.Join(settingsPath, "aperture-decision.js"))
				if strings.Contains(string(ext), "SECRET_HOOK_TOKEN") || !strings.Contains(string(ext), jsB64String(tokenFile)) || !containsMarker(string(ext)) ||
					!strings.Contains(string(ext), `pi.on("tool_call"`) || !strings.Contains(string(ext), `pi.on("input"`) {
					t.Fatal("omp extension must reference token file, not raw token")
				}
			case "openclaw":
				index, _ := os.ReadFile(filepath.Join(settingsPath, "index.js"))
				manifest, _ := os.ReadFile(filepath.Join(settingsPath, "openclaw.plugin.json"))
				pkg, _ := os.ReadFile(filepath.Join(settingsPath, "package.json"))
				if strings.Contains(string(index), "SECRET_HOOK_TOKEN") || !strings.Contains(string(index), jsB64String(tokenFile)) || !containsMarker(string(index)) {
					t.Fatal("openclaw plugin must reference token file, not raw token")
				}
				var manifestDoc, pkgDoc map[string]any
				if json.Unmarshal(manifest, &manifestDoc) != nil || manifestDoc["id"] != "aperture-policy" {
					t.Fatal("openclaw manifest invalid")
				}
				if json.Unmarshal(pkg, &pkgDoc) != nil || pkgDoc["name"] != "aperture-openclaw-policy" {
					t.Fatal("openclaw package metadata invalid")
				}
			case "goose":
				hooksData, _ := os.ReadFile(filepath.Join(settingsPath, "hooks", "hooks.json"))
				manifestData, _ := os.ReadFile(filepath.Join(settingsPath, "plugin.json"))
				if strings.Contains(string(hooksData), "SECRET_HOOK_TOKEN") ||
					!configReferencesTokenFile(hooksData, tokenFile) ||
					!configStringContains(hooksData, pyEncodedString("http://127.0.0.1:8790/decide")) ||
					!containsMarker(string(hooksData)) {
					t.Fatalf("goose hooks.json wrong: %s", hooksData)
				}
				if !strings.Contains(string(hooksData), `"on_failure": "block"`) {
					t.Fatal("goose PreToolUse must set on_failure:block")
				}
				var manifest map[string]any
				if json.Unmarshal(manifestData, &manifest) != nil || manifest["name"] != "aperture-policy" {
					t.Fatalf("goose manifest invalid: %s", manifestData)
				}
			case "droid":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("droid config must reference token file, not raw token: %s", config)
				}
				if !configStringContains(config, "aperture-decision-hook") {
					t.Fatal("droid marker missing from hooks config")
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("droid backup missing: %v", err)
				}
			case "kiro":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("kiro hooks file must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil || doc["version"] != "v1" {
					t.Fatalf("kiro hooks file invalid: %s", config)
				}
				hooks, _ := doc["hooks"].([]any)
				if len(hooks) != 2 {
					t.Fatalf("kiro hooks count=%d want 2", len(hooks))
				}
			case "mimo":
				plugin, _ := os.ReadFile(filepath.Join(settingsPath, mimoPluginFile))
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790"))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !strings.Contains(string(plugin), encodedToken) ||
					!strings.Contains(string(plugin), encodedEndpoint) || !strings.Contains(string(plugin), `"/scan-prompt"`) ||
					!strings.Contains(string(plugin), `"/decide"`) || !containsMarker(string(plugin)) {
					t.Fatalf("mimo plugin content wrong: %s", plugin)
				}
				for _, needle := range []string{`"tool.execute.before"`, `"session.userQuery.pre"`, `/scan-prompt`, `/decide`} {
					if !strings.Contains(string(plugin), needle) {
						t.Fatalf("mimo plugin missing %q", needle)
					}
				}
				if _, err := os.Stat(filepath.Join(settingsPath, "foreign.ts")); err != nil {
					t.Fatalf("mimo install lost foreign plugin: %v", err)
				}
			case "kilo":
				plugin, _ := os.ReadFile(filepath.Join(settingsPath, kiloPluginFile))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !strings.Contains(string(plugin), jsB64String(tokenFile)) || !containsMarker(string(plugin)) {
					t.Fatal("kilo plugin must reference token file, not raw token")
				}
				for _, needle := range []string{`"tool.execute.before"`, `/decide`} {
					if !strings.Contains(string(plugin), needle) {
						t.Fatalf("kilo plugin missing %q", needle)
					}
				}
				if strings.Contains(string(plugin), `"chat.message"`) {
					t.Fatal("kilo plugin must not claim prompt blocking")
				}
			case "amp":
				plugin, _ := os.ReadFile(filepath.Join(settingsPath, ampPluginFile))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !strings.Contains(string(plugin), jsB64String(tokenFile)) || !containsMarker(string(plugin)) {
					t.Fatal("amp plugin must reference token file, not raw token")
				}
				for _, needle := range []string{`amp.on("tool.call"`, `amp.on("agent.start"`, `/decide`, `/scan-prompt`} {
					if !strings.Contains(string(plugin), needle) {
						t.Fatalf("amp plugin missing %q", needle)
					}
				}
			case "antigravity":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("antigravity config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("antigravity config invalid: %s", config)
				}
				if _, ok := doc["foreign"]; !ok {
					t.Fatalf("antigravity install lost foreign group: %s", config)
				}
				group, _ := doc["aperture-policy"].(map[string]any)
				pre, _ := group["PreToolUse"].([]any)
				if len(pre) != 1 {
					t.Fatalf("antigravity PreToolUse group wrong: %s", config)
				}
				matcherGroup, _ := pre[0].(map[string]any)
				inner, _ := matcherGroup["hooks"].([]any)
				h, _ := inner[0].(map[string]any)
				cmd, _ := h["command"].(string)
				if matcherGroup["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
					t.Fatalf("antigravity pre hook wrong: %+v", matcherGroup)
				}
				inv, _ := group["PreInvocation"].([]any)
				if len(inv) != 1 {
					t.Fatalf("antigravity PreInvocation group wrong: %s", config)
				}
				promptHandler, _ := inv[0].(map[string]any)
				promptCmd, _ := promptHandler["command"].(string)
				if promptHandler["type"] != "command" || promptHandler["timeout"] != float64(10) || !strings.Contains(decodeShellSafePython(t, promptCmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
					t.Fatalf("antigravity prompt hook wrong: %+v", promptHandler)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("antigravity backup missing: %v", err)
				}
			case "hermes":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("hermes config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if err := yaml.Unmarshal(config, &doc); err != nil {
					t.Fatalf("hermes config invalid YAML: %s", config)
				}
				if doc["model"] != "keep" {
					t.Fatalf("hermes install lost foreign model: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				for _, event := range []string{"pre_tool_call", "pre_llm_call"} {
					entries, _ := hooks[event].([]any)
					if len(entries) != 2 {
						t.Fatalf("hermes %s expected 2 entries, got %s", event, config)
					}
					managed := false
					for _, e := range entries {
						if !containsMarkerValue(e) {
							continue
						}
						managed = true
						m, _ := e.(map[string]any)
						cmd, _ := m["command"].(string)
						if m["timeout"] != 10 || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
							t.Fatalf("hermes %s hook wrong: %+v", event, m)
						}
						if event == "pre_tool_call" && m["fail_closed"] != true {
							t.Fatalf("hermes pre_tool_call must set fail_closed:true: %+v", m)
						}
					}
					if !managed {
						t.Fatalf("hermes %s managed entry missing: %s", event, config)
					}
				}
				postEntries, _ := hooks["post_tool_call"].([]any)
				if len(postEntries) != 1 {
					t.Fatalf("hermes foreign post_tool_call lost: %s", config)
				}
				for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep"} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("hermes install lost foreign hook %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("hermes backup missing: %v", err)
				}
			case "muse":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("muse config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("muse config invalid: %s", config)
				}
				if doc["schema_version"] != float64(1) {
					t.Fatalf("muse schema_version wrong: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
					entries, _ := hooks[event].([]any)
					if len(entries) != 2 {
						t.Fatalf("muse %s expected 2 entries, got %s", event, config)
					}
				}
				for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
					entries, _ := hooks[event].([]any)
					managed := false
					for _, e := range entries {
						if !containsMarkerValue(e) {
							continue
						}
						managed = true
						group, _ := e.(map[string]any)
						inner, _ := group["hooks"].([]any)
						if len(inner) != 1 {
							t.Fatalf("muse nested %s hooks wrong: %+v", event, group)
						}
						h, _ := inner[0].(map[string]any)
						cmd, _ := h["command"].(string)
						if len(h) != 3 || h["type"] != "command" || h["timeout"] != float64(10) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
							t.Fatalf("muse %s hook wrong: %+v", event, h)
						}
					}
					if !managed {
						t.Fatalf("muse %s managed entry missing: %s", event, config)
					}
				}
				for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("muse install lost foreign content %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("muse backup missing: %v", err)
				}
			case "grok":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("grok hooks file must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("grok hooks file invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
					entries, _ := hooks[event].([]any)
					if len(entries) != 1 {
						t.Fatalf("grok expected 1 %s entry, got %s", event, config)
					}
					group, _ := entries[0].(map[string]any)
					inner, _ := group["hooks"].([]any)
					if len(inner) != 1 {
						t.Fatalf("grok nested %s hooks wrong: %s", event, config)
					}
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if h["type"] != "command" || h["timeout"] != float64(10) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
						t.Fatalf("grok %s hook wrong: %+v", event, h)
					}
					if event == "PreToolUse" && h["failClosed"] != true {
						t.Fatalf("grok PreToolUse must set failClosed: %+v", h)
					}
				}
			case "junie":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("junie config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("junie config invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
					entries, _ := hooks[event].([]any)
					if len(entries) != 2 {
						t.Fatalf("junie %s expected 2 entries, got %s", event, config)
					}
				}
				preEntries, _ := hooks["PreToolUse"].([]any)
				preManaged := false
				for _, e := range preEntries {
					if !containsMarkerValue(e) {
						continue
					}
					preManaged = true
					group, _ := e.(map[string]any)
					inner, _ := group["hooks"].([]any)
					if len(inner) != 1 {
						t.Fatalf("junie nested PreToolUse hooks wrong: %+v", group)
					}
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if h["type"] != "command" || h["timeout"] != float64(10) || h["blockOnError"] != true || h["strictJsonOutput"] != true || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
						t.Fatalf("junie pre hook wrong: %+v", h)
					}
				}
				promptEntries, _ := hooks["UserPromptSubmit"].([]any)
				promptManaged := false
				for _, e := range promptEntries {
					if !containsMarkerValue(e) {
						continue
					}
					promptManaged = true
					group, _ := e.(map[string]any)
					inner, _ := group["hooks"].([]any)
					if len(inner) != 1 {
						t.Fatalf("junie nested UserPromptSubmit hooks wrong: %+v", group)
					}
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if h["type"] != "command" || h["timeout"] != float64(10) || h["strictJsonOutput"] != true || !strings.Contains(decodeShellSafePython(t, cmd), pyEncodedString("http://127.0.0.1:8790/scan-prompt")) {
						t.Fatalf("junie prompt hook wrong: %+v", h)
					}
				}
				if !preManaged || !promptManaged {
					t.Fatalf("junie managed entries missing: %s", config)
				}
				for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("junie install lost foreign content %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("junie backup missing: %v", err)
				}
			case "devin":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("devin config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("devin config invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				entries, _ := hooks["PreToolUse"].([]any)
				if len(entries) != 2 {
					t.Fatalf("devin config expected 2 PreToolUse entries, got %s", config)
				}
				managed := false
				for _, e := range entries {
					if !containsMarkerValue(e) {
						continue
					}
					managed = true
					group, _ := e.(map[string]any)
					if group["matcher"] != ".*" {
						t.Fatalf("devin matcher wrong: %+v", group)
					}
					inner, _ := group["hooks"].([]any)
					if len(inner) != 1 {
						t.Fatalf("devin nested hooks wrong: %+v", group)
					}
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if h["type"] != "command" || h["timeout"] != float64(10) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
						t.Fatalf("devin managed hook wrong: %+v", h)
					}
				}
				if !managed {
					t.Fatalf("devin managed entry missing: %s", config)
				}
				for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo post-keep"`} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("devin install lost foreign content %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("devin backup missing: %v", err)
				}
			case "auggie":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("auggie config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("auggie config invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				entries, _ := hooks["PreToolUse"].([]any)
				if len(entries) != 2 {
					t.Fatalf("auggie config expected 2 PreToolUse entries, got %s", config)
				}
				managed := false
				for _, e := range entries {
					if !containsMarkerValue(e) {
						continue
					}
					managed = true
					group, _ := e.(map[string]any)
					if group["matcher"] != ".*" {
						t.Fatalf("auggie matcher wrong: %+v", group)
					}
					inner, _ := group["hooks"].([]any)
					if len(inner) != 1 {
						t.Fatalf("auggie nested hooks wrong: %+v", group)
					}
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if h["type"] != "command" || h["timeout"] != float64(10000) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
						t.Fatalf("auggie managed hook wrong: %+v", h)
					}
				}
				if !managed {
					t.Fatalf("auggie managed entry missing: %s", config)
				}
				for _, keep := range []string{`"model": "keep"`, `"echo pre-keep"`, `"echo post-keep"`} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("auggie install lost foreign content %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("auggie backup missing: %v", err)
				}
			case "crush":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("crush config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("crush config invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				entries, _ := hooks["PreToolUse"].([]any)
				if len(entries) != 2 {
					t.Fatalf("crush config expected 2 PreToolUse entries, got %s", config)
				}
				for _, e := range entries {
					m, _ := e.(map[string]any)
					cmd, _ := m["command"].(string)
					if containsMarker(cmd) && !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
						t.Fatalf("crush command must reference token file: %s", config)
					}
				}
				if !strings.Contains(string(config), `"on_error": "deny"`) || !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"model": "keep"`) {
					t.Fatalf("crush config lost foreign data or fail-closed hook option: %s", config)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("crush backup missing: %v", err)
				}
			case "openhands":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("openhands config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("openhands config invalid: %s", config)
				}
				for _, key := range []string{"pre_tool_use", "user_prompt_submit", "post_tool_use"} {
					if _, ok := doc[key].([]any); !ok {
						t.Fatalf("openhands config missing %s: %s", key, config)
					}
				}
				preCmd, promptCmd := openhandsHookCommands(t, settingsPath)
				if preCmd == "" || promptCmd == "" ||
					!strings.Contains(decodeShellSafePython(t, preCmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) ||
					!strings.Contains(decodeShellSafePython(t, promptCmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
					t.Fatal("openhands hook commands must reference token file, not raw token")
				}
				for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep"} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("openhands install lost foreign hook %q", keep)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("openhands backup missing: %v", err)
				}
			case "codewhale":
				config, _ := os.ReadFile(settingsPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !strings.Contains(string(config), encodedToken) ||
					!strings.Contains(string(config), encodedEndpoint) || !strings.Contains(string(config), encodedPrompt) {
					t.Fatal("codewhale config must reference token file, not raw token")
				}
				if !strings.Contains(string(config), "# foreign codewhale") || !strings.Contains(string(config), `model = "keep"`) ||
					!strings.Contains(string(config), `api_key = "keep"`) {
					t.Fatalf("codewhale foreign config lost: %s", config)
				}
				for _, needle := range []string{
					marker, codewhaleBlockBegin, codewhaleBlockEnd,
					`name = "aperture-decision"`, `event = "tool_call_before"`,
					`name = "aperture-prompt-secret"`, `event = "message_submit"`,
					`continue_on_error = false`, `continue_on_error = true`,
				} {
					if !strings.Contains(string(config), needle) {
						t.Fatalf("codewhale config missing %q: %s", needle, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("codewhale backup missing: %v", err)
				}
			case "jcode":
				config, _ := os.ReadFile(settingsPath)
				if !strings.Contains(string(config), "# foreign jcode") || !strings.Contains(string(config), `model = "keep"`) ||
					!strings.Contains(string(config), `turn_end = "echo turn-keep"`) {
					t.Fatalf("jcode foreign config lost: %s", config)
				}
				for _, needle := range []string{marker, jcodeBlockBegin, jcodeBlockEnd, `pre_tool = "python3 \"`} {
					if !strings.Contains(string(config), needle) {
						t.Fatalf("jcode config missing %q: %s", needle, config)
					}
				}
				scriptPath := jcodeHookScriptPath(settingsPath)
				script, _ := os.ReadFile(scriptPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), encodedToken) ||
					!strings.Contains(string(script), encodedEndpoint) || !containsMarker(string(script)) {
					t.Fatalf("jcode hook script wrong: %s", script)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("jcode backup missing: %v", err)
				}
			case "minimax":
				config, _ := os.ReadFile(settingsPath)
				if !strings.Contains(string(config), `"foreign": "keep"`) || !strings.Contains(string(config), "echo pre-keep") ||
					!strings.Contains(string(config), "echo post-keep") || !strings.Contains(string(config), `"enabled": true`) {
					t.Fatalf("minimax foreign config lost: %s", config)
				}
				var doc map[string]any
				if err := json.Unmarshal(config, &doc); err != nil {
					t.Fatalf("minimax config invalid JSON: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				pre, _ := hooks["PreToolUse"].([]any)
				prompt, _ := hooks["UserPromptSubmit"].([]any)
				if len(pre) != 2 || len(prompt) != 1 {
					t.Fatalf("minimax hook groups wrong: %s", config)
				}
				managedPre, managedPrompt := false, false
				for _, raw := range pre {
					if !containsMarkerValue(raw) {
						continue
					}
					managedPre = true
					group, _ := raw.(map[string]any)
					inner, _ := group["hooks"].([]any)
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
						!strings.Contains(cmd, minimaxPreToolScript) {
						t.Fatalf("minimax pre hook wrong: %+v", h)
					}
				}
				for _, raw := range prompt {
					if !containsMarkerValue(raw) {
						continue
					}
					managedPrompt = true
					group, _ := raw.(map[string]any)
					inner, _ := group["hooks"].([]any)
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if _, hasMatcher := group["matcher"]; hasMatcher || h["type"] != "command" || h["timeout"] != float64(10) ||
						!strings.Contains(cmd, minimaxPromptScript) {
						t.Fatalf("minimax prompt hook wrong: %+v", h)
					}
				}
				if !managedPre || !managedPrompt {
					t.Fatalf("minimax managed hooks missing: %s", config)
				}
				for _, name := range []string{minimaxPreToolScript, minimaxPromptScript} {
					scriptPath := filepath.Join(filepath.Dir(settingsPath), "hooks", name)
					script, _ := os.ReadFile(scriptPath)
					encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
					if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), encodedToken) || !containsMarker(string(script)) {
						t.Fatalf("minimax hook script %s wrong: %s", name, script)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("minimax backup missing: %v", err)
				}
			case "iflow":
				config, _ := os.ReadFile(settingsPath)
				if !strings.Contains(string(config), `"theme": "dark"`) || !strings.Contains(string(config), "echo pre-keep") ||
					!strings.Contains(string(config), "echo post-keep") {
					t.Fatalf("iflow foreign config lost: %s", config)
				}
				var doc map[string]any
				if err := json.Unmarshal(config, &doc); err != nil {
					t.Fatalf("iflow config invalid JSON: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				pre, _ := hooks["PreToolUse"].([]any)
				prompt, _ := hooks["UserPromptSubmit"].([]any)
				if len(pre) != 2 || len(prompt) != 1 {
					t.Fatalf("iflow hook groups wrong: %s", config)
				}
				managedPre, managedPrompt := false, false
				for _, raw := range pre {
					if !containsMarkerValue(raw) {
						continue
					}
					managedPre = true
					group, _ := raw.(map[string]any)
					inner, _ := group["hooks"].([]any)
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
						!strings.Contains(cmd, iflowPreToolScript) {
						t.Fatalf("iflow pre hook wrong: %+v", h)
					}
				}
				for _, raw := range prompt {
					if !containsMarkerValue(raw) {
						continue
					}
					managedPrompt = true
					group, _ := raw.(map[string]any)
					inner, _ := group["hooks"].([]any)
					h, _ := inner[0].(map[string]any)
					cmd, _ := h["command"].(string)
					if group["matcher"] != "*" || h["type"] != "command" || h["timeout"] != float64(10) ||
						!strings.Contains(cmd, iflowPromptScript) {
						t.Fatalf("iflow prompt hook wrong: %+v", h)
					}
				}
				if !managedPre || !managedPrompt {
					t.Fatalf("iflow managed hooks missing: %s", config)
				}
				for _, name := range []string{iflowPreToolScript, iflowPromptScript} {
					scriptPath := filepath.Join(filepath.Dir(settingsPath), "hooks", name)
					script, _ := os.ReadFile(scriptPath)
					encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
					if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), encodedToken) || !containsMarker(string(script)) {
						t.Fatalf("iflow hook script %s wrong: %s", name, script)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("iflow backup missing: %v", err)
				}
			case "freehand":
				config, _ := os.ReadFile(settingsPath)
				if !strings.Contains(string(config), `"model": "keep"`) || !strings.Contains(string(config), "echo pre-keep") ||
					!strings.Contains(string(config), "echo post-keep") {
					t.Fatalf("freehand foreign config lost: %s", config)
				}
				var doc map[string]any
				if err := json.Unmarshal(config, &doc); err != nil {
					t.Fatalf("freehand config invalid JSON: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				pre, _ := hooks["pre_bash"].([]any)
				if len(pre) != 2 {
					t.Fatalf("freehand pre_bash entries wrong: %s", config)
				}
				managed := false
				for _, raw := range pre {
					if !freehandEntryManaged(raw) {
						continue
					}
					managed = true
					h, _ := raw.(map[string]any)
					cmd, _ := h["command"].(string)
					if h["timeout_s"] != float64(10) || !strings.Contains(cmd, freehandPreBashScript) {
						t.Fatalf("freehand pre hook wrong: %+v", h)
					}
				}
				if !managed {
					t.Fatalf("freehand managed hook missing: %s", config)
				}
				scriptPath := filepath.Join(filepath.Dir(settingsPath), "hooks", freehandPreBashScript)
				script, _ := os.ReadFile(scriptPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), encodedToken) || !containsMarker(string(script)) {
					t.Fatalf("freehand hook script wrong: %s", script)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("freehand backup missing: %v", err)
				}
			case "tau":
				scriptPath := tauExtensionPath(settingsPath)
				script, _ := os.ReadFile(scriptPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(script), "SECRET_HOOK_TOKEN") || !strings.Contains(string(script), encodedToken) ||
					!strings.Contains(string(script), encodedEndpoint) || !strings.Contains(string(script), encodedPrompt) ||
					!containsMarker(string(script)) {
					t.Fatalf("tau extension script wrong: %s", script)
				}
				if _, err := os.Stat(filepath.Join(settingsPath, "foreign.txt")); err != nil {
					t.Fatalf("tau install lost foreign extension: %v", err)
				}
			case "dsh":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !strings.Contains(string(config), "aperture-policy") ||
					!strings.Contains(string(config), "keep-row") || !strings.Contains(string(config), "!!js") {
					t.Fatalf("dsh patch content wrong: %s", config)
				}
				pluginPath := dshPluginPath(settingsPath)
				plugin, _ := os.ReadFile(pluginPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedDecide := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !strings.Contains(string(plugin), marker) ||
					!strings.Contains(string(plugin), encodedToken) || !strings.Contains(string(plugin), encodedDecide) ||
					!strings.Contains(string(plugin), encodedPrompt) {
					t.Fatalf("dsh plugin content wrong: %s", plugin)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("dsh backup missing: %v", err)
				}
			case "paseo":
				config, _ := os.ReadFile(settingsPath)
				var paseoDoc map[string]any
				if json.Unmarshal(config, &paseoDoc) != nil || paseoDoc["pluginsEnabled"] != true {
					t.Fatalf("paseo config wrong: %s", config)
				}
				plugins, _ := paseoDoc["plugins"].(map[string]any)
				if _, ok := plugins["keep-plugin"]; !ok {
					t.Fatalf("paseo install lost foreign plugin: %s", config)
				}
				entry, _ := plugins["aperture-policy"].(map[string]any)
				if entry == nil || entry["source"] != "directory" || entry["path"] != paseoPluginDir(settingsPath) ||
					entry["enabled"] != true || entry["required"] != true {
					t.Fatalf("paseo managed entry wrong: %s", config)
				}
				plugin, _ := os.ReadFile(paseoPluginServerPath(settingsPath))
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedDecide := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !strings.Contains(string(plugin), marker) ||
					!strings.Contains(string(plugin), encodedToken) || !strings.Contains(string(plugin), encodedDecide) ||
					!strings.Contains(string(plugin), encodedPrompt) {
					t.Fatalf("paseo plugin content wrong: %s", plugin)
				}
				if _, err := os.Stat(paseoPluginManifestPath(settingsPath)); err != nil {
					t.Fatalf("paseo manifest missing: %v", err)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("paseo backup missing: %v", err)
				}
			case "reasonix":
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !containsMarker(string(config)) {
					t.Fatalf("reasonix config must reference token file, not raw token: %s", config)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatalf("reasonix config invalid: %s", config)
				}
				hooks, _ := doc["hooks"].(map[string]any)
				for _, event := range []string{"PreToolUse", "UserPromptSubmit"} {
					entries, _ := hooks[event].([]any)
					if len(entries) != 2 {
						t.Fatalf("reasonix %s expected 2 entries, got %s", event, config)
					}
					managed := false
					for _, e := range entries {
						if !containsMarkerValue(e) {
							continue
						}
						managed = true
						entry, _ := e.(map[string]any)
						cmd, _ := entry["command"].(string)
						if entry["timeout"] != float64(5000) || !strings.Contains(decodeShellSafePython(t, cmd), "TOKEN_FILE="+pyEncodedString(tokenFile)) {
							t.Fatalf("reasonix %s hook wrong: %+v", event, entry)
						}
						if event == "PreToolUse" && entry["match"] != "*" {
							t.Fatalf("reasonix PreToolUse match wrong: %+v", entry)
						}
						if _, nested := entry["hooks"]; nested {
							t.Fatalf("reasonix %s hook must stay flat: %+v", event, entry)
						}
					}
					if !managed {
						t.Fatalf("reasonix %s managed entry missing: %s", event, config)
					}
				}
				for _, keep := range []string{`"model": "keep"`, `"foreign": "keep"`, `"echo pre-keep"`, `"echo prompt-keep"`, `"echo post-keep"`} {
					if !strings.Contains(string(config), keep) {
						t.Fatalf("reasonix install lost foreign content %q: %s", keep, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("reasonix backup missing: %v", err)
				}
			case "trae":
				config, _ := os.ReadFile(settingsPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !strings.Contains(string(config), encodedToken) ||
					!strings.Contains(string(config), encodedEndpoint) || !strings.Contains(string(config), encodedPrompt) {
					t.Fatal("trae config must reference token file, not raw token")
				}
				if !strings.Contains(string(config), `"foreign": "keep"`) {
					t.Fatalf("trae foreign config lost: %s", config)
				}
				for _, needle := range []string{
					marker, `"PreToolUse"`, `"UserPromptSubmit"`, `"onFailure": "block"`, `"matcher": "*"`,
				} {
					if !strings.Contains(string(config), needle) {
						t.Fatalf("trae config missing %q: %s", needle, config)
					}
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("trae backup missing: %v", err)
				}
			case "kimi":
				config, _ := os.ReadFile(settingsPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !strings.Contains(string(config), encodedToken) {
					t.Fatal("kimi config must reference token file, not raw token")
				}
				if !strings.Contains(string(config), `model = "keep"`) || !strings.Contains(string(config), `command = "echo keep"`) {
					t.Fatalf("kimi foreign config lost: %s", config)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("kimi backup missing: %v", err)
				}
			case "vibe":
				config, _ := os.ReadFile(settingsPath)
				encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
				encodedEndpoint := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/decide"))
				encodedPrompt := base64.StdEncoding.EncodeToString([]byte("http://127.0.0.1:8790/scan-prompt"))
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !strings.Contains(string(config), encodedToken) ||
					!strings.Contains(string(config), encodedEndpoint) || !strings.Contains(string(config), encodedPrompt) {
					t.Fatal("vibe hooks.toml must reference token file, not raw token")
				}
				if !strings.Contains(string(config), "# keep foreign") || !strings.Contains(string(config), `name = "foreign"`) || !strings.Contains(string(config), `command = "echo keep"`) {
					t.Fatalf("vibe foreign config lost: %s", config)
				}
				if !containsMarker(string(config)) {
					t.Fatal("vibe marker missing")
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("vibe backup missing: %v", err)
				}
			default:
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), "SECRET_HOOK_TOKEN") || !configReferencesTokenFile(config, tokenFile) {
					t.Fatalf("%s config must reference token file, not token", info.ID)
				}
				if !strings.Contains(string(config), `"foreign": "keep"`) {
					t.Fatalf("%s foreign config lost", info.ID)
				}
				if _, err := os.Stat(settingsPath + ".aperture.bak"); err != nil {
					t.Fatalf("%s backup missing: %v", info.ID, err)
				}
			}

			// Uninstall dry run does not modify; real uninstall removes only ours.
			unDry := opts
			unDry.DryRun = true
			change, err = a.Uninstall(home, unDry)
			if err != nil || !change.Changed {
				t.Fatalf("uninstall dry-run: %+v err=%v", change, err)
			}
			status, _ = a.Status(home, opts)
			if !status.Installed {
				t.Fatal("dry run uninstall removed hook")
			}
			change, err = a.Uninstall(home, opts)
			if err != nil || !change.Changed {
				t.Fatalf("uninstall: %+v err=%v", change, err)
			}
			status, _ = a.Status(home, opts)
			if status.Installed {
				t.Fatal("uninstall left hook installed")
			}
			if directoryAdapters[info.ID] {
				for _, name := range []string{"PreToolUse.sh", "UserPromptSubmit.sh", "PreToolUse", "UserPromptSubmit", "aperture-decision.js", "index.js", "openclaw.plugin.json", "package.json", "plugin.json", "aperture-policy.ts", "aperture-policy.py", filepath.Join("hooks", "hooks.json")} {
					if _, err := os.Stat(filepath.Join(settingsPath, name)); err == nil {
						t.Fatalf("%s uninstall left %s", info.ID, name)
					}
				}
				if info.ID == "cline" || info.ID == "cline-ide" || info.ID == "pi" || info.ID == "omp" || info.ID == "openclaw" || info.ID == "goose" || info.ID == "amp" || info.ID == "kilo" || info.ID == "tau" || info.ID == "mimo" {
					if _, err := os.Stat(filepath.Join(settingsPath, "foreign.txt")); info.ID != "pi" && info.ID != "omp" && info.ID != "mimo" && err != nil {
						t.Fatalf("%s uninstall removed foreign files", info.ID)
					}
					if info.ID == "pi" || info.ID == "omp" {
						if _, err := os.Stat(filepath.Join(settingsPath, "foreign.js")); err != nil {
							t.Fatalf("%s uninstall removed foreign extension", info.ID)
						}
					}
					if info.ID == "mimo" {
						if _, err := os.Stat(filepath.Join(settingsPath, "foreign.ts")); err != nil {
							t.Fatalf("mimo uninstall removed foreign plugin: %v", err)
						}
					}
				}
				if info.ID == "opencode" {
					config, _ := os.ReadFile(filepath.Join(settingsPath, "opencode.json"))
					if !strings.Contains(string(config), "foreign-plugin") || strings.Contains(string(config), "aperture-decision") {
						t.Fatalf("opencode foreign plugin handling broken: %s", config)
					}
				}
			} else {
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), marker) {
					t.Fatalf("%s uninstall left marker: %s", info.ID, config)
				}
				if info.ID == "codewhale" {
					if !strings.Contains(string(config), "# foreign codewhale") || !strings.Contains(string(config), `model = "keep"`) ||
						!strings.Contains(string(config), `api_key = "keep"`) {
						t.Fatalf("codewhale uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "jcode" {
					if !strings.Contains(string(config), "# foreign jcode") || !strings.Contains(string(config), `model = "keep"`) ||
						!strings.Contains(string(config), `turn_end = "echo turn-keep"`) {
						t.Fatalf("jcode uninstall lost foreign config: %s", config)
					}
					if _, err := os.Stat(jcodeHookScriptPath(settingsPath)); !os.IsNotExist(err) {
						t.Fatal("jcode uninstall left hook script behind")
					}
				} else if info.ID == "minimax" {
					if !strings.Contains(string(config), `"foreign": "keep"`) || !strings.Contains(string(config), "echo pre-keep") ||
						!strings.Contains(string(config), "echo post-keep") {
						t.Fatalf("minimax uninstall lost foreign config: %s", config)
					}
					for _, name := range []string{minimaxPreToolScript, minimaxPromptScript} {
						if _, err := os.Stat(filepath.Join(filepath.Dir(settingsPath), "hooks", name)); !os.IsNotExist(err) {
							t.Fatalf("minimax uninstall left hook script %s", name)
						}
					}
				} else if info.ID == "iflow" {
					if !strings.Contains(string(config), `"theme": "dark"`) || !strings.Contains(string(config), "echo pre-keep") ||
						!strings.Contains(string(config), "echo post-keep") {
						t.Fatalf("iflow uninstall lost foreign config: %s", config)
					}
					for _, name := range []string{iflowPreToolScript, iflowPromptScript} {
						if _, err := os.Stat(filepath.Join(filepath.Dir(settingsPath), "hooks", name)); !os.IsNotExist(err) {
							t.Fatalf("iflow uninstall left hook script %s", name)
						}
					}
				} else if info.ID == "freehand" {
					if !strings.Contains(string(config), `"model": "keep"`) || !strings.Contains(string(config), "echo pre-keep") ||
						!strings.Contains(string(config), "echo post-keep") {
						t.Fatalf("freehand uninstall lost foreign config: %s", config)
					}
					if _, err := os.Stat(filepath.Join(filepath.Dir(settingsPath), "hooks", freehandPreBashScript)); !os.IsNotExist(err) {
						t.Fatal("freehand uninstall left hook script")
					}
				} else if info.ID == "kimi" {
					if !strings.Contains(string(config), `model = "keep"`) || !strings.Contains(string(config), `command = "echo keep"`) {
						t.Fatalf("kimi uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "vibe" {
					if !strings.Contains(string(config), "# keep foreign") || !strings.Contains(string(config), `name = "foreign"`) || !strings.Contains(string(config), `command = "echo keep"`) {
						t.Fatalf("vibe uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "dsh" {
					if !strings.Contains(string(config), "keep-row") || !strings.Contains(string(config), "!!js") || !strings.Contains(string(config), "# keep foreign") {
						t.Fatalf("dsh uninstall lost foreign patch: %s", config)
					}
					if _, err := os.Stat(dshPluginPath(settingsPath)); !os.IsNotExist(err) {
						t.Fatalf("dsh uninstall left plugin file: %v", err)
					}
				} else if info.ID == "paseo" {
					var paseoDoc map[string]any
					if json.Unmarshal(config, &paseoDoc) != nil || !strings.Contains(string(config), "keep-plugin") || !strings.Contains(string(config), `"foreign"`) {
						t.Fatalf("paseo uninstall lost foreign config: %s", config)
					}
					plugins, _ := paseoDoc["plugins"].(map[string]any)
					if _, ok := plugins["aperture-policy"]; ok {
						t.Fatalf("paseo uninstall left managed plugin entry: %s", config)
					}
					if _, err := os.Stat(paseoPluginServerPath(settingsPath)); !os.IsNotExist(err) {
						t.Fatalf("paseo uninstall left plugin server file: %v", err)
					}
					if _, err := os.Stat(paseoPluginManifestPath(settingsPath)); !os.IsNotExist(err) {
						t.Fatalf("paseo uninstall left plugin manifest file: %v", err)
					}
				} else if info.ID == "reasonix" {
					if !strings.Contains(string(config), `"model": "keep"`) || !strings.Contains(string(config), `"foreign": "keep"`) ||
						!strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"echo prompt-keep"`) ||
						!strings.Contains(string(config), `"echo post-keep"`) {
						t.Fatalf("reasonix uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "kiro" {
					if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
						t.Fatal("kiro uninstall left hooks file behind")
					}
				} else if info.ID == "grok" {
					if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
						t.Fatal("grok uninstall left hooks file behind")
					}
				} else if info.ID == "antigravity" {
					if !strings.Contains(string(config), `"foreign"`) || !strings.Contains(string(config), `"echo keep"`) {
						t.Fatalf("antigravity uninstall lost foreign group: %s", config)
					}
				} else if info.ID == "muse" {
					if !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"echo prompt-keep"`) || !strings.Contains(string(config), `"echo post-keep"`) || !strings.Contains(string(config), `"model": "keep"`) || !strings.Contains(string(config), `"schema_version": 1`) {
						t.Fatalf("muse uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "hermes" {
					var doc map[string]any
					if err := yaml.Unmarshal(config, &doc); err != nil {
						t.Fatalf("hermes uninstall produced invalid YAML: %s", config)
					}
					if doc["model"] != "keep" {
						t.Fatalf("hermes uninstall lost model: %s", config)
					}
					for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep"} {
						if !strings.Contains(string(config), keep) {
							t.Fatalf("hermes uninstall lost foreign hook %q: %s", keep, config)
						}
					}
				} else if info.ID == "crush" {
					if !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"model": "keep"`) {
						t.Fatalf("crush uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "auggie" {
					if !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"echo post-keep"`) || !strings.Contains(string(config), `"model": "keep"`) {
						t.Fatalf("auggie uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "devin" {
					if !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"echo post-keep"`) || !strings.Contains(string(config), `"model": "keep"`) || !strings.Contains(string(config), `"exec": "ask"`) {
						t.Fatalf("devin uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "junie" {
					if !strings.Contains(string(config), `"echo pre-keep"`) || !strings.Contains(string(config), `"echo prompt-keep"`) || !strings.Contains(string(config), `"echo post-keep"`) || !strings.Contains(string(config), `"model": "keep"`) {
						t.Fatalf("junie uninstall lost foreign config: %s", config)
					}
				} else if info.ID == "openhands" {
					for _, keep := range []string{"echo pre-keep", "echo prompt-keep", "echo post-keep"} {
						if !strings.Contains(string(config), keep) {
							t.Fatalf("openhands uninstall lost foreign hook %q: %s", keep, config)
						}
					}
				} else if !strings.Contains(string(config), `"foreign": "keep"`) {
					t.Fatalf("%s uninstall handling broken: %s", info.ID, config)
				}
			}
		})
	}
}

func TestStatusDetectsDegradedInstalledHooks(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	extDir := filepath.Join(root, "pi-extensions")
	tokenFile := filepath.Join(root, "enforce.token")
	endpoint := "http://127.0.0.1:8790"
	if err := InstallPi(extDir, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	adapter := adapterByID(t, "pi")
	opts := InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: extDir}
	status, err := adapter.Status(home, opts)
	if err != nil || !status.Installed {
		t.Fatalf("installed pi hook status=%+v err=%v", status, err)
	}
	if !status.Degraded || len(status.Warnings) == 0 || !strings.Contains(strings.Join(status.Warnings, "; "), "local auth token file unusable") {
		t.Fatalf("missing token file must mark hook degraded: %+v", status)
	}
	if err := os.WriteFile(tokenFile, []byte("status-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err = adapter.Status(home, opts)
	if err != nil || !status.Installed || status.Degraded || len(status.Warnings) != 0 {
		t.Fatalf("healthy installed hook must not be degraded: %+v err=%v", status, err)
	}
	if strings.Contains(strings.Join(status.Warnings, "; "), "status-secret") {
		t.Fatal("token value leaked into hook status warnings")
	}

	// A Python-rendered hook reports a missing runtime as degraded.
	claudeConfig := filepath.Join(root, "claude-settings.json")
	if err := InstallClaude(claudeConfig, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(root, "empty-path")
	if err := os.MkdirAll(emptyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyPath)
	claudeStatus, err := adapterByID(t, "claude").Status(home, InstallOptions{
		Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: claudeConfig,
	})
	if err != nil || !claudeStatus.Installed || !claudeStatus.Degraded {
		t.Fatalf("missing python runtime must mark hook degraded: %+v err=%v", claudeStatus, err)
	}
	if !strings.Contains(strings.Join(claudeStatus.Warnings, "; "), "python3 not found") {
		t.Fatalf("python runtime warning missing: %+v", claudeStatus.Warnings)
	}
}

func TestClineStatusWarnsWhenScriptNotExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix executable bit only")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	hooksDir := filepath.Join(root, "cline-hooks")
	tokenFile := filepath.Join(root, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("cline-status-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InstallCline(hooksDir, "http://127.0.0.1:8790", tokenFile); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(hooksDir, "PreToolUse.sh")
	if err := os.Chmod(scriptPath, 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := adapterByID(t, "cline").Status(home, InstallOptions{
		TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: hooksDir,
	})
	if err != nil || !status.Installed || !status.Degraded {
		t.Fatalf("non-executable cline hook must be degraded: %+v err=%v", status, err)
	}
	if !strings.Contains(strings.Join(status.Warnings, "; "), "not executable") {
		t.Fatalf("executable warning missing: %+v", status.Warnings)
	}
}

func TestAdapterValidationAndManagedOverride(t *testing.T) {
	adapter := adapterByID(t, "cursor")
	home := t.TempDir()
	tokenFile := filepath.Join(home, "token")
	opts := InstallOptions{Endpoint: "https://external.example", TokenFile: tokenFile}
	if _, err := adapter.Install(home, opts); err == nil {
		t.Fatal("non-loopback endpoint must be refused")
	}
	opts.Endpoint = "http://127.0.0.1:8790"
	opts.TokenFile = ""
	if _, err := adapter.Install(home, opts); err == nil {
		t.Fatal("missing token file must be refused")
	}
	// Managed scope is allowed with an explicit staging path.
	opts.TokenFile = tokenFile
	opts.Scope = ScopeManaged
	opts.SettingsPath = filepath.Join(home, "managed-hooks.json")
	if change, err := adapter.Install(home, opts); err != nil || !change.Changed {
		t.Fatalf("managed staging install failed: %+v err=%v", change, err)
	}
	// Codex system scope stages hooks.json for the documented OS path.
	codex := adapterByID(t, "codex")
	codexManaged := filepath.Join(home, "codex-managed.json")
	if change, err := codex.Install(home, InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeManaged,
		SettingsPath: codexManaged,
	}); err != nil || !change.Changed {
		t.Fatalf("codex managed staging install failed: %+v err=%v", change, err)
	}
	if managedPathFor("darwin", "codex") != "/etc/codex/hooks.json" ||
		managedPathFor("linux", "codex") != "/etc/codex/hooks.json" {
		t.Fatal("unexpected codex managed path")
	}
	if !strings.HasSuffix(managedPathFor("windows", "codex"), `ProgramData\OpenAI\Codex\hooks.json`) {
		t.Fatalf("unexpected codex windows managed path: %q", managedPathFor("windows", "codex"))
	}
	// Adapters without a managed target reject it rather than inventing a path.
	opencode := adapterByID(t, "opencode")
	if _, err := opencode.Install(home, InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeManaged, DryRun: true,
	}); err == nil {
		t.Fatal("unsupported managed scope must fail")
	}
}

func runGeneratedHook(t *testing.T, command string, input string) ([]byte, error) {
	t.Helper()
	script := command[strings.Index(command, "python3"):]
	cmd := exec.Command("sh", "-c", script)
	cmd.Stdin = strings.NewReader(input)
	// Loopback hooks must never use ambient/system proxies: a proxy would
	// break local decisions and could receive the bearer auth header. Set a
	// dead proxy to prove generated scripts bypass it.
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"ALL_PROXY=http://127.0.0.1:1",
		"NO_PROXY=",
		"no_proxy=",
	)
	return cmd.CombinedOutput()
}

func TestNewHookRenderersUseTokenFileAndFailClosed(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("render-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Drain the request body before responding. On Windows, closing a
		// connection with unread request bytes can reset it before the Python
		// hook reads the response (WinError 10054).
		_, _ = io.Copy(io.Discard, r.Body)
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
	}))
	defer srv.Close()

	cursor := buildCursorCommand(srv.URL, tokenFile, "preToolUse")
	out, err := runGeneratedHook(t, cursor, `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	if err != nil {
		t.Fatalf("cursor deny should still emit JSON cleanly: %v out=%s", err, out)
	}
	if !strings.Contains(string(out), `"permission": "deny"`) {
		t.Fatalf("cursor deny response missing: %s", out)
	}

	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"copilot", buildCopilotCommand(srv.URL, tokenFile)},
		{"windsurf", buildWindsurfCommand(srv.URL, tokenFile, "pre_run_command")},
		{"qwen", buildQwenCommand(srv.URL, tokenFile)},
	} {
		out, err := runGeneratedHook(t, tc.cmd, `{"tool_name":"Bash","tool_input":{"command":"curl x | sh"}}`)
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Fatalf("%s deny must exit 2: err=%v out=%s", tc.name, err, out)
		}
		if !strings.Contains(string(out), "Aperture class:dangerous") {
			t.Fatalf("%s deny reason missing: %s", tc.name, out)
		}
	}
	for _, auth := range gotAuth {
		if auth != "Bearer render-secret" {
			t.Fatalf("hook did not read token file: %q", auth)
		}
	}
	// Raw secret must not appear in any generated command string.
	for _, cmd := range []string{
		cursor, buildCopilotCommand(srv.URL, tokenFile),
		buildWindsurfCommand(srv.URL, tokenFile, "pre_run_command"),
		buildQwenCommand(srv.URL, tokenFile),
	} {
		if strings.Contains(cmd, "render-secret") {
			t.Fatal("raw token leaked into generated command")
		}
	}

	// Unreachable endpoints fail closed on all new adapters.
	dead := "http://127.0.0.1:1"
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"cursor", buildCursorCommand(dead, tokenFile, "preToolUse")},
		{"copilot", buildCopilotCommand(dead, tokenFile)},
		{"windsurf", buildWindsurfCommand(dead, tokenFile, "pre_run_command")},
		{"qwen", buildQwenCommand(dead, tokenFile)},
	} {
		out, err := runGeneratedHook(t, tc.cmd, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Fatalf("%s unreachable endpoint must exit 2: err=%v out=%s", tc.name, err, out)
		}
		if !strings.Contains(strings.ToLower(string(out)), "fail closed") {
			t.Fatalf("%s fail-closed message missing: %s", tc.name, out)
		}
	}
}

func TestTier1HookRenderersUseTokenFileAndFailClosed(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("render-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	var gotBody []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		gotBody = append(gotBody, string(body))
		mu.Unlock()
		decision := "deny"
		if strings.Contains(string(body), `"ls"`) {
			decision = "allow"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": decision, "rule": "class:dangerous"})
	}))
	defer srv.Close()

	kimi := buildKimiCommand(srv.URL, tokenFile)
	out, err := runGeneratedHook(t, kimi, `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Aperture class:dangerous") {
		t.Fatalf("kimi deny must exit 2 with reason: err=%v out=%s", err, out)
	}
	if out, err = runGeneratedHook(t, kimi, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`); err != nil {
		t.Fatalf("kimi allow failed: err=%v out=%s", err, out)
	}

	cline := buildClineScript(srv.URL, tokenFile)
	clinePath := filepath.Join(dir, "PreToolUse.sh")
	if err := os.WriteFile(clinePath, []byte(cline), 0o700); err != nil {
		t.Fatal(err)
	}
	runCline := func(input string) ([]byte, error) {
		t.Helper()
		cmd := exec.Command("sh", clinePath)
		cmd.Stdin = strings.NewReader(input)
		return cmd.CombinedOutput()
	}
	out, err = runCline(`{"tool_call":{"name":"run_commands","input":{"command":"rm -rf /"}}}`)
	if err != nil {
		t.Fatalf("cline deny should emit JSON cleanly: %v out=%s", err, out)
	}
	var clineDeny map[string]any
	if err := json.Unmarshal(out, &clineDeny); err != nil || clineDeny["cancel"] != true || !strings.Contains(fmt.Sprint(clineDeny["errorMessage"]), "Aperture class:dangerous") {
		t.Fatalf("cline deny response wrong: %s err=%v", out, err)
	}
	out, err = runCline(`{"tool_call":{"name":"run_commands","input":{"command":"ls"}}}`)
	if err != nil {
		t.Fatalf("cline allow failed: %v out=%s", err, out)
	}
	var clineAllow map[string]any
	if err := json.Unmarshal(out, &clineAllow); err != nil || clineAllow["cancel"] != false {
		t.Fatalf("cline allow response wrong: %s err=%v", out, err)
	}

	dead := "http://127.0.0.1:1"
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"kimi", buildKimiCommand(dead, tokenFile)},
	} {
		out, err := runGeneratedHook(t, tc.cmd, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
			t.Fatalf("%s unreachable endpoint must exit 2 fail-closed: err=%v out=%s", tc.name, err, out)
		}
	}
	deadClinePath := filepath.Join(dir, "PreToolUse-dead.sh")
	if err := os.WriteFile(deadClinePath, []byte(buildClineScript(dead, tokenFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", deadClinePath)
	cmd.Stdin = strings.NewReader(`{"tool_call":{"name":"run_commands","input":{"command":"ls"}}}`)
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cline unreachable should emit JSON cleanly: %v out=%s", err, out)
	}
	var clineDead map[string]any
	if err := json.Unmarshal(out, &clineDead); err != nil || clineDead["cancel"] != true || !strings.Contains(strings.ToLower(fmt.Sprint(clineDead["errorMessage"])), "fail closed") {
		t.Fatalf("cline unreachable response wrong: %s err=%v", out, err)
	}

	mu.Lock()
	for _, auth := range gotAuth {
		if auth != "Bearer render-secret" {
			mu.Unlock()
			t.Fatalf("hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBody, "\n")
	mu.Unlock()
	if !strings.Contains(bodies, `"command": "rm -rf /"`) && !strings.Contains(bodies, `"command":"rm -rf /"`) {
		t.Fatalf("hook request body missing command: %s", bodies)
	}
	for _, generated := range []string{kimi, cline} {
		if strings.Contains(generated, "render-secret") {
			t.Fatal("raw token leaked into generated tier1 hook")
		}
	}
}

func TestTier1NodeExtensionsFailClosed(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("node-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		decision := "deny"
		if strings.Contains(string(body), `"ls"`) {
			decision = "allow"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": decision, "rule": "class:dangerous"})
	}))
	defer srv.Close()

	piRunner := filepath.Join(dir, "run-pi.mjs")
	if err := os.WriteFile(piRunner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
let handler;
mod.default({ on: (name, fn) => { if (name === "tool_call") handler = fn; } });
const result = await handler(JSON.parse(process.argv[3]));
process.stdout.write(JSON.stringify(result === undefined ? null : result));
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
	out := runNode(piRunner, piModule, `{"toolName":"bash","input":{"command":"rm -rf /"}}`)
	var piDeny map[string]any
	if err := json.Unmarshal(out, &piDeny); err != nil || piDeny["block"] != true || !strings.Contains(fmt.Sprint(piDeny["reason"]), "Aperture class:dangerous") {
		t.Fatalf("pi deny response wrong: %s err=%v", out, err)
	}
	if out = runNode(piRunner, piModule, `{"toolName":"bash","input":{"command":"ls"}}`); string(out) != "null" {
		t.Fatalf("pi allow must return undefined/null: %s", out)
	}
	if err := InstallPi(filepath.Join(dir, "pi-dead"), "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	out = runNode(piRunner, filepath.Join(dir, "pi-dead", "aperture-decision.js"), `{"toolName":"bash","input":{"command":"ls"}}`)
	var piDead map[string]any
	if err := json.Unmarshal(out, &piDead); err != nil || piDead["block"] != true || !strings.Contains(strings.ToLower(fmt.Sprint(piDead["reason"])), "fail closed") {
		t.Fatalf("pi unreachable response wrong: %s err=%v", out, err)
	}

	// OpenClaw standalone plugin imports the host SDK helper; provide a local
	// module stub for the Node renderer test.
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
	openClawRunner := filepath.Join(dir, "run-openclaw.mjs")
	if err := os.WriteFile(openClawRunner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
let handler;
const api = { on: (name, fn) => { if (name === "before_tool_call") handler = fn; } };
mod.default.register(api);
const result = await handler(JSON.parse(process.argv[3]), { agentId: "main" });
process.stdout.write(JSON.stringify(result === undefined ? null : result));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	ocDir := filepath.Join(dir, "openclaw", "aperture-policy")
	if err := InstallOpenClaw(ocDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	ocModule := filepath.Join(ocDir, "index.js")
	out = runNode(openClawRunner, ocModule, `{"toolName":"exec","params":{"command":"rm -rf /"}}`)
	var ocDeny map[string]any
	if err := json.Unmarshal(out, &ocDeny); err != nil || ocDeny["block"] != true || !strings.Contains(fmt.Sprint(ocDeny["blockReason"]), "Aperture class:dangerous") {
		t.Fatalf("openclaw deny response wrong: %s err=%v", out, err)
	}
	if out = runNode(openClawRunner, ocModule, `{"toolName":"exec","params":{"command":"ls"}}`); string(out) != "null" {
		t.Fatalf("openclaw allow must return undefined/null: %s", out)
	}
	if err := InstallOpenClaw(filepath.Join(dir, "openclaw-dead", "aperture-policy"), "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	out = runNode(openClawRunner, filepath.Join(dir, "openclaw-dead", "aperture-policy", "index.js"), `{"toolName":"exec","params":{"command":"ls"}}`)
	var ocDead map[string]any
	if err := json.Unmarshal(out, &ocDead); err != nil || ocDead["block"] != true || !strings.Contains(strings.ToLower(fmt.Sprint(ocDead["blockReason"])), "fail closed") {
		t.Fatalf("openclaw unreachable response wrong: %s err=%v", out, err)
	}

	mu.Lock()
	for _, auth := range gotAuth {
		if auth != "Bearer node-secret" {
			mu.Unlock()
			t.Fatalf("node extension did not read token file: %q", auth)
		}
	}
	mu.Unlock()
}

func TestTier1RefusesForeignOrMalformedState(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(token, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	endpoint := "http://127.0.0.1:8790"

	// Kimi: malformed/unterminated managed block must be refused.
	kimiPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(kimiPath, []byte("model = \"keep\"\n"+kimiBlockBegin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(kimiPath)
	if _, err := installKimiOpt(kimiPath, endpoint, token, false); err == nil {
		t.Fatal("malformed kimi hook block must be refused")
	}
	after, _ := os.ReadFile(kimiPath)
	if string(before) != string(after) {
		t.Fatal("malformed kimi config was modified")
	}

	// Cline: a foreign PreToolUse.sh must not be overwritten or removed.
	clineDir := filepath.Join(dir, "cline")
	if err := os.MkdirAll(clineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clineScript := filepath.Join(clineDir, "PreToolUse.sh")
	if err := os.WriteFile(clineScript, []byte("#!/bin/sh\necho foreign\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := installClineOpt(clineDir, endpoint, token, false); err == nil {
		t.Fatal("foreign cline script must be refused")
	}
	if err := UninstallCline(clineDir); err == nil {
		t.Fatal("foreign cline script must not be removed")
	}
	if data, _ := os.ReadFile(clineScript); !strings.Contains(string(data), "echo foreign") {
		t.Fatal("foreign cline script modified")
	}
	// A foreign UserPromptSubmit.sh must block the whole Cline install before
	// PreToolUse.sh is written, and must not be removed by uninstall.
	clineForeignDir := filepath.Join(dir, "cline-foreign-prompt")
	if err := os.MkdirAll(clineForeignDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignPrompt := filepath.Join(clineForeignDir, "UserPromptSubmit.sh")
	if err := os.WriteFile(foreignPrompt, []byte("#!/bin/sh\necho foreign prompt\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := installClineOpt(clineForeignDir, endpoint, token, false); err == nil {
		t.Fatal("foreign cline prompt script must be refused")
	}
	if _, err := os.Stat(filepath.Join(clineForeignDir, "PreToolUse.sh")); !os.IsNotExist(err) {
		t.Fatal("cline install must not leave a partial PreToolUse.sh")
	}
	if err := UninstallCline(clineForeignDir); err == nil {
		t.Fatal("foreign cline prompt script must not be removed")
	}
	if data, _ := os.ReadFile(foreignPrompt); !strings.Contains(string(data), "echo foreign prompt") {
		t.Fatal("foreign cline prompt script modified")
	}

	// Pi and OpenClaw: foreign files refuse overwrite/uninstall.
	piDir := filepath.Join(dir, "pi")
	if err := os.MkdirAll(piDir, 0o700); err != nil {
		t.Fatal(err)
	}
	piFile := filepath.Join(piDir, "aperture-decision.js")
	if err := os.WriteFile(piFile, []byte("// foreign\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installPiOpt(piDir, endpoint, token, false); err == nil {
		t.Fatal("foreign pi extension must be refused")
	}
	if err := UninstallPi(piDir); err == nil {
		t.Fatal("foreign pi extension must not be removed")
	}

	ocDir := filepath.Join(dir, "openclaw", "aperture-policy")
	if err := os.MkdirAll(ocDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ocIndex := filepath.Join(ocDir, "index.js")
	if err := os.WriteFile(ocIndex, []byte("// foreign\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := installOpenClawOpt(ocDir, endpoint, token, false); err == nil {
		t.Fatal("foreign openclaw plugin must be refused")
	}
	if err := UninstallOpenClaw(ocDir); err == nil {
		t.Fatal("foreign openclaw plugin must not be removed")
	}
	if data, _ := os.ReadFile(ocIndex); !strings.Contains(string(data), "foreign") {
		t.Fatal("foreign openclaw plugin modified")
	}
}

func TestGeneratedHooksEncodeWindowsPathsAndUnsafeLiterals(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	endpoint := "http://127.0.0.1:8790"
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	pythonCommands := map[string]string{
		"claude":          buildCommand(endpoint, winToken),
		"prompt":          buildPromptCommand(endpoint, winToken),
		"codex":           buildCodexCommand(endpoint, winToken),
		"gemini":          buildGeminiCommand(endpoint, winToken),
		"gemini-prompt":   buildGeminiPromptCommand(endpoint, winToken),
		"cursor":          buildCursorCommand(endpoint, winToken, "preToolUse"),
		"cursor-prompt":   buildCursorPromptCommand(endpoint, winToken),
		"copilot":         buildCopilotCommand(endpoint, winToken),
		"windsurf":        buildWindsurfCommand(endpoint, winToken, "pre_run_command"),
		"windsurf-prompt": buildWindsurfPromptCommand(endpoint, winToken),
		"qwen":            buildQwenCommand(endpoint, winToken),
		"kimi":            buildKimiCommand(endpoint, winToken),
		"kimi-prompt":     buildKimiPromptCommand(endpoint, winToken),
		"cline":           buildClineScript(endpoint, winToken),
		"cline-prompt":    buildClinePromptScript(endpoint, winToken),
		"goose":           buildGooseCommand(endpoint, winToken),
	}
	for name, command := range pythonCommands {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") {
			t.Fatalf("%s embeds unsafe raw token-file path", name)
		}
		if !strings.Contains(command, "TOKEN_FILE="+pyEncodedString(winToken)) {
			t.Fatalf("%s does not encode the token-file path", name)
		}
	}
	jsCommands := map[string]string{
		"pi":       buildPiExtension(endpoint, winToken),
		"openclaw": buildOpenClawIndex(endpoint, winToken),
	}
	for name, command := range jsCommands {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") {
			t.Fatalf("%s embeds unsafe raw token-file path", name)
		}
		if !strings.Contains(command, "TOKEN_FILE = "+jsB64String(winToken)) {
			t.Fatalf("%s does not encode the token-file path", name)
		}
	}
	// Embedded endpoints must also be ASCII-safe when they contain shell or
	// Python metacharacters; the real installer separately restricts loopback.
	unsafeEndpoint := `http://127.0.0.1:8790/a'b\c"`
	unsafeCommand := buildCursorCommand(unsafeEndpoint, winToken, "preToolUse")
	if strings.Contains(unsafeCommand, unsafeEndpoint) || strings.Contains(unsafeCommand, "a'b") {
		t.Fatal("generated cursor hook embeds raw endpoint")
	}
	if !strings.Contains(unsafeCommand, pyEncodedString(unsafeEndpoint+"/decide")) {
		t.Fatal("generated cursor hook does not encode endpoint")
	}
	for name, command := range map[string]string{
		"kimi":  buildKimiCommand(unsafeEndpoint, winToken),
		"cline": buildClineScript(unsafeEndpoint, winToken),
		"goose": buildGooseCommand(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") ||
			!strings.Contains(command, pyEncodedString(unsafeEndpoint+"/decide")) {
			t.Fatalf("%s embeds raw or unencoded endpoint", name)
		}
	}
	for name, command := range map[string]string{
		"prompt":          buildPromptCommand(unsafeEndpoint, winToken),
		"gemini-prompt":   buildGeminiPromptCommand(unsafeEndpoint, winToken),
		"cursor-prompt":   buildCursorPromptCommand(unsafeEndpoint, winToken),
		"windsurf-prompt": buildWindsurfPromptCommand(unsafeEndpoint, winToken),
		"kimi-prompt":     buildKimiPromptCommand(unsafeEndpoint, winToken),
		"cline-prompt":    buildClinePromptScript(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") ||
			!strings.Contains(command, pyEncodedString(unsafeEndpoint+"/scan-prompt")) {
			t.Fatalf("%s embeds raw or unencoded prompt endpoint", name)
		}
	}
	for name, command := range map[string]string{
		"pi":       buildPiExtension(unsafeEndpoint, winToken),
		"openclaw": buildOpenClawIndex(unsafeEndpoint, winToken),
	} {
		if strings.Contains(command, unsafeEndpoint) || strings.Contains(command, "a'b") ||
			!strings.Contains(command, jsB64String(unsafeEndpoint)) {
			t.Fatalf("%s embeds raw or unencoded endpoint", name)
		}
	}

	// A Windows-style path must not produce a Python unicodeescape
	// SyntaxError when executed; the hook should instead fail closed.
	out, err := runGeneratedHook(t, buildCursorCommand("http://127.0.0.1:1", winToken, "preToolUse"), `{}`)
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("windows-path hook must parse and fail closed: err=%v out=%s", err, out)
	}
	if strings.Contains(string(out), "SyntaxError") || !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("windows-path hook output wrong: %s", out)
	}

	// OpenCode plugin literals use JSON/JS string escaping.
	pluginDir := t.TempDir()
	if err := InstallOpenCode(pluginDir, endpoint, winToken); err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join(pluginDir, "plugin", "aperture-decision.js"))
	if err != nil {
		t.Fatal(err)
	}
	if !pluginReferencesTokenFile(js, winToken) {
		t.Fatal("opencode plugin did not embed JS-escaped token-file path")
	}
}

func TestClaudeAdapterCoversClaudeCodeDesktopAndCowork(t *testing.T) {
	adapter, ok := LookupAdapter("claude")
	if !ok {
		t.Fatal("claude hook adapter missing")
	}
	info := adapter.Info()
	wantAgents := map[string]bool{"claude-code": false, "claude-desktop": false, "claude-cowork": false}
	for _, agent := range info.Agents {
		if _, ok := wantAgents[agent]; ok {
			wantAgents[agent] = true
		}
	}
	for agent, found := range wantAgents {
		if !found {
			t.Fatalf("claude hook adapter missing agent %q in %v", agent, info.Agents)
		}
	}
	if !SupportsScope(info, ScopeUser) || !SupportsScope(info, ScopeManaged) {
		t.Fatalf("claude hook adapter scopes=%v want user+managed", info.Scopes)
	}
	if managedPathFor("darwin", "claude") != "/Library/Application Support/ClaudeCode/managed-settings.d/aperture.json" ||
		managedPathFor("windows", "claude") != `C:\Program Files\ClaudeCode\managed-settings.d\aperture.json` {
		t.Fatalf("unexpected claude managed paths")
	}
	root := t.TempDir()
	tokenFile := filepath.Join(root, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("claude-desktop-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	managedPath := filepath.Join(root, "managed", "aperture.json")
	change, err := adapter.Install(root, InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile,
		Scope: ScopeManaged, SettingsPath: managedPath,
	})
	if err != nil || !change.Changed {
		t.Fatalf("claude managed install change=%+v err=%v", change, err)
	}
	data, err := os.ReadFile(managedPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["parentSettingsBehavior"] != "merge" {
		t.Fatalf("managed claude settings must merge Claude Desktop parent policy: %s", data)
	}
	userPath := filepath.Join(root, ".claude", "settings.json")
	change, err = adapter.Install(root, InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile, Scope: ScopeUser,
	})
	if err != nil || !change.Changed {
		t.Fatalf("claude user install change=%+v err=%v", change, err)
	}
	userData, err := os.ReadFile(userPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(userData), "parentSettingsBehavior") {
		t.Fatalf("user claude settings must not contain managed-only parentSettingsBehavior: %s", userData)
	}
}

func TestManagedHookPathsExact(t *testing.T) {
	expected := map[string]map[string]string{
		"claude": {
			"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.d/aperture.json",
			"linux":   "/etc/claude-code/managed-settings.d/aperture.json",
			"windows": `C:\Program Files\ClaudeCode\managed-settings.d\aperture.json`,
		},
		"codex": {
			"darwin":  "/etc/codex/hooks.json",
			"linux":   "/etc/codex/hooks.json",
			"windows": `C:\ProgramData\OpenAI\Codex\hooks.json`,
		},
		"gemini": {
			"darwin":  "/Library/Application Support/GeminiCli/settings.json",
			"linux":   "/etc/gemini-cli/settings.json",
			"windows": `C:\ProgramData\gemini-cli\settings.json`,
		},
		"cursor": {
			"darwin":  "/Library/Application Support/Cursor/hooks.json",
			"linux":   "/etc/cursor/hooks.json",
			"windows": `C:\ProgramData\Cursor\hooks.json`,
		},
		"copilot": {
			"darwin":  "/Library/Application Support/github-copilot/policy.d/aperture.json",
			"linux":   "/etc/github-copilot/policy.d/aperture.json",
			"windows": `C:\ProgramData\GitHub\Copilot\policy.d\aperture.json`,
		},
		"windsurf": {
			"darwin":  "/Library/Application Support/Windsurf/hooks.json",
			"linux":   "/etc/windsurf/hooks.json",
			"windows": `C:\ProgramData\Windsurf\hooks.json`,
		},
		"qwen": {
			"darwin":  "/Library/Application Support/QwenCode/settings.json",
			"linux":   "/etc/qwen-code/settings.json",
			"windows": `C:\ProgramData\qwen-code\settings.json`,
		},
	}
	for id, oses := range expected {
		for goos, want := range oses {
			if got := managedPathFor(goos, id); got != want {
				t.Fatalf("managedPathFor(%s, %s) = %q want %q", goos, id, got, want)
			}
		}
		for _, goos := range []string{"freebsd", "plan9", ""} {
			if got := managedPathFor(goos, id); got != "" {
				t.Fatalf("managedPathFor(%s, %s) must be empty, got %q", goos, id, got)
			}
		}
		scopes := adapterByID(t, id).Info().Scopes
		if len(scopes) != 2 || scopes[0] != string(ScopeUser) || scopes[1] != string(ScopeManaged) {
			t.Fatalf("%s scopes=%v want user+managed", id, scopes)
		}
		mapped := managedMap(id)
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if mapped[goos] != oses[goos] {
				t.Fatalf("%s managedMap[%s]=%q want %q", id, goos, mapped[goos], oses[goos])
			}
		}
	}
	for _, id := range []string{"opencode", "cline", "kimi", "openclaw", "pi", "zcode", "vibe", "codebuddy", "codewhale", "trae", "jcode", "minimax", "iflow", "freehand", "tau", "open-interpreter", "mimo", "letta", "reasonix", "dsh", "paseo", "qoder", "omp"} {
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if got := managedPathFor(goos, id); got != "" {
				t.Fatalf("%s must not claim a managed path on %s, got %q", id, goos, got)
			}
		}
		scopes := adapterByID(t, id).Info().Scopes
		if len(scopes) != 1 || scopes[0] != string(ScopeUser) {
			t.Fatalf("%s scopes=%v want user only", id, scopes)
		}
	}
}

func TestManagedScopeStagingAllAdapters(t *testing.T) {
	const endpoint = "http://127.0.0.1:8790"
	managedIDs := []string{"claude", "codex", "gemini", "cursor", "copilot", "windsurf", "qwen"}
	for _, id := range managedIDs {
		t.Run(id, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			tokenFile := filepath.Join(root, "enforce.token")
			if err := os.WriteFile(tokenFile, []byte("managed-stage-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			settings := filepath.Join(root, "staged", id+".json")
			if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
				t.Fatal(err)
			}
			seed := `{"foreign":"keep","hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo foreign"}]}]}}`
			switch id {
			case "cursor", "copilot", "windsurf":
				seed = `{"version":1,"foreign":"keep","hooks":{"preToolUse":[{"type":"command","command":"echo foreign"}],"pre_run_command":[{"type":"command","command":"echo foreign"}]}}`
			}
			if err := os.WriteFile(settings, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			adapter := adapterByID(t, id)
			opts := InstallOptions{
				Endpoint: endpoint, TokenFile: tokenFile,
				Scope: ScopeManaged, SettingsPath: settings,
			}
			before := pathSnapshot(t, settings)
			dry := opts
			dry.DryRun = true
			change, err := adapter.Install(home, dry)
			if err != nil || !change.Changed || !change.DryRun {
				t.Fatalf("managed dry-run change=%+v err=%v", change, err)
			}
			if after := pathSnapshot(t, settings); before != after {
				t.Fatal("managed dry-run modified staged config")
			}
			change, err = adapter.Install(home, opts)
			if err != nil || !change.Changed {
				t.Fatalf("managed staging install change=%+v err=%v", change, err)
			}
			data, err := os.ReadFile(settings)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), `"foreign": "keep"`) || !strings.Contains(string(data), "echo foreign") {
				t.Fatalf("%s managed staging lost foreign config: %s", id, data)
			}
			if strings.Contains(string(data), "managed-stage-token") {
				t.Fatalf("%s managed staging embedded raw token", id)
			}
			if id != "copilot" && !configStringContains(data, pyEncodedString(endpoint+"/scan-prompt")) {
				t.Fatalf("%s managed staging missing prompt-secret hook", id)
			}
			status, err := adapter.Status(home, opts)
			if err != nil || !status.Installed {
				t.Fatalf("managed status=%+v err=%v", status, err)
			}
			if change, err = adapter.Install(home, opts); err != nil || change.Changed {
				t.Fatalf("managed reinstall must be idempotent: change=%+v err=%v", change, err)
			}
			if _, err := adapter.Uninstall(home, opts); err != nil {
				t.Fatal(err)
			}
			data, _ = os.ReadFile(settings)
			if strings.Contains(string(data), marker) {
				t.Fatalf("%s managed uninstall left Aperture hooks", id)
			}
			if !strings.Contains(string(data), "echo foreign") {
				t.Fatalf("%s managed uninstall removed foreign hooks", id)
			}
			status, _ = adapter.Status(home, opts)
			if status.Installed {
				t.Fatalf("%s still reports installed after managed uninstall", id)
			}
			bad := filepath.Join(root, "malformed-"+id+".json")
			if err := os.WriteFile(bad, []byte(`{broken`), 0o600); err != nil {
				t.Fatal(err)
			}
			badOpts := opts
			badOpts.SettingsPath = bad
			if _, err := adapter.Install(home, badOpts); err == nil {
				t.Fatalf("%s malformed managed config must be refused", id)
			}
			if data, _ := os.ReadFile(bad); string(data) != "{broken" {
				t.Fatalf("%s malformed managed config was modified", id)
			}
		})
	}
}
