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
	"testing"
)

func TestAdapterRegistryAndManagedPaths(t *testing.T) {
	adapters := AllAdapters()
	if len(adapters) != 8 {
		t.Fatalf("expected 8 adapters, got %d", len(adapters))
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
	if managed != 6 {
		t.Fatalf("expected 6 managed-capable adapters, got %d", managed)
	}
	for _, id := range []string{"claude", "gemini", "cursor", "copilot", "windsurf", "qwen"} {
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if managedPathFor(goos, id) == "" {
				t.Fatalf("missing managed path for %s/%s", id, goos)
			}
		}
	}
	for _, id := range []string{"codex", "opencode"} {
		if managedPathFor("linux", id) != "" {
			t.Fatalf("%s must not claim an invented managed path", id)
		}
	}
	if got := adapterByID(t, "cursor").Info().ID; got != "cursor" {
		t.Fatalf("lookup failed: %s", got)
	}
	if _, ok := LookupAdapter("not-an-agent"); ok {
		t.Fatal("unknown adapter must not resolve")
	}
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
			if info.ID == "opencode" {
				settingsPath = filepath.Join(root, "opencode")
				if err := os.MkdirAll(settingsPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(settingsPath, "opencode.json"), []byte(`{"model":"x","plugins":["foreign-plugin"]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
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
			before, _ := os.ReadFile(settingsPath)
			dry := opts
			dry.DryRun = true
			change, err := a.Install(home, dry)
			if err != nil {
				t.Fatal(err)
			}
			if !change.Changed || !change.DryRun {
				t.Fatalf("dry run change=%+v", change)
			}
			afterDry, _ := os.ReadFile(settingsPath)
			if string(before) != string(afterDry) {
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
			if info.ID == "opencode" {
				plugin, _ := os.ReadFile(filepath.Join(settingsPath, "plugin", "aperture-decision.js"))
				if strings.Contains(string(plugin), "SECRET_HOOK_TOKEN") || !pluginReferencesTokenFile(plugin, tokenFile) {
					t.Fatal("opencode plugin must reference token file, not token")
				}
			} else {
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
			if info.ID == "opencode" {
				config, _ := os.ReadFile(filepath.Join(settingsPath, "opencode.json"))
				if !strings.Contains(string(config), "foreign-plugin") || strings.Contains(string(config), "aperture-decision") {
					t.Fatalf("opencode foreign plugin handling broken: %s", config)
				}
			} else {
				config, _ := os.ReadFile(settingsPath)
				if strings.Contains(string(config), marker) || !strings.Contains(string(config), `"foreign": "keep"`) {
					t.Fatalf("%s uninstall handling broken: %s", info.ID, config)
				}
			}
		})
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
	// Adapters without a managed target reject it rather than inventing a path.
	codex := adapterByID(t, "codex")
	if _, err := codex.Install(home, InstallOptions{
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

func TestGeneratedHooksEncodeWindowsPathsAndUnsafeLiterals(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	endpoint := "http://127.0.0.1:8790"
	winToken := `C:\Users\RUNNER~1\AppData\Local\Temp\O'Brien\enforce.token`
	commands := map[string]string{
		"claude":   buildCommand(endpoint, winToken),
		"prompt":   buildPromptCommand(endpoint, winToken),
		"codex":    buildCodexCommand(endpoint, winToken),
		"gemini":   buildGeminiCommand(endpoint, winToken),
		"cursor":   buildCursorCommand(endpoint, winToken, "preToolUse"),
		"copilot":  buildCopilotCommand(endpoint, winToken),
		"windsurf": buildWindsurfCommand(endpoint, winToken, "pre_run_command"),
		"qwen":     buildQwenCommand(endpoint, winToken),
	}
	for name, command := range commands {
		if strings.Contains(command, `C:\Users`) || strings.Contains(command, "O'Brien") {
			t.Fatalf("%s embeds unsafe raw token-file path", name)
		}
		if !strings.Contains(command, "TOKEN_FILE="+pyEncodedString(winToken)) {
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
