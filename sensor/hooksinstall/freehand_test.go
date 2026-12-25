package hooksinstall

import (
	"bytes"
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

func clearFreehandEnv(t *testing.T) {
	t.Helper()
	t.Setenv("FREEHAND_HOME", "")
}

func TestFreehandInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearFreehandEnv(t)
	home := t.TempDir()
	configPath := filepath.Join(home, ".freehand", "config.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{
  "provider": "openai-responses",
  "model": "keep",
  "hooks": {
    "pre_bash": [
      "echo string-keep",
      {"command": "echo object-keep", "timeout_s": 3},
      {"command": "echo aperture-decision-hook old", "timeout_s": 4}
    ],
    "post_bash": ["echo post-keep"],
    "post_turn": {"command": "echo turn-keep"}
  }
}
`
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("freehand-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallFreehand(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "freehand-install-secret") || !containsMarker(text) {
		t.Fatalf("Freehand config token/marker wrong: %s", text)
	}
	for _, keep := range []string{
		`"provider": "openai-responses"`, `"model": "keep"`, "echo string-keep",
		"echo object-keep", "echo post-keep", "echo turn-keep",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("Freehand install lost foreign content %q: %s", keep, text)
		}
	}
	if strings.Contains(text, "echo aperture-decision-hook old") {
		t.Fatalf("Freehand install did not replace stale managed hook: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("Freehand config invalid JSON: %v", err)
	}
	hooks, _ := doc["hooks"].(map[string]any)
	pre, _ := hooks["pre_bash"].([]any)
	if len(pre) != 3 {
		t.Fatalf("pre_bash entries=%d want 3: %s", len(pre), text)
	}
	managed := false
	for _, raw := range pre {
		if !freehandEntryManaged(raw) {
			continue
		}
		managed = true
		e, _ := raw.(map[string]any)
		cmd, _ := e["command"].(string)
		if cmd != "python3 "+freehandShellArg(freehandScriptPath(configPath)) || e["timeout_s"] != float64(10) {
			t.Fatalf("managed Freehand hook wrong: %+v", e)
		}
	}
	if !managed {
		t.Fatalf("managed Freehand hook missing: %s", text)
	}
	post, _ := hooks["post_bash"].([]any)
	if len(post) != 1 || post[0] != "echo post-keep" {
		t.Fatalf("foreign post_bash lost: %+v", hooks["post_bash"])
	}
	scriptPath := freehandScriptPath(configPath)
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "freehand-install-secret") || !containsMarker(string(script)) ||
		!strings.Contains(string(script), "freehand:default") {
		t.Fatalf("Freehand hook script token/marker/agent wrong: %s", script)
	}
	if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(endpoint+"/decide"))) ||
		!strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(tokenFile))) {
		t.Fatalf("Freehand script encoded endpoint/token file missing")
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("Freehand backup missing: %v", err)
	}
	adapter := adapterByID(t, "freehand")
	status, err := adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || !status.Installed || status.Degraded || len(status.Warnings) != 0 || status.Path != configPath {
		t.Fatalf("Freehand status after install: %+v err=%v", status, err)
	}
	if err := InstallFreehand(configPath, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	doc = map[string]any{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hooks, _ = doc["hooks"].(map[string]any)
	pre, _ = hooks["pre_bash"].([]any)
	if len(pre) != 3 {
		t.Fatalf("Freehand repeat install duplicated entries: %s", data)
	}
	if err := UninstallFreehand(configPath); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(configPath)
	text = string(data)
	if strings.Contains(text, marker) {
		t.Fatalf("Freehand uninstall left managed entries: %s", text)
	}
	for _, keep := range []string{
		`"provider": "openai-responses"`, `"model": "keep"`, "echo string-keep",
		"echo object-keep", "echo post-keep", "echo turn-keep",
	} {
		if !strings.Contains(text, keep) {
			t.Fatalf("Freehand uninstall lost foreign content %q: %s", keep, text)
		}
	}
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatalf("Freehand uninstall left script %s", scriptPath)
	}
	if _, err := os.Stat(filepath.Dir(scriptPath)); !os.IsNotExist(err) {
		t.Fatal("Freehand uninstall left hooks directory behind")
	}
	status, err = adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || status.Installed {
		t.Fatalf("Freehand status after uninstall: %+v err=%v", status, err)
	}
}

func TestFreehandNormalizesStringAndObjectEntries(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		keep string
	}{
		{"string", `"echo keep"`, "echo keep"},
		{"object", `{"command":"echo keep","timeout_s":3}`, "echo keep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tokenFile := filepath.Join(dir, "token")
			if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			if err := os.WriteFile(path, []byte(`{"hooks":{"pre_bash":`+tc.raw+`}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallFreehand(path, "http://127.0.0.1:8790", tokenFile); err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(path)
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			pre, _ := doc["hooks"].(map[string]any)["pre_bash"].([]any)
			if len(pre) != 2 {
				t.Fatalf("pre_bash entries=%d want 2: %s", len(pre), data)
			}
			if err := UninstallFreehand(path); err != nil {
				t.Fatal(err)
			}
			data, _ = os.ReadFile(path)
			if !strings.Contains(string(data), tc.keep) || strings.Contains(string(data), marker) {
				t.Fatalf("uninstall foreign preservation wrong: %s", data)
			}
		})
	}
}

func TestFreehandRefusesMalformedOrConflictingConfig(t *testing.T) {
	clearFreehandEnv(t)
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
		{"invalid json", `{"hooks":`},
		{"null document", `null`},
		{"hooks array", `{"hooks":[]}`},
		{"pre_bash number", `{"hooks":{"pre_bash":7}}`},
		{"pre_bash bool", `{"hooks":{"pre_bash":true}}`},
		{"pre_bash null", `{"hooks":{"pre_bash":null}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallFreehand(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused Freehand config modified for %s: %s", tc.name, got)
			}
		})
	}
	t.Run("foreign script", func(t *testing.T) {
		path := filepath.Join(dir, "foreign-script.json")
		seed := `{"hooks":{}}`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		scriptPath := freehandScriptPath(path)
		if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(scriptPath, []byte("#!/usr/bin/env python3\n# foreign script\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallFreehand(path, endpoint, tokenFile); err == nil {
			t.Fatal("foreign Freehand hook script must be refused")
		}
		if err := UninstallFreehand(path); err == nil {
			t.Fatal("foreign Freehand hook script must not be removed")
		}
		got, _ := os.ReadFile(scriptPath)
		if !strings.Contains(string(got), "foreign script") {
			t.Fatalf("foreign Freehand script modified: %s", got)
		}
		cfg, _ := os.ReadFile(path)
		if string(cfg) != seed {
			t.Fatalf("foreign script refusal modified config: %s", cfg)
		}
	})
	t.Run("symlink config", func(t *testing.T) {
		target := filepath.Join(dir, "real-config.json")
		seed := `{"hooks":{}}`
		if err := os.WriteFile(target, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "linked-config.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallFreehand(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked Freehand config must be refused")
		}
		got, _ := os.ReadFile(target)
		if string(got) != seed {
			t.Fatalf("symlinked config target modified: %s", got)
		}
	})
	t.Run("status warnings for missing script", func(t *testing.T) {
		sub := t.TempDir()
		path := filepath.Join(sub, "config.json")
		if err := InstallFreehand(path, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(freehandScriptPath(path)); err != nil {
			t.Fatal(err)
		}
		status, err := adapterByID(t, "freehand").Status(filepath.Dir(path), InstallOptions{SettingsPath: path, TokenFile: tokenFile})
		if err != nil || !status.Installed || !status.Degraded || len(status.Warnings) == 0 {
			t.Fatalf("expected degraded warning for missing Freehand script: %+v err=%v", status, err)
		}
		if err := UninstallFreehand(path); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFreehandGeneratedHookScripts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("freehand-script-secret\n"), 0o600); err != nil {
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
		case "ls", "echo hi":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	configPath := filepath.Join(dir, "config.json")
	if err := InstallFreehand(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	scriptPath := freehandScriptPath(configPath)
	script, _ := os.ReadFile(scriptPath)
	if strings.Contains(string(script), "freehand-script-secret") {
		t.Fatal("raw token embedded in Freehand script")
	}
	if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/decide"))) {
		t.Fatal("Freehand script endpoint encoding wrong")
	}

	runScript := func(path, stdin string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("python3", path)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY=http://127.0.0.1:1",
			"HTTPS_PROXY=http://127.0.0.1:1",
			"ALL_PROXY=http://127.0.0.1:1",
			"NO_PROXY=", "no_proxy=",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			ee, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("run script: %v", err)
			}
			code = ee.ExitCode()
		}
		return stdout.String(), stderr.String(), code
	}

	out, errOut, code := runScript(scriptPath, `{"event":"pre_bash","session":"s1","cwd":"/repo","command":"rm -rf /"}`)
	if code == 0 || strings.TrimSpace(out) != "" || !strings.Contains(errOut, "Aperture class:dangerous") {
		t.Fatalf("Freehand deny wrong: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code = runScript(scriptPath, `{"event":"pre_bash","command":"ls"}`); code != 0 || strings.TrimSpace(out) != "" || strings.TrimSpace(errOut) != "" {
		t.Fatalf("Freehand allow must stay quiet: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code = runScript(scriptPath, `{"event":"pre_bash","command":["bash","-lc","echo hi"]}`); code != 0 || strings.TrimSpace(out) != "" || strings.TrimSpace(errOut) != "" {
		t.Fatalf("Freehand array allow must stay quiet: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	_, errOut, code = runScript(scriptPath, `{"event":"pre_bash","command":"hold-me"}`)
	if code == 0 || !strings.Contains(errOut, "STEP_UP") {
		t.Fatalf("Freehand hold wrong: exit=%d stderr=%q", code, errOut)
	}
	_, errOut, code = runScript(scriptPath, `not-json`)
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "fail closed") {
		t.Fatalf("Freehand invalid input must fail closed: exit=%d stderr=%q", code, errOut)
	}

	deadConfig := filepath.Join(dir, "dead", "config.json")
	if err := InstallFreehand(deadConfig, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	_, deadErr, deadCode := runScript(freehandScriptPath(deadConfig), `{"event":"pre_bash","command":"ls"}`)
	if deadCode == 0 || !strings.Contains(strings.ToLower(deadErr), "fail closed") {
		t.Fatalf("Freehand unreachable pre must fail closed: exit=%d stderr=%q", deadCode, deadErr)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer freehand-script-secret" {
			t.Fatalf("Freehand hook did not read token file: %q", auth)
		}
	}
	bodies := strings.Join(gotBodies, "\n")
	for _, needle := range []string{
		`"agentId": "freehand:default"`, `"toolName": "bash"`,
		`"command": "rm -rf /"`, `"command": "echo hi"`,
	} {
		if !strings.Contains(bodies, needle) {
			t.Fatalf("Freehand decide request missing %q: %s", needle, bodies)
		}
	}
	if strings.Contains(bodies, "freehand-script-secret") {
		t.Fatal("Freehand hook sent raw token in body")
	}
	if strings.Contains(bodies, "not-json") {
		t.Fatal("invalid stdin should not produce an endpoint request")
	}
}

func TestFreehandConfigPathResolution(t *testing.T) {
	clearFreehandEnv(t)
	home := t.TempDir()
	if got := freehandConfigFile(home); got != filepath.Join(home, ".freehand", "config.json") {
		t.Fatalf("default Freehand config path=%q", got)
	}
	custom := filepath.Join(home, "custom-freehand")
	t.Setenv("FREEHAND_HOME", custom)
	if got := freehandConfigFile(home); got != filepath.Join(custom, "config.json") {
		t.Fatalf("FREEHAND_HOME config path=%q", got)
	}
	if got := freehandScriptPath(freehandConfigFile(home)); got != filepath.Join(custom, "hooks", freehandPreBashScript) {
		t.Fatalf("FREEHAND_HOME script path=%q", got)
	}
}

func TestFreehandScriptReasonDoesNotEchoCommand(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "rule": "class:dangerous"})
	}))
	defer srv.Close()
	configPath := filepath.Join(dir, "config.json")
	if err := InstallFreehand(configPath, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + strings.Repeat("S", 36)
	cmd := exec.Command("python3", freehandScriptPath(configPath))
	cmd.Stdin = strings.NewReader(fmt.Sprintf(`{"event":"pre_bash","command":"echo %s"}`, secret))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("deny must exit non-zero")
	}
	if strings.Contains(stdout.String()+stderr.String(), secret) || strings.Contains(stdout.String()+stderr.String(), "echo ") {
		t.Fatalf("Freehand deny reason echoed command: out=%q err=%q", stdout.String(), stderr.String())
	}
}
