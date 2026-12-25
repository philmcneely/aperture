package hooksinstall

import (
	"bytes"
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

func clearTauEnv(t *testing.T) {
	t.Helper()
	t.Setenv("TAU_HOME", "")
}

func TestTauInstallLifecycleAndForeignPreservation(t *testing.T) {
	clearTauEnv(t)
	home := t.TempDir()
	extensionsDir := filepath.Join(home, ".tau", "extensions")
	if err := os.MkdirAll(extensionsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(extensionsDir, "foreign.py")
	if err := os.WriteFile(foreignPath, []byte("def setup(tau):\n    pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tau-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	if err := InstallTau(extensionsDir, endpoint, tokenFile); err != nil {
		t.Fatal(err)
	}
	extPath := tauExtensionPath(extensionsDir)
	script, err := os.ReadFile(extPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "tau-install-secret") || !containsMarker(string(script)) {
		t.Fatalf("Tau extension token/marker wrong: %s", script)
	}
	if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(endpoint+"/decide"))) ||
		!strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(endpoint+"/scan-prompt"))) ||
		!strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(tokenFile))) {
		t.Fatal("Tau extension encoded endpoint/token file missing")
	}
	for _, needle := range []string{"tau.on(\"tool_call\"", "tau.on(\"input\"", "ToolCallHookResult(block=True", "InputHookResult(action=\"handled\""} {
		if !strings.Contains(string(script), needle) {
			t.Fatalf("Tau extension missing %q", needle)
		}
	}
	if _, err := os.Stat(foreignPath); err != nil {
		t.Fatalf("Tau install removed foreign extension: %v", err)
	}
	adapter := adapterByID(t, "tau")
	status, err := adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || !status.Installed || status.Degraded || len(status.Warnings) != 0 || status.Path != extensionsDir {
		t.Fatalf("Tau status after install: %+v err=%v", status, err)
	}
	if changed, err := installTauOpt(extensionsDir, endpoint, tokenFile, false); err != nil || changed {
		t.Fatalf("Tau repeat install should be idempotent: changed=%v err=%v", changed, err)
	}
	status, err = adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || !status.Installed || len(status.Warnings) != 0 {
		t.Fatalf("Tau status after repeat install: %+v err=%v", status, err)
	}
	if err := UninstallTau(extensionsDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extPath); !os.IsNotExist(err) {
		t.Fatalf("Tau uninstall left extension %s", extPath)
	}
	if _, err := os.Stat(foreignPath); err != nil {
		t.Fatalf("Tau uninstall removed foreign extension: %v", err)
	}
	status, err = adapter.Status(home, InstallOptions{TokenFile: tokenFile})
	if err != nil || status.Installed {
		t.Fatalf("Tau status after uninstall: %+v err=%v", status, err)
	}
}

func TestTauRefusesMalformedOrConflictingFiles(t *testing.T) {
	clearTauEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	t.Run("foreign extension", func(t *testing.T) {
		extDir := filepath.Join(dir, "ext-foreign")
		if err := os.MkdirAll(extDir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := tauExtensionPath(extDir)
		seed := "def setup(tau):\n    pass\n"
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallTau(extDir, endpoint, tokenFile); err == nil {
			t.Fatal("foreign Tau extension must be refused")
		}
		if err := UninstallTau(extDir); err == nil {
			t.Fatal("foreign Tau extension must not be removed")
		}
		got, _ := os.ReadFile(path)
		if string(got) != seed {
			t.Fatalf("foreign extension modified: %s", got)
		}
	})
	t.Run("symlink extension", func(t *testing.T) {
		extDir := filepath.Join(dir, "ext-link")
		if err := os.MkdirAll(extDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "outside.py")
		if err := os.WriteFile(target, []byte("def setup(tau):\n    pass\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, tauExtensionPath(extDir)); err != nil {
			t.Fatal(err)
		}
		if err := InstallTau(extDir, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked Tau extension must be refused")
		}
		if err := UninstallTau(extDir); err == nil {
			t.Fatal("symlinked Tau extension must not be removed")
		}
		got, _ := os.ReadFile(target)
		if string(got) != "def setup(tau):\n    pass\n" {
			t.Fatalf("symlink target modified: %s", got)
		}
	})
	t.Run("symlink extensions dir", func(t *testing.T) {
		realDir := filepath.Join(dir, "real-ext")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "linked-ext")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		if err := InstallTau(link, endpoint, tokenFile); err == nil {
			t.Fatal("symlinked Tau extensions directory must be refused")
		}
		if _, err := os.Stat(tauExtensionPath(realDir)); !os.IsNotExist(err) {
			t.Fatal("symlinked extensions directory target modified")
		}
	})
	t.Run("extensions path is a file", func(t *testing.T) {
		path := filepath.Join(dir, "not-a-dir")
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallTau(path, endpoint, tokenFile); err == nil {
			t.Fatal("file at extensions path must be refused")
		}
		got, _ := os.ReadFile(path)
		if string(got) != "x" {
			t.Fatalf("file at extensions path modified: %s", got)
		}
	})
	t.Run("status missing extension", func(t *testing.T) {
		extDir := filepath.Join(dir, "missing-ext")
		status, err := adapterByID(t, "tau").Status(dir, InstallOptions{SettingsPath: extDir, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("expected missing Tau extension warning: %+v err=%v", status, err)
		}
	})
}

const tauStubExtensions = `class ExtensionAPI:
    pass


class ToolCallHookEvent:
    pass


class InputEvent:
    pass


class ToolCallHookResult:
    def __init__(self, block=False, reason=None, arguments=None):
        self.block = block
        self.reason = reason
        self.arguments = arguments


class InputHookResult:
    def __init__(self, action="continue", text=None, message=None):
        self.action = action
        self.text = text
        self.message = message
`

const tauTestRunner = `
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location("aperture_policy", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class Tau:
    def __init__(self):
        self.handlers = {}

    def on(self, name, fn):
        self.handlers[name] = fn


class Event:
    def __init__(self, data):
        for key, value in data.items():
            setattr(self, key, value)


tau = Tau()
mod.setup(tau)
req = json.load(sys.stdin)
result = tau.handlers[req["handler"]](Event(req.get("event", {})), None)
print(json.dumps({
    "block": getattr(result, "block", None),
    "reason": getattr(result, "reason", None),
    "action": getattr(result, "action", None),
    "message": getattr(result, "message", None),
}))
`

func runTauExtension(t *testing.T, scriptPath, stubDir string, req map[string]any) map[string]any {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-c", tauTestRunner, scriptPath)
	cmd.Stdin = bytes.NewReader(body)
	env := append(os.Environ(),
		"PYTHONPATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PYTHONPATH"),
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"ALL_PROXY=http://127.0.0.1:1",
		"NO_PROXY=", "no_proxy=",
	)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Tau extension runner failed: %v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	}
	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("Tau extension runner output invalid: %q err=%v stderr=%q", stdout.String(), err, stderr.String())
	}
	return out
}

func TestTauGeneratedExtensionBehavior(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	clearTauEnv(t)
	dir := t.TempDir()
	stubDir := filepath.Join(dir, "stub")
	if err := os.MkdirAll(filepath.Join(stubDir, "tau_coding"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubDir, "tau_coding", "__init__.py"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubDir, "tau_coding", "extensions.py"), []byte(tauStubExtensions), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("tau-script-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	var gotDecideBodies []string
	var gotPromptBodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		if r.URL.Path == "/scan-prompt" {
			gotPromptBodies = append(gotPromptBodies, string(body))
		} else {
			gotDecideBodies = append(gotDecideBodies, r.URL.Path+" "+string(body))
		}
		mu.Unlock()
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if r.URL.Path == "/scan-prompt" {
			prompt, _ := req["prompt"].(string)
			if strings.Contains(prompt, "SECRET") {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "patterns": []string{"github_pat"}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			}
			return
		}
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

	extDir := filepath.Join(dir, "extensions")
	if err := InstallTau(extDir, srv.URL, tokenFile); err != nil {
		t.Fatal(err)
	}
	scriptPath := tauExtensionPath(extDir)
	script, _ := os.ReadFile(scriptPath)
	if strings.Contains(string(script), "tau-script-secret") {
		t.Fatal("raw token embedded in Tau extension")
	}
	if !strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/decide"))) ||
		!strings.Contains(string(script), base64.StdEncoding.EncodeToString([]byte(srv.URL+"/scan-prompt"))) {
		t.Fatal("Tau extension endpoint encoding wrong")
	}

	allow := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "bash", "arguments": map[string]any{"command": "ls"}},
	})
	if allow["block"] == true || allow["reason"] != nil {
		t.Fatalf("Tau tool allow wrong: %+v", allow)
	}
	deny := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "bash", "arguments": map[string]any{"command": "rm -rf /"}},
	})
	if deny["block"] != true || !strings.Contains(toTestString(deny["reason"]), "Aperture class:dangerous") {
		t.Fatalf("Tau tool deny wrong: %+v", deny)
	}
	hold := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "bash", "arguments": map[string]any{"command": "hold-me"}},
	})
	if hold["block"] != true || !strings.Contains(toTestString(hold["reason"]), "STEP_UP") {
		t.Fatalf("Tau tool hold wrong: %+v", hold)
	}
	read := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "read", "arguments": map[string]any{"path": "/etc/shadow"}},
	})
	if read["block"] != true || !strings.Contains(toTestString(read["reason"]), "Aperture class:dangerous") {
		t.Fatalf("Tau read deny wrong: %+v", read)
	}
	array := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "bash", "arguments": map[string]any{"command": []any{"bash", "-lc", "echo hi"}}},
	})
	if array["block"] == true {
		t.Fatalf("Tau array command allow wrong: %+v", array)
	}

	promptHold := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "input",
		"event":   map[string]any{"text": "my SECRET here", "source": "interactive"},
	})
	if promptHold["action"] != "handled" || !strings.Contains(toTestString(promptHold["message"]), "github_pat") ||
		!strings.Contains(toTestString(promptHold["message"]), "vault-push") ||
		strings.Contains(toTestString(promptHold["message"]), "my SECRET here") {
		t.Fatalf("Tau prompt hold wrong: %+v", promptHold)
	}
	promptClean := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "input",
		"event":   map[string]any{"text": "clean prompt", "source": "interactive"},
	})
	if promptClean["action"] != nil || promptClean["message"] != nil {
		t.Fatalf("Tau clean prompt should pass: %+v", promptClean)
	}
	promptExt := runTauExtension(t, scriptPath, stubDir, map[string]any{
		"handler": "input",
		"event":   map[string]any{"text": "my SECRET extension", "source": "extension"},
	})
	if promptExt["action"] != nil {
		t.Fatalf("Tau extension-sourced prompt must be skipped: %+v", promptExt)
	}

	deadDir := filepath.Join(dir, "dead-extensions")
	if err := InstallTau(deadDir, "http://127.0.0.1:1", tokenFile); err != nil {
		t.Fatal(err)
	}
	deadScript := tauExtensionPath(deadDir)
	deadTool := runTauExtension(t, deadScript, stubDir, map[string]any{
		"handler": "tool_call",
		"event":   map[string]any{"tool_name": "bash", "arguments": map[string]any{"command": "ls"}},
	})
	if deadTool["block"] != true || !strings.Contains(strings.ToLower(toTestString(deadTool["reason"])), "fail closed") {
		t.Fatalf("Tau unreachable tool must fail closed: %+v", deadTool)
	}
	deadPrompt := runTauExtension(t, deadScript, stubDir, map[string]any{
		"handler": "input",
		"event":   map[string]any{"text": "anything", "source": "interactive"},
	})
	if deadPrompt["action"] != nil || deadPrompt["message"] != nil {
		t.Fatalf("Tau unreachable prompt must fail open: %+v", deadPrompt)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, auth := range gotAuth {
		if auth != "Bearer tau-script-secret" {
			t.Fatalf("Tau extension did not read token file: %q", auth)
		}
	}
	decide := strings.Join(gotDecideBodies, "\n")
	for _, needle := range []string{
		`"agentId": "tau:default"`, `"toolName": "bash"`, `"command": "rm -rf /"`,
		`"toolName": "read"`, `"targetPath": "/etc/shadow"`, `"command": "echo hi"`,
	} {
		if !strings.Contains(decide, needle) {
			t.Fatalf("Tau decide request missing %q: %s", needle, decide)
		}
	}
	if len(gotPromptBodies) != 2 ||
		!strings.Contains(gotPromptBodies[0], `"prompt": "my SECRET here"`) ||
		!strings.Contains(gotPromptBodies[1], `"prompt": "clean prompt"`) {
		t.Fatalf("Tau scan-prompt bodies wrong: %+v", gotPromptBodies)
	}
	if strings.Contains(decide, "tau-script-secret") || strings.Contains(strings.Join(gotPromptBodies, "\n"), "tau-script-secret") {
		t.Fatal("Tau extension sent raw token in body")
	}
}

func toTestString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestTauConfigPathResolution(t *testing.T) {
	clearTauEnv(t)
	home := t.TempDir()
	if got := tauExtensionsDir(home); got != filepath.Join(home, ".tau", "extensions") {
		t.Fatalf("default Tau extensions dir=%q", got)
	}
	if got := tauExtensionPath(tauExtensionsDir(home)); got != filepath.Join(home, ".tau", "extensions", tauExtensionFile) {
		t.Fatalf("default Tau extension path=%q", got)
	}
	custom := filepath.Join(home, "custom-tau")
	t.Setenv("TAU_HOME", custom)
	if got := tauExtensionsDir(home); got != filepath.Join(custom, "extensions") {
		t.Fatalf("TAU_HOME extensions dir=%q", got)
	}
	t.Setenv("TAU_HOME", "~/tilde-tau")
	if got := tauExtensionsDir(home); got != filepath.Join(home, "tilde-tau", "extensions") {
		t.Fatalf("tilde TAU_HOME extensions dir=%q", got)
	}
}
