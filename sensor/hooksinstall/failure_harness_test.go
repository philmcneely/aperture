package hooksinstall

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Hook failure-mode harness: drive generated hook scripts directly against
// unhealthy loopback endpoints and malformed stdin, asserting the documented
// script-level behavior (tool hooks fail closed; synchronous prompt hooks fail
// open on outage by design). Host-level timeout/crash/loader behavior that
// cannot be driven headlessly stays explicitly labeled unknown,
// release-dependent, or fail-open in failure_modes.go.

func harnessTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enforce.token")
	if err := os.WriteFile(path, []byte("harness-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type harnessHookCase struct {
	name string
	cmd  string
}

const harnessToolInput = `{"tool_name":"Bash","tool_input":{"command":"ls","file_path":"/tmp/harness.txt"},"toolArgs":{"command":"ls"},"toolName":"bash","toolCall":{"name":"run_command","args":{"command":"ls","CommandLine":"ls"}},"preToolUse":{"toolName":"bash","parameters":{"command":"ls"}}}`

const harnessPromptCanary = "harness prompt canary do-not-echo"

func harnessPromptInput(canary string) string {
	payload := map[string]any{
		"prompt":           canary,
		"text":             canary,
		"message":          canary,
		"user_prompt":      canary,
		"lastUserInput":    canary,
		"hookEventName":    "PreInvocation",
		"hook_event_name":  "UserPromptSubmit",
		"userPromptSubmit": map[string]any{"prompt": canary},
		"tool_info":        map[string]any{"user_prompt": canary},
		"extra":            map[string]any{"user_message": canary},
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func harnessToolCases(endpoint, tokenFile string) []harnessHookCase {
	return []harnessHookCase{
		{"claude", buildCommand(endpoint, tokenFile)},
		{"codex", buildCodexCommand(endpoint, tokenFile)},
		{"gemini", buildGeminiCommand(endpoint, tokenFile)},
		{"qwen", buildQwenCommand(endpoint, tokenFile)},
		{"copilot", buildCopilotCommand(endpoint, tokenFile)},
		{"cursor", buildCursorCommand(endpoint, tokenFile, "preToolUse")},
		{"windsurf", buildWindsurfCommand(endpoint, tokenFile, "pre_run_command")},
		{"kimi", buildKimiCommand(endpoint, tokenFile)},
		{"droid", buildDroidPreToolCommand(endpoint, tokenFile)},
		{"kiro", buildKiroPreToolCommand(endpoint, tokenFile)},
		{"openhands", buildOpenHandsPreToolCommand(endpoint, tokenFile)},
		{"reasonix", buildReasonixDecisionCommand(endpoint, tokenFile)},
		{"crush", buildCrushCommand(endpoint, tokenFile)},
		{"auggie", buildAuggieCommand(endpoint, tokenFile)},
		{"devin", buildDevinCommand(endpoint, tokenFile)},
		{"junie", buildJuniePreToolCommand(endpoint, tokenFile)},
		{"grok", buildGrokPreToolCommand(endpoint, tokenFile)},
		{"antigravity", buildAntigravityPreToolCommand(endpoint, tokenFile)},
		{"muse", buildMusePreToolCommand(endpoint, tokenFile)},
		{"hermes", buildHermesPreToolCommand(endpoint, tokenFile)},
		{"letta", buildLettaDecisionCommand(endpoint, tokenFile)},
		{"codebuddy", buildCodeBuddyDecisionCommand(endpoint, tokenFile)},
		{"qoder", buildQoderDecisionCommand(endpoint, tokenFile)},
		{"vibe", buildVibeDecisionCommand(endpoint, tokenFile)},
		{"open-interpreter", buildOpenInterpreterDecisionCommand(endpoint, tokenFile)},
		{"codewhale", buildCodeWhaleToolCommand(endpoint, tokenFile)},
		{"trae", buildTraeDecisionCommand(endpoint, tokenFile)},
	}
}

func harnessPromptCases(endpoint, tokenFile string) []harnessHookCase {
	return []harnessHookCase{
		{"claude", buildPromptCommand(endpoint, tokenFile)},
		{"codex", buildPromptCommand(endpoint, tokenFile)},
		{"qwen", buildPromptCommand(endpoint, tokenFile)},
		{"gemini", buildGeminiPromptCommand(endpoint, tokenFile)},
		{"cursor", buildCursorPromptCommand(endpoint, tokenFile)},
		{"windsurf", buildWindsurfPromptCommand(endpoint, tokenFile)},
		{"kimi", buildKimiPromptCommand(endpoint, tokenFile)},
		{"cline", buildClinePromptScript(endpoint, tokenFile)},
		{"droid", buildDroidPromptCommand(endpoint, tokenFile)},
		{"kiro", buildKiroPromptCommand(endpoint, tokenFile)},
		{"openhands", buildOpenHandsPromptCommand(endpoint, tokenFile)},
		{"reasonix", buildReasonixPromptCommand(endpoint, tokenFile)},
		{"junie", buildJuniePromptCommand(endpoint, tokenFile)},
		{"grok", buildGrokPromptCommand(endpoint, tokenFile)},
		{"antigravity", buildAntigravityPromptCommand(endpoint, tokenFile)},
		{"muse", buildMusePromptCommand(endpoint, tokenFile)},
		{"hermes", buildHermesPromptCommand(endpoint, tokenFile)},
		{"letta", buildLettaPromptCommand(endpoint, tokenFile)},
		{"codebuddy", buildCodeBuddyPromptCommand(endpoint, tokenFile)},
		{"qoder", buildQoderPromptCommand(endpoint, tokenFile)},
		{"vibe", buildVibePromptCommand(endpoint, tokenFile)},
		{"codewhale", buildCodeWhalePromptCommand(endpoint, tokenFile)},
		{"trae", buildPromptCommand(endpoint, tokenFile)},
	}
}

func hookJSONDenies(out []byte) bool {
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		return false
	}
	for _, key := range []string{"decision", "permission", "action"} {
		switch strings.ToLower(strings.TrimSpace(stringValue(doc[key]))) {
		case "deny", "block", "ask":
			return true
		}
	}
	if cancel, ok := doc["cancel"].(bool); ok && cancel {
		return true
	}
	if hso, ok := doc["hookSpecificOutput"].(map[string]any); ok {
		switch strings.ToLower(strings.TrimSpace(stringValue(hso["permissionDecision"]))) {
		case "deny", "ask":
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

func assertHookFailClosed(t *testing.T, name string, out []byte, err error) {
	t.Helper()
	if err == nil {
		if hookJSONDenies(out) {
			return
		}
		t.Fatalf("%s: exit 0 must emit a deny/block/ask JSON decision, out=%s", name, out)
	}
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("%s: must fail closed with exit 2, err=%v out=%s", name, err, out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "fail closed") {
		t.Fatalf("%s: exit 2 output must explain fail-closed behavior, out=%s", name, out)
	}
}

func assertPromptFailOpen(t *testing.T, name string, out []byte, err error, canary string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: prompt hook must fail open cleanly, err=%v out=%s", name, err, out)
	}
	if canary != "" && strings.Contains(string(out), canary) {
		t.Fatalf("%s: prompt hook echoed prompt content: %s", name, out)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		t.Fatalf("%s: fail-open output must be empty or JSON, got %q (err=%v)", name, trimmed, err)
	}
	if cancel, ok := doc["cancel"].(bool); ok && cancel {
		t.Fatalf("%s: fail-open output must not cancel: %s", name, trimmed)
	}
	if cont, ok := doc["continue"].(bool); ok && !cont {
		t.Fatalf("%s: fail-open output must not block continuation: %s", name, trimmed)
	}
	switch strings.ToLower(strings.TrimSpace(stringValue(doc["decision"]))) {
	case "deny", "block":
		t.Fatalf("%s: fail-open output must not deny/block: %s", name, trimmed)
	}
}

func TestHookHarnessMalformedResponseFailsClosedOrFailsOpenByDesign(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = ioCopyDiscard(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"decision": "not-json`))
	}))
	defer srv.Close()
	tokenFile := harnessTokenFile(t)

	for _, tc := range harnessToolCases(srv.URL, tokenFile) {
		t.Run("tool/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, harnessToolInput)
			assertHookFailClosed(t, tc.name, out, err)
		})
	}
	promptInput := harnessPromptInput(harnessPromptCanary)
	for _, tc := range harnessPromptCases(srv.URL, tokenFile) {
		t.Run("prompt/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, promptInput)
			assertPromptFailOpen(t, tc.name, out, err, harnessPromptCanary)
		})
	}
}

func TestHookHarnessEndpointDownFailsClosedOrFailsOpenByDesign(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dead := "http://127.0.0.1:1"
	tokenFile := harnessTokenFile(t)

	for _, tc := range harnessToolCases(dead, tokenFile) {
		t.Run("tool/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, harnessToolInput)
			assertHookFailClosed(t, tc.name, out, err)
		})
	}
	promptInput := harnessPromptInput(harnessPromptCanary)
	for _, tc := range harnessPromptCases(dead, tokenFile) {
		t.Run("prompt/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, promptInput)
			assertPromptFailOpen(t, tc.name, out, err, harnessPromptCanary)
		})
	}
}

func TestHookHarnessTimeoutFailsClosedAndPromptFailsOpen(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = ioCopyDiscard(r)
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)
	tokenFile := harnessTokenFile(t)

	toolCases := []harnessHookCase{
		{"claude", buildCommand(srv.URL, tokenFile)},
		{"droid", buildDroidPreToolCommand(srv.URL, tokenFile)},
	}
	for _, tc := range toolCases {
		t.Run("tool/"+tc.name, func(t *testing.T) {
			start := time.Now()
			out, err := runGeneratedHook(t, tc.cmd, harnessToolInput)
			elapsed := time.Since(start)
			assertHookFailClosed(t, tc.name, out, err)
			if elapsed > 5*time.Second {
				t.Fatalf("%s hook timeout not bounded by client timeout: %v", tc.name, elapsed)
			}
		})
	}
	t.Run("prompt/droid", func(t *testing.T) {
		start := time.Now()
		out, err := runGeneratedHook(t, buildDroidPromptCommand(srv.URL, tokenFile), harnessPromptInput(harnessPromptCanary))
		elapsed := time.Since(start)
		assertPromptFailOpen(t, "droid-prompt", out, err, harnessPromptCanary)
		if elapsed > 5*time.Second {
			t.Fatalf("droid prompt hook timeout not bounded by client timeout: %v", elapsed)
		}
	})
}

func TestHookHarnessScriptExceptionAndBadInput(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	dead := "http://127.0.0.1:1"
	tokenFile := harnessTokenFile(t)

	for _, tc := range harnessToolCases(dead, tokenFile) {
		t.Run("tool/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, `not-json`)
			assertHookFailClosed(t, tc.name, out, err)
		})
	}
	for _, tc := range harnessPromptCases(dead, tokenFile) {
		t.Run("prompt/"+tc.name, func(t *testing.T) {
			out, err := runGeneratedHook(t, tc.cmd, `not-json`)
			assertPromptFailOpen(t, tc.name, out, err, "")
		})
	}
}

func TestOpenCodePluginFailureHarness(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("opencode-harness-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := filepath.Join(dir, "run-opencode.mjs")
	if err := os.WriteFile(runner, []byte(`import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const hooks = await mod.default({});
let threw = "";
try {
  await hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "ls" } });
} catch (e) {
  threw = e && e.message ? String(e.message) : String(e);
}
process.stdout.write(JSON.stringify({ threw }));
`), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleFor := func(name, endpoint string) string {
		t.Helper()
		pluginDir := filepath.Join(dir, name)
		if err := InstallOpenCode(pluginDir, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(pluginDir, "plugin", "aperture-decision.js")
	}
	run := func(module string) string {
		t.Helper()
		cmd := exec.Command(node, runner, module)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("opencode node harness failed: %v out=%s", err, out)
		}
		var resp struct {
			Threw string `json:"threw"`
		}
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("opencode harness output invalid: %s err=%v", out, err)
		}
		return resp.Threw
	}

	dead := moduleFor("dead", "http://127.0.0.1:1")
	if threw := run(dead); !strings.Contains(strings.ToLower(threw), "fail closed") {
		t.Fatalf("opencode endpoint down must fail closed, threw=%q", threw)
	}

	malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = ioCopyDiscard(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision": "not-json`))
	}))
	defer malformed.Close()
	badModule := moduleFor("malformed", malformed.URL)
	if threw := run(badModule); !strings.Contains(strings.ToLower(threw), "fail closed") {
		t.Fatalf("opencode malformed response must fail closed, threw=%q", threw)
	}

	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = ioCopyDiscard(r)
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer slow.Close()
	defer close(release)
	slowModule := moduleFor("timeout", slow.URL)
	start := time.Now()
	if threw := run(slowModule); !strings.Contains(strings.ToLower(threw), "fail closed") {
		t.Fatalf("opencode timeout must fail closed, threw=%q", threw)
	}
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("opencode timeout not bounded by AbortSignal timeout: %v", elapsed)
	}
}

// ioCopyDiscard drains a request body before replying; on Windows closing a
// connection with unread body bytes can reset it before Python/Node reads
// the response.
func ioCopyDiscard(r *http.Request) (int64, error) {
	if r.Body == nil {
		return 0, nil
	}
	defer r.Body.Close()
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Body.Read(buf)
		total += int64(n)
		if err != nil {
			return total, nil
		}
	}
}
