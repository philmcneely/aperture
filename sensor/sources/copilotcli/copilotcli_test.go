package copilotcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "copilot-cli:default", ToolSlug: "copilot-cli",
	}
}

func sec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func validateV2(t *testing.T, sessions []contract.Session) {
	t.Helper()
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 2, Attribution: s.Attribution,
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatalf("schema v2 (%s): %v", s.ExternalSessionID, err)
		}
	}
}

func writeEvents(t *testing.T, home, sessionID, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, ".copilot", "session-state", sessionID), 0o755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(home, ".copilot", "session-state", sessionID, "events.jsonl")
	if err := os.WriteFile(fp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestShutdownRollupAndToolRequests(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("COPILOT_HOME", "")
	dir := filepath.Join(home, ".copilot", "session-state", "sess-uuid-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		`{"type":"session.start","timestamp":"2026-12-01T10:00:00Z","data":{"context":{"cwd":"/tmp","repository":"github.com/org/repo","branch":"main"}}}`,
		`{"type":"user.message","timestamp":"2026-12-01T10:00:01Z","data":{"content":"hi"}}`,
		`{"type":"assistant.message","timestamp":"2026-12-01T10:00:02Z","data":{"toolRequests":[{"name":"bash","arguments":{"command":"ls"}},{"name":"web_fetch","arguments":{"url":"https://x.example.com/a"}}]}}`,
		`{"type":"session.shutdown","timestamp":"2026-12-01T10:05:00Z","data":{"modelMetrics":{"claude-sonnet-4-5":{"usage":{"inputTokens":100,"outputTokens":50,"cacheReadTokens":900}}}}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.GitBranch != "main" || s.RepoRemote != "github.com/org/repo" {
		t.Fatalf("context not read: %+v", s)
	}
	if len(s.Turns) != 1 || s.Turns[0].ModelProvider != "anthropic" || s.Turns[0].CacheReadTokens != 900 {
		t.Fatalf("shutdown rollup wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 2 {
		t.Fatalf("toolRequests not extracted: %d", len(s.Actions))
	}
	if s.Actions[1].TargetHost != "x.example.com" {
		t.Fatalf("fetch host: %+v", s.Actions[1])
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
	validateV2(t, sessions)
}

func TestRunningSessionWithoutShutdown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("COPILOT_HOME", "")
	dir := filepath.Join(home, ".copilot", "session-state", "sess-uuid-2")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"type":"user.message","timestamp":"2026-12-01T10:00:01Z","data":{"content":"hi"}}`
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || len(sessions[0].Turns) != 1 {
		t.Fatalf("running session must yield a metadata turn: %+v", sessions)
	}
}

func TestDeepSessionForensics(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("COPILOT_HOME", "")

	secrets := map[byte]string{}
	for ch := byte('A'); ch <= 'T'; ch++ {
		secrets[ch] = sec(ch)
	}
	events := []string{
		`{not-json`,
		`{"type":"user.message","id":"e-checkpoint","checkpoint":true,"timestamp":"2026-12-01T10:00:00Z","data":{"content":"checkpoint ` + secrets['A'] + `"}}`,
		`{"type":"user.message","id":"e-ephemeral","ephemeral":true,"timestamp":"2026-12-01T10:00:00Z","data":{"content":"ephemeral ` + secrets['B'] + `"}}`,
		`{"type":"session.start","id":"e1","timestamp":"2026-12-01T10:00:00Z","data":{"sessionId":"sess-deep","version":1,"startTime":"2026-12-01T10:00:00.000Z","selectedModel":"claude-sonnet-4-5","context":{"cwd":"/repo","repository":"github.com/org/repo","branch":"main"}}}`,
		`{"type":"user.message","id":"e2","timestamp":"2026-12-01T10:00:01Z","data":{"content":"human prompt ` + secrets['C'] + `","transformedContent":"context ` + secrets['D'] + `","source":"user"}}`,
		`{"type":"user.message","id":"e3","timestamp":"2026-12-01T10:00:02Z","data":{"content":"skill prompt ` + secrets['E'] + `","source":"skill-helper"}}`,
		`{"type":"user.message","id":"e4","timestamp":"2026-12-01T10:00:03Z","data":{"content":"auto prompt ` + secrets['F'] + `","source":"autopilot-1","isAutopilotContinuation":true}}`,
		`{"type":"assistant.message","id":"e5","timestamp":"2026-12-01T10:00:05Z","data":{"messageId":"m1","model":"claude-sonnet-4-5","apiCallId":"api1","turnId":"0","content":"assistant text ` + secrets['G'] + `","reasoningText":"reasoning ` + secrets['H'] + `","toolRequests":[` +
			`{"toolCallId":"call-shell","name":"powershell","arguments":{"command":"rm -rf /tmp/cp","workdir":"/repo","content":"` + secrets['I'] + `"}},` +
			`{"toolCallId":"call-fetch","name":"web_fetch","arguments":{"url":"https://example.com/x","headers":"Bearer ` + secrets['J'] + `"}},` +
			`{"toolCallId":"call-patch","name":"apply_patch","arguments":"*** Begin Patch\n*** Update File: secret.txt\n` + secrets['K'] + `"}]}}`,
		`{"type":"tool.execution_start","id":"e6","timestamp":"2026-12-01T10:00:06Z","data":{"toolCallId":"call-shell","toolName":"powershell","arguments":{"command":"rm -rf /tmp/cp","workdir":"/repo"}}}`,
		`{"type":"tool.execution_complete","id":"e7","timestamp":"2026-12-01T10:00:08Z","data":{"toolCallId":"call-shell","success":true,"result":{"content":"output ` + secrets['L'] + `"},"shellExecution":{"exitCode":7}}}`,
		`{"type":"tool.execution_complete","id":"e8","timestamp":"2026-12-01T10:00:09Z","data":{"toolCallId":"call-fetch","success":true,"result":{"content":"fetch output ` + secrets['M'] + `"}}}`,
		`{"type":"tool.execution_complete","id":"e9","timestamp":"2026-12-01T10:00:10Z","data":{"toolCallId":"call-patch","success":false,"error":{"code":"denied","message":"denied ` + secrets['N'] + `"}}}`,
		`{"type":"session.usage_record","id":"u1","timestamp":"2026-12-01T10:00:05Z","data":{"usage":{"model":"claude-sonnet-4-5","inputTokens":1000,"outputTokens":50,"cacheReadTokens":600,"cacheWriteTokens":100,"reasoningTokens":10,"apiCallId":"api1","accounting":{"sourceSessionId":"src1","usageId":"u1"}}}}`,
		`{"type":"session.usage_record","id":"u2","timestamp":"2026-12-01T10:00:06Z","data":{"usage":{"model":"claude-sonnet-4-5","inputTokens":1000,"outputTokens":50,"cacheReadTokens":600,"cacheWriteTokens":100,"reasoningTokens":10,"apiCallId":"api1","accounting":{"sourceSessionId":"src1","usageId":"u1"}}}}`,
		`{"type":"user.message","id":"e10","timestamp":"2026-12-01T10:00:14Z","data":{"content":"second human ` + secrets['O'] + `","source":"user"}}`,
		`{"type":"session.shutdown","id":"e11","timestamp":"2026-12-01T10:00:15Z","data":{"modelMetrics":{"claude-sonnet-4-5":{"usage":{"inputTokens":5000,"outputTokens":500,"cacheReadTokens":3000,"cacheWriteTokens":0}}}}}`,
		`{"type":"user.message","id":"ec1","agentId":"agent-sub-1","timestamp":"2026-12-01T10:00:11Z","data":{"content":"child prompt ` + secrets['P'] + `","source":"user"}}`,
		`{"type":"assistant.message","id":"ec2","agentId":"agent-sub-1","timestamp":"2026-12-01T10:00:12Z","data":{"messageId":"m-child","model":"gpt-5.2","apiCallId":"api-child","toolRequests":[{"toolCallId":"call-child","name":"read_file","arguments":{"file_path":"/repo/child.txt"}}]}}`,
		`{"type":"tool.execution_complete","id":"ec3","agentId":"agent-sub-1","timestamp":"2026-12-01T10:00:13Z","data":{"toolCallId":"call-child","success":true,"result":{"content":"child output ` + secrets['Q'] + `"}}}`,
		`{"type":"session.usage_record","id":"uc1","agentId":"agent-sub-1","timestamp":"2026-12-01T10:00:12Z","data":{"usage":{"model":"gpt-5.2","inputTokens":100,"outputTokens":10,"cacheReadTokens":20,"cacheWriteTokens":0,"apiCallId":"api-child","accounting":{"sourceSessionId":"src1","usageId":"uc1"}}}}`,
	}
	writeEvents(t, home, "sess-deep", strings.Join(events, "\n"))

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-jsonl-line") != 1 {
		t.Fatalf("malformed diagnostic wrong: %+v", diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report session-state")
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	root, ok := byID["sess-deep"]
	if !ok || root.GitBranch != "main" || root.RepoRemote != "github.com/org/repo" ||
		root.StartedAt != "2026-12-01T10:00:00Z" || root.EndedAt != "2026-12-01T10:00:15Z" ||
		root.ParentSessionID != "" || root.SubAgentID != "" {
		t.Fatalf("root metadata wrong: %+v", root)
	}
	if len(root.Turns) != 1 {
		t.Fatalf("root turns=%d want 1: %+v", len(root.Turns), root.Turns)
	}
	turn := root.Turns[0]
	if turn.ModelProvider != "anthropic" || turn.ModelSlug != "claude-sonnet-4-5" ||
		turn.InputTokens != 300 || turn.OutputTokens != 50 || turn.CacheReadTokens != 600 ||
		turn.CacheWriteTokens != 100 || turn.ToolCallCount == nil || *turn.ToolCallCount != 3 ||
		turn.TS != "2026-12-01T10:00:05Z" {
		t.Fatalf("usage turn wrong: %+v", turn)
	}
	if len(root.PromptSecrets) != 2 {
		t.Fatalf("root prompt secrets wrong: %+v", root.PromptSecrets)
	}
	if len(root.Actions) != 6 {
		t.Fatalf("root actions=%d want 6: %+v", len(root.Actions), root.Actions)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range root.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	shell := byCall["call-shell"]
	if len(shell) != 2 || shell[0].ToolName != "powershell" || shell[0].Kind != "bash" ||
		shell[0].ToolClass != "destructive" || shell[0].Input != "rm -rf /tmp/cp" ||
		shell[0].EventType != "command.exec" || shell[0].TS != "2026-12-01T10:00:06Z" ||
		shell[1].EventType != "command.result" || shell[1].ExitCode == nil || *shell[1].ExitCode != 7 ||
		shell[1].DurationMS == nil || *shell[1].DurationMS != 2000 || shell[1].TS != "2026-12-01T10:00:08Z" {
		t.Fatalf("shell call/result wrong: %+v", shell)
	}
	fetch := byCall["call-fetch"]
	if len(fetch) != 2 || fetch[0].Kind != "fetch" || fetch[0].Input != "https://example.com/x" ||
		fetch[0].TargetHost != "example.com" || fetch[1].EventType != "tool.result" ||
		fetch[1].ExitCode != nil || fetch[1].DurationMS == nil || *fetch[1].DurationMS != 4000 {
		t.Fatalf("fetch call/result wrong: %+v", fetch)
	}
	patch := byCall["call-patch"]
	if len(patch) != 2 || patch[0].Input != "" || patch[0].Kind != "edit" ||
		patch[1].EventType != "tool.result" || patch[1].ExitCode == nil || *patch[1].ExitCode != 1 ||
		patch[1].DurationMS == nil || *patch[1].DurationMS != 5000 {
		t.Fatalf("patch call/result wrong: %+v", patch)
	}

	child, ok := byID["sess-deep:agent-sub-1"]
	if !ok || child.ParentSessionID != sources.SessionID("copilot-cli", "sess-deep") ||
		child.SubAgentID != "agent-sub-1" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Turns) != 1 || child.Turns[0].ModelProvider != "openai" ||
		child.Turns[0].ModelSlug != "gpt-5.2" || child.Turns[0].InputTokens != 80 ||
		child.Turns[0].OutputTokens != 10 || child.Turns[0].CacheReadTokens != 20 {
		t.Fatalf("child turns wrong: %+v", child.Turns)
	}
	if len(child.Actions) != 2 || child.Actions[0].ToolName != "read_file" ||
		child.Actions[0].Kind != "read" || child.Actions[0].Input != "/repo/child.txt" ||
		child.Actions[0].SubAgentID != "agent-sub-1" ||
		child.Actions[1].EventType != "tool.result" || child.Actions[1].ExitCode != nil {
		t.Fatalf("child actions wrong: %+v", child.Actions)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range secrets {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"checkpoint ", "ephemeral ", "human prompt", "context ", "skill prompt",
		"auto prompt", "assistant text", "reasoning ", "output ", "fetch output",
		"denied ", "second human", "child prompt", "child output", "Begin Patch",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestFallbackUsageAndFlatLegacyAndEnvRoot(t *testing.T) {
	t.Run("assistant output fallback", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("COPILOT_HOME", "")
		body := strings.Join([]string{
			`{"type":"user.message","timestamp":"2026-12-01T10:00:00Z","data":{"content":"hi"}}`,
			`{"type":"assistant.message","timestamp":"2026-12-01T10:00:05Z","data":{"model":"gpt-5.4","apiCallId":"api-f","outputTokens":9,"content":"done","toolRequests":[{"toolCallId":"c1","name":"bash","arguments":{"command":"ls"}}]}}`,
		}, "\n")
		writeEvents(t, home, "sess-fallback", body)
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || len(sessions[0].Turns) != 1 {
			t.Fatalf("fallback scan: %v %+v", err, sessions)
		}
		turn := sessions[0].Turns[0]
		if turn.ModelProvider != "openai" || turn.ModelSlug != "gpt-5.4" ||
			turn.InputTokens != 0 || turn.OutputTokens != 9 ||
			turn.ToolCallCount == nil || *turn.ToolCallCount != 1 {
			t.Fatalf("fallback turn wrong: %+v", turn)
		}
		validateV2(t, sessions)
	})

	t.Run("flat legacy with COPILOT_HOME", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		copilotHome := t.TempDir()
		t.Setenv("COPILOT_HOME", copilotHome)
		root := filepath.Join(copilotHome, "session-state")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		body := strings.Join([]string{
			`{"type":"session.start","timestamp":"2026-12-01T10:00:00Z","data":{"context":{"branch":"dev","repository":"github.com/org/legacy"}}}`,
			`{"type":"user.message","timestamp":"2026-12-01T10:00:01Z","data":{"content":"legacy hi"}}`,
			`{"type":"session.shutdown","timestamp":"2026-12-01T10:00:05Z","data":{"modelMetrics":{"claude-sonnet-4-5":{"usage":{"inputTokens":100,"outputTokens":5,"cacheReadTokens":0,"cacheWriteTokens":0}}}}}`,
		}, "\n")
		if err := os.WriteFile(filepath.Join(root, "legacy-1.jsonl"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "legacy-1" ||
			sessions[0].GitBranch != "dev" || sessions[0].RepoRemote != "github.com/org/legacy" {
			t.Fatalf("flat legacy scan: %v %+v", err, sessions)
		}
		if len(sessions[0].Turns) != 1 || sessions[0].Turns[0].InputTokens != 100 ||
			sessions[0].Turns[0].OutputTokens != 5 {
			t.Fatalf("flat legacy turn wrong: %+v", sessions[0].Turns)
		}
		validateV2(t, sessions)
	})
}

func TestUnsupportedVersionAndUnsafeArtifacts(t *testing.T) {
	t.Run("unsupported version", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("COPILOT_HOME", "")
		body := `{"type":"session.start","timestamp":"2026-12-01T10:00:00Z","data":{"version":2}}`
		writeEvents(t, home, "sess-future", body)
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsupported-copilot-version") != 1 {
			t.Fatalf("future version: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})

	t.Run("symlinked log and root", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("COPILOT_HOME", "")
		dir := filepath.Join(home, ".copilot", "session-state", "sess-link")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		real := filepath.Join(t.TempDir(), "real.jsonl")
		if err := os.WriteFile(real, []byte(`{"type":"user.message","timestamp":"2026-12-01T10:00:00Z","data":{"content":"hi"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, "events.jsonl")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-copilot-artifact") < 1 {
			t.Fatalf("symlinked log: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}
