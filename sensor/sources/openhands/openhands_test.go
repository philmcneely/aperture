package openhands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "openhands:default", ToolSlug: "openhands",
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

func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func writeEvents(t *testing.T, home, convID string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(home, ".openhands", "conversations", convID, "events")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestOpenHandsEvents(t *testing.T) {
	home := setupHome(t)
	writeEvents(t, home, "conv1", map[string]string{
		"event-1.json": `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"hello"}}`,
		"event-2.json": `{"kind":"MessageEvent","source":"agent","timestamp":"2026-12-01T10:00:05Z","llm_message":{"role":"assistant","content":"hi"}}`,
	})
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("openhands: %v %d", err, len(sessions))
	}
	if sessions[0].StartedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("event timestamps: %+v", sessions[0])
	}
	validateV2(t, sessions)
}

func TestDeepEventForensicsAndMetrics(t *testing.T) {
	home := setupHome(t)
	secretA, secretB, secretC := sec('A'), sec('B'), sec('C')
	secretD, secretE, secretF := sec('D'), sec('E'), sec('F')
	secretG, secretH, secretI := sec('G'), sec('H'), sec('I')
	secretJ, secretK, secretL := sec('J'), sec('K'), sec('L')
	secretM, secretN, secretO := sec('M'), sec('N'), sec('O')

	files := map[string]string{
		"event-00000-system.json":   `{"kind":"SystemPromptEvent","source":"agent","timestamp":"2026-12-01T10:00:00Z","system_prompt":{"text":"system ` + secretA + `"}}`,
		"event-00001-user.json":     `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00.123456","llm_message":{"role":"user","content":[{"type":"text","text":"prompt ` + secretB + `"},{"type":"image","image_urls":["data:` + secretC + `"]}]}}`,
		"event-00002-synth.json":    `{"kind":"MessageEvent","source":"environment","timestamp":"2026-12-01T10:00:01Z","llm_message":{"role":"user","content":"synthetic ` + secretD + `"}}`,
		"event-00003-agent.json":    `{"kind":"MessageEvent","source":"agent","timestamp":"2026-12-01T10:00:02Z","llm_message":{"role":"assistant","content":"assistant ` + secretE + `"}}`,
		"event-00004-term.json":     `{"kind":"ActionEvent","id":"act-1","source":"agent","timestamp":"2026-12-01T10:00:05Z","tool_call_id":"tc-1","tool_name":"terminal","thought":[{"type":"text","text":"thought ` + secretF + `"}],"action":{"kind":"TerminalAction","command":"rm -rf /tmp/oh","content":"` + secretG + `"},"tool_call":{"id":"tc-1","name":"terminal","arguments":"{}"}}`,
		"event-00005-term-obs.json": `{"kind":"ObservationEvent","id":"obs-1","source":"environment","timestamp":"2026-12-01T10:00:07Z","action_id":"act-1","tool_call_id":"tc-1","tool_name":"terminal","observation":{"kind":"TerminalObservation","content":"output ` + secretH + `","metadata":{"exit_code":7}}}`,
		"event-00006-file.json":     `{"kind":"ActionEvent","id":"act-2","source":"agent","timestamp":"2026-12-01T10:00:08Z","tool_call_id":"tc-2","tool_name":"file_editor","action":{"kind":"FileEditorAction","command":"str_replace","path":"/repo/a.go","old_str":"old ` + secretI + `","new_str":"new ` + secretJ + `","file_text":"` + secretK + `"}}`,
		"event-00007-file-obs.json": `{"kind":"ObservationEvent","id":"obs-2","source":"environment","timestamp":"2026-12-01T10:00:09Z","action_id":"act-2","tool_call_id":"tc-2","observation":{"kind":"FileEditorObservation","content":"diff output"}}`,
		"event-00008-mcp.json":      `{"kind":"ActionEvent","id":"act-3","source":"agent","timestamp":"2026-12-01T10:00:10Z","tool_call_id":"tc-3","tool_name":"mcp__svc__lookup","action":{"kind":"MCPToolAction","server_name":"svc","tool_name":"lookup","arguments":{"query":"` + secretL + `"}}}`,
		"event-00009-reject.json":   `{"kind":"UserRejectObservation","id":"obs-3","source":"environment","timestamp":"2026-12-01T10:00:11Z","action_id":"act-3","tool_call_id":"tc-3","rejection_reason":"no ` + secretM + `"}`,
		"event-00010-think.json":    `{"kind":"ActionEvent","id":"act-4","source":"agent","timestamp":"2026-12-01T10:00:11Z","tool_call_id":"tc-4","tool_name":"think","action":{"kind":"ThinkAction","thought":"secret ` + secretN + `"}}`,
		"event-00011-state.json":    `{"kind":"ConversationStateUpdateEvent","source":"environment","timestamp":"2026-12-01T10:00:12Z","key":"stats","value":{"usage_to_metrics":{"agent":{"model_name":"claude-sonnet-4-5","token_usages":[{"model":"claude-sonnet-4-5","prompt_tokens":1000,"completion_tokens":50,"cache_read_tokens":600,"cache_write_tokens":100,"reasoning_tokens":10,"response_id":"resp-1"},{"model":"claude-sonnet-4-5","prompt_tokens":200,"completion_tokens":20,"cache_read_tokens":0,"cache_write_tokens":0,"reasoning_tokens":0,"response_id":"resp-2"}],"accumulated_token_usage":{"model":"claude-sonnet-4-5","prompt_tokens":1200,"completion_tokens":70,"cache_read_tokens":600,"cache_write_tokens":100}},"condenser":{"model_name":"gpt-5.2","token_usages":[],"accumulated_token_usage":{"prompt_tokens":50,"completion_tokens":5}}}}}`,
		"event-00012-user2.json":    `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:13Z","llm_message":{"role":"user","content":"second ` + secretO + `"}}`,
		"event-99999-bad.json":      `{bad-json`,
	}
	writeEvents(t, home, "conv-deep", files)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-event-json") != 1 {
		t.Fatalf("malformed diagnostic wrong: %+v", diag.List())
	}
	s := sessions[0]
	if s.ExternalSessionID != "conv-deep" || s.StartedAt != "2026-12-01T10:00:00Z" ||
		s.EndedAt != "2026-12-01T10:00:13Z" {
		t.Fatalf("session bounds wrong: %+v", s)
	}
	if len(s.PromptSecrets) != 2 {
		t.Fatalf("prompt secrets wrong: %+v", s.PromptSecrets)
	}
	if len(s.Actions) != 6 {
		t.Fatalf("actions=%d want 6: %+v", len(s.Actions), s.Actions)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range s.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	term := byCall["tc-1"]
	if len(term) != 2 || term[0].ToolName != "terminal" || term[0].Kind != "bash" ||
		term[0].ToolClass != "destructive" || term[0].Input != "rm -rf /tmp/oh" ||
		term[0].EventType != "command.exec" ||
		term[1].EventType != "command.result" || term[1].ExitCode == nil || *term[1].ExitCode != 7 ||
		term[1].DurationMS == nil || *term[1].DurationMS != 2000 || term[1].TS != "2026-12-01T10:00:07Z" {
		t.Fatalf("terminal call/result wrong: %+v", term)
	}
	file := byCall["tc-2"]
	if len(file) != 2 || file[0].ToolName != "file_editor" || file[0].Kind != "edit" ||
		file[0].ToolClass != "write" || file[0].Input != "/repo/a.go" ||
		file[1].EventType != "tool.result" || file[1].ExitCode != nil ||
		file[1].DurationMS == nil || *file[1].DurationMS != 1000 {
		t.Fatalf("file call/result wrong: %+v", file)
	}
	mcp := byCall["tc-3"]
	if len(mcp) != 2 || mcp[0].Kind != "mcp" || mcp[0].Input != "svc/lookup" ||
		mcp[1].EventType != "tool.result" || mcp[1].ExitCode == nil || *mcp[1].ExitCode != 1 ||
		mcp[1].DurationMS == nil || *mcp[1].DurationMS != 1000 {
		t.Fatalf("mcp call/result wrong: %+v", mcp)
	}
	if len(s.Turns) != 3 {
		t.Fatalf("turns=%d want 3: %+v", len(s.Turns), s.Turns)
	}
	t0, t1, t2 := s.Turns[0], s.Turns[1], s.Turns[2]
	if t0.TurnID != "conv-deep:agent:resp-1" || t0.ModelProvider != "anthropic" ||
		t0.ModelSlug != "claude-sonnet-4-5" || t0.InputTokens != 300 ||
		t0.OutputTokens != 50 || t0.CacheReadTokens != 600 || t0.CacheWriteTokens != 100 ||
		t0.TS != "2026-12-01T10:00:12Z" {
		t.Fatalf("turn 0 wrong: %+v", t0)
	}
	if t1.TurnID != "conv-deep:agent:resp-2" || t1.InputTokens != 200 || t1.OutputTokens != 20 ||
		t1.CacheReadTokens != 0 || t1.CacheWriteTokens != 0 {
		t.Fatalf("turn 1 wrong: %+v", t1)
	}
	if t2.TurnID != "conv-deep:condenser:rollup" || t2.ModelProvider != "openai" ||
		t2.ModelSlug != "gpt-5.2" || t2.InputTokens != 50 || t2.OutputTokens != 5 {
		t.Fatalf("turn 2 wrong: %+v", t2)
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		secretA, secretB, secretC, secretD, secretE, secretF, secretG, secretH,
		secretI, secretJ, secretK, secretL, secretM, secretN, secretO,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"system ", "prompt ", "synthetic ", "assistant ", "thought ", "output ",
		"old ", "new ", "diff output", "rejection", "secret ", "second ",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)

	filtered, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC).UnixMilli(),
	})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestLLMMetricsAndAccumulatedFallbacks(t *testing.T) {
	t.Run("llm_metrics token_usages", func(t *testing.T) {
		home := setupHome(t)
		writeEvents(t, home, "conv-llm", map[string]string{
			"event-1.json": `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"hi"}}`,
			"event-2.json": `{"kind":"ActionEvent","source":"agent","timestamp":"2026-12-01T10:00:05Z","tool_call_id":"c1","tool_name":"terminal","action":{"kind":"TerminalAction","command":"ls"},"llm_metrics":{"model_name":"gpt-5.2","token_usages":[{"model":"gpt-5.2","prompt_tokens":100,"completion_tokens":10,"response_id":"r1"}]}}`,
		})
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || len(sessions[0].Turns) != 1 {
			t.Fatalf("llm_metrics scan: %v %+v", err, sessions)
		}
		turn := sessions[0].Turns[0]
		if turn.ModelProvider != "openai" || turn.ModelSlug != "gpt-5.2" ||
			turn.InputTokens != 100 || turn.OutputTokens != 10 || len(sessions[0].Actions) != 1 {
			t.Fatalf("llm_metrics turn wrong: %+v", turn)
		}
		validateV2(t, sessions)
	})

	t.Run("accumulated only", func(t *testing.T) {
		home := setupHome(t)
		writeEvents(t, home, "conv-acc", map[string]string{
			"event-1.json": `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"hi"}}`,
			"event-2.json": `{"kind":"ConversationStateUpdateEvent","source":"environment","timestamp":"2026-12-01T10:00:05Z","key":"stats","value":{"usage_to_metrics":{"agent":{"model_name":"claude-sonnet-4-5","token_usages":[],"accumulated_token_usage":{"prompt_tokens":80,"completion_tokens":7,"cache_read_tokens":20,"cache_write_tokens":10}}}}}`,
		})
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || len(sessions[0].Turns) != 1 {
			t.Fatalf("accumulated scan: %v %+v", err, sessions)
		}
		turn := sessions[0].Turns[0]
		if turn.InputTokens != 50 || turn.OutputTokens != 7 || turn.CacheReadTokens != 20 ||
			turn.CacheWriteTokens != 10 || turn.ModelProvider != "anthropic" {
			t.Fatalf("accumulated turn wrong: %+v", turn)
		}
		validateV2(t, sessions)
	})
}

func TestSymlinkAndUnsafeArtifacts(t *testing.T) {
	home := setupHome(t)
	dir := writeEvents(t, home, "conv-link", map[string]string{
		"event-1.json": `{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"hi"}}`,
	})
	real := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(real, []byte(`{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"linked"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "event-2.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 || diagCount(diag, "unsafe-openhands-artifact") < 1 {
		t.Fatalf("symlinked event: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	validateV2(t, sessions)
}
