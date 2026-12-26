package aider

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
		AgentID: "aider:default", ToolSlug: "aider",
	}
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

func writeAnalytics(t *testing.T, body string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AIDER_ANALYTICS_LOG", "")
	if err := os.MkdirAll(filepath.Join(home, ".aider"), 0o755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(home, ".aider", "analytics.jsonl")
	if err := os.WriteFile(fp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return fp
}

func ts(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

func TestHourlyBucketsPerModel(t *testing.T) {
	body := strings.Join([]string{
		`{"event":"message_send","time":1796000000,"properties":{"main_model":"anthropic/claude-sonnet-4-5","prompt_tokens":100,"completion_tokens":50}}`,
		`{"event":"message_send","time":1796000100,"properties":{"main_model":"anthropic/claude-sonnet-4-5","prompt_tokens":200,"completion_tokens":60}}`,
		`{"event":"message_send","time":1796000200,"properties":{"main_model":"gemini/gemini-3-pro","prompt_tokens":300,"completion_tokens":70}}`,
		`{"event":"other_event","time":1796000300,"properties":{}}`,
	}, "\n")
	writeAnalytics(t, body)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 buckets (2 models, same hour), got %d", len(sessions))
	}
	var claude *contract.Session
	for i := range sessions {
		if strings.Contains(sessions[i].ExternalSessionID, "claude") {
			claude = &sessions[i]
		}
	}
	if claude == nil || len(claude.Turns) != 2 {
		t.Fatalf("claude bucket wrong: %+v", sessions)
	}
	if claude.Turns[0].ModelProvider != "anthropic" || claude.Turns[0].InputTokens != 100 {
		t.Fatalf("model split/tokens wrong: %+v", claude.Turns[0])
	}
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 1, Attribution: attr(),
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatal("schema:", err)
		}
	}
	validateV2(t, sessions)
}

func TestSinceFiltersOldEvents(t *testing.T) {
	writeAnalytics(t, `{"event":"message_send","time":1796000000,"properties":{"main_model":"gpt-5","prompt_tokens":1,"completion_tokens":1}}`)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), SinceMillis: 1796000001 * 1000})
	if len(sessions) != 0 {
		t.Fatal("events before the watermark must be skipped")
	}
}

func TestLifecycleSessionsCommandActionsAndDiagnostics(t *testing.T) {
	body := strings.Join([]string{
		`{not-json`,
		`{"event":"message_send","properties":{}}`,
		`{"event":"launched","time":1796000000,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"cli session","time":1796000001,"user_id":"user-anon-1","properties":{"main_model":"anthropic/claude-sonnet-4-5","edit_format":"diff"}}`,
		`{"event":"message_send","time":1796000010,"user_id":"user-anon-1","properties":{"main_model":"anthropic/claude-sonnet-4-5","prompt_tokens":100,"completion_tokens":20,"total_tokens":120,"cost":0.12345,"total_cost":1.5}}`,
		`{"event":"command_run","time":1796000015,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"message_send","time":1796000020,"user_id":"user-anon-1","properties":{"main_model":"gemini/gemini-3-pro","prompt_tokens":200,"completion_tokens":30}}`,
		`{"event":"message_send","time":1796000025,"user_id":"user-anon-1","properties":{"main_model":"gemini/gemini-3-pro","total_tokens":999}}`,
		`{"event":"exit","time":1796000030,"user_id":"user-anon-1","properties":{"reason":"Completed main CLI coder.run"}}`,
		`{"event":"launched","time":1796000100,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"cli session","time":1796000101,"user_id":"user-anon-1","properties":{"main_model":"openai/gpt-5.2"}}`,
		`{"event":"message_send","time":1796000110,"user_id":"user-anon-1","properties":{"main_model":"openai/gpt-5.2","prompt_tokens":50,"completion_tokens":10}}`,
		`{"event":"exit","time":1796000120,"user_id":"user-anon-1","properties":{"reason":"/exit"}}`,
		`{"event":"launched","time":1796000200,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"exit","time":1796000201,"user_id":"user-anon-1","properties":{"reason":"Exit flag set"}}`,
		`{"event":"launched","time":1796000300,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"command_run","time":1796000305,"user_id":"user-anon-1","properties":{}}`,
		`{"event":"exit","time":1796000310,"user_id":"user-anon-1","properties":{"reason":"Completed"}}`,
	}, "\n")
	fp := writeAnalytics(t, body)
	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 3 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report analytics log")
	}
	if diagCount(diag, "malformed-jsonl-line") != 1 || diagCount(diag, "malformed-aider-event") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{"user-anon-1", "claude-sonnet", "Completed main CLI"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content: %s", bad)
		}
	}

	first, second, third := sessions[0], sessions[1], sessions[2]
	if !strings.HasPrefix(first.ExternalSessionID, "launch:") {
		t.Fatalf("launch session id wrong: %+v", first)
	}
	if first.StartedAt != ts(1796000000) || first.EndedAt != ts(1796000030) {
		t.Fatalf("first bounds wrong: %+v", first)
	}
	if len(first.Turns) != 3 {
		t.Fatalf("first turns=%d want 3: %+v", len(first.Turns), first.Turns)
	}
	want := []struct {
		provider, slug string
		input, output  int64
		second         int64
	}{
		{"anthropic", "claude-sonnet-4-5", 100, 20, 1796000010},
		{"gemini", "gemini-3-pro", 200, 30, 1796000020},
		{"gemini", "gemini-3-pro", 0, 0, 1796000025},
	}
	for i, w := range want {
		turn := first.Turns[i]
		if turn.ModelProvider != w.provider || turn.ModelSlug != w.slug ||
			turn.InputTokens != w.input || turn.OutputTokens != w.output ||
			turn.CacheReadTokens != 0 || turn.CacheWriteTokens != 0 ||
			turn.TS != ts(w.second) {
			t.Fatalf("first turn %d wrong: %+v", i, turn)
		}
	}
	if len(first.Actions) != 1 {
		t.Fatalf("first actions=%d want 1: %+v", len(first.Actions), first.Actions)
	}
	act := first.Actions[0]
	if act.ToolName != "Bash" || act.Kind != "bash" || act.ToolClass != "write" ||
		act.Input != "" || act.EventType != "command.exec" || act.TS != ts(1796000015) ||
		act.ExitCode != nil || act.DurationMS != nil || act.SourceRef == nil ||
		act.SourceRef.SourcePath != fp || act.SourceType != "artifact" || act.Confidence != "high" {
		t.Fatalf("command action wrong: %+v", act)
	}

	if second.StartedAt != ts(1796000100) || second.EndedAt != ts(1796000120) ||
		len(second.Turns) != 1 || second.Turns[0].ModelProvider != "openai" ||
		second.Turns[0].ModelSlug != "gpt-5.2" || second.Turns[0].InputTokens != 50 ||
		second.Turns[0].OutputTokens != 10 || len(second.Actions) != 0 {
		t.Fatalf("second session wrong: %+v", second)
	}
	if third.StartedAt != ts(1796000300) || third.EndedAt != ts(1796000310) ||
		len(third.Turns) != 1 || third.Turns[0].TurnID != "session_rollup" ||
		third.Turns[0].ToolCallCount == nil || *third.Turns[0].ToolCallCount != 1 ||
		len(third.Actions) != 1 || third.Actions[0].ToolName != "Bash" {
		t.Fatalf("action-only session wrong: %+v", third)
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{"user-anon-1", "0.12345", "total_cost", "Completed main CLI"} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("unexpected analytics metadata leaked: %s", bad)
		}
	}
	validateV2(t, sessions)

	filtered, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: 1796000100 * 1000,
	})
	if err != nil || len(filtered) != 2 || filtered[0].ExternalSessionID != second.ExternalSessionID ||
		filtered[1].ExternalSessionID != third.ExternalSessionID {
		t.Fatalf("since filter wrong: %v %+v", err, filtered)
	}
}

func TestAnalyticsEnvOverrideAndSymlinkRefusal(t *testing.T) {
	t.Run("env override", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		custom := filepath.Join(t.TempDir(), "custom-analytics.jsonl")
		body := `{"event":"launched","time":1796000000,"user_id":"u1","properties":{}}` + "\n" +
			`{"event":"message_send","time":1796000001,"user_id":"u1","properties":{"main_model":"gpt-5.2","prompt_tokens":12,"completion_tokens":3}}` + "\n" +
			`{"event":"exit","time":1796000002,"user_id":"u1","properties":{}}`
		if err := os.WriteFile(custom, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AIDER_ANALYTICS_LOG", custom)
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
		if err != nil || len(sessions) != 1 || len(sessions[0].Turns) != 1 ||
			sessions[0].Turns[0].InputTokens != 12 || sessions[0].Turns[0].OutputTokens != 3 {
			t.Fatalf("env override scan: %v %+v", err, sessions)
		}
		validateV2(t, sessions)
	})

	t.Run("symlink refused", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("AIDER_ANALYTICS_LOG", "")
		real := filepath.Join(t.TempDir(), "real.jsonl")
		if err := os.WriteFile(real, []byte(`{"event":"message_send","time":1796000000,"properties":{"main_model":"gpt-5","prompt_tokens":1,"completion_tokens":1}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".aider"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(home, ".aider", "analytics.jsonl")
		if err := os.Symlink(real, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if (Adapter{}).Discover() {
			t.Fatal("symlinked analytics log must not report discovered")
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-aider-artifact") != 1 {
			t.Fatalf("symlinked log: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}
