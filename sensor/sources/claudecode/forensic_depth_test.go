package claudecode

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func claudeSec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func claudeSetupProject(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	dir := filepath.Join(home, ".claude", "projects", "-test-proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func claudeSetupConfigDir(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	config := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", config)
	root := filepath.Join(config, "projects")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return config, root
}

func claudeWriteRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func claudeWriteJSONL(t *testing.T, path string, lines []any) {
	t.Helper()
	var b strings.Builder
	for _, line := range lines {
		if raw, ok := line.(string); ok {
			b.WriteString(raw)
			b.WriteByte('\n')
			continue
		}
		data, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	claudeWriteRaw(t, path, []byte(b.String()))
}

func claudeWriteZstd(t *testing.T, path string, lines []any) {
	t.Helper()
	var b strings.Builder
	for _, line := range lines {
		data, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	claudeWriteRaw(t, path, enc.EncodeAll([]byte(b.String()), nil))
}

func claudeDiagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func claudeValidateV2(t *testing.T, sessions []contract.Session) {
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

func claudeIntPtr(v int) *int { return &v }

func TestClaudeConfigDirDiscoverySubagentsAndCompression(t *testing.T) {
	_, projectsRoot := claudeSetupConfigDir(t)
	proj := filepath.Join(projectsRoot, "projA")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	base := "2026-12-01T10:00:00Z"
	mainLines := []any{
		map[string]any{
			"type": "user", "sessionId": "s1", "timestamp": base, "gitBranch": "feature/x",
			"origin": map[string]any{"kind": "human"}, "promptSource": "typed",
			"message": map[string]any{"role": "user", "content": "main prompt"},
		},
		map[string]any{
			"type": "assistant", "sessionId": "s1", "uuid": "u1", "requestId": "req-main",
			"timestamp": "2026-12-01T10:00:05Z",
			"message": map[string]any{
				"id": "msg_main", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 900},
				"content": []any{
					map[string]any{"type": "text", "text": "assistant " + claudeSec('A')},
					map[string]any{"type": "tool_use", "id": "call-main", "name": "Bash", "input": map[string]any{"command": "echo main"}},
				},
			},
		},
		map[string]any{
			"type": "user", "isSidechain": true, "sessionId": "s1", "timestamp": "2026-12-01T10:00:09Z",
			"message": map[string]any{"role": "user", "content": "sidechain " + claudeSec('B')},
		},
		map[string]any{
			"type": "assistant", "isSidechain": true, "sessionId": "s1", "uuid": "u-side",
			"requestId": "req-side", "timestamp": "2026-12-01T10:00:10Z",
			"message": map[string]any{
				"id": "msg_side", "model": "claude-haiku-4-5",
				"usage": map[string]any{"input_tokens": 999, "output_tokens": 999},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "call-side", "name": "Bash", "input": map[string]any{"command": "echo sidechain"}},
				},
			},
		},
	}
	claudeWriteJSONL(t, filepath.Join(proj, "s1.jsonl"), mainLines)

	// Orphaned and superseded transcripts must be skipped.
	claudeWriteJSONL(t, filepath.Join(proj, "s1.orphaned-20260101.jsonl"), []any{
		map[string]any{
			"type": "assistant", "sessionId": "orphan", "uuid": "uo", "timestamp": base,
			"message": map[string]any{
				"id": "msg_orphan", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 444, "output_tokens": 4},
			},
		},
	})
	claudeWriteRaw(t, filepath.Join(proj, "s1.jsonl.superseded-20260101"), []byte("{\"ignored\":true}\n"))

	// Compressed main transcript.
	claudeWriteZstd(t, filepath.Join(proj, "s2.jsonl.zst"), []any{
		map[string]any{
			"type": "assistant", "sessionId": "s2", "uuid": "u2", "timestamp": base,
			"message": map[string]any{
				"id": "msg_s2", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 50, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "call-s2", "name": "Bash", "input": map[string]any{"command": "echo s2"}},
				},
			},
		},
	})

	sessionDir := filepath.Join(proj, "s1")
	subDir := filepath.Join(sessionDir, "subagents")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	claudeWriteJSONL(t, filepath.Join(subDir, "agent-childA.jsonl"), []any{
		map[string]any{
			"type": "user", "isSidechain": true, "sessionId": "s1", "agentId": "childA",
			"timestamp": base, "message": map[string]any{"role": "user", "content": "child prompt " + claudeSec('C')},
		},
		map[string]any{
			"type": "assistant", "isSidechain": true, "sessionId": "s1", "agentId": "childA",
			"uuid": "uc1", "requestId": "req-child", "timestamp": "2026-12-01T10:00:02Z",
			"message": map[string]any{
				"id": "msg_child", "model": "claude-haiku-4-5",
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "call-child", "name": "Bash", "input": map[string]any{"command": "echo child"}},
				},
			},
		},
	})
	claudeWriteRaw(t, filepath.Join(subDir, "agent-childA.meta.json"), []byte(`{"agentType":"Explore"}`))
	claudeWriteJSONL(t, filepath.Join(subDir, "journal.jsonl"), []any{map[string]any{"type": "summary"}})
	claudeWriteJSONL(t, filepath.Join(subDir, "metadata.json"), []any{map[string]any{"type": "summary"}})

	wfDir := filepath.Join(subDir, "workflows", "wf-1")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	claudeWriteZstd(t, filepath.Join(wfDir, "agent-childB.jsonl.zst"), []any{
		map[string]any{
			"type": "user", "isSidechain": true, "sessionId": "s1", "agentId": "childB",
			"timestamp": base, "message": map[string]any{"role": "user", "content": "nested child " + claudeSec('D')},
		},
		map[string]any{
			"type": "assistant", "isSidechain": true, "sessionId": "s1", "agentId": "childB",
			"uuid": "uc2", "requestId": "req-child-b", "timestamp": "2026-12-01T10:00:03Z",
			"message": map[string]any{
				"id": "msg_child_b", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 20, "output_tokens": 7},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "call-child-b", "name": "Read", "input": map[string]any{"file_path": "/repo/b.go"}},
				},
			},
		},
	})
	// Spilled-output and task-store siblings are not transcripts.
	claudeWriteJSONL(t, filepath.Join(sessionDir, "tool-results", "agent-skip.jsonl"), []any{
		map[string]any{"type": "assistant", "sessionId": "skip", "uuid": "us", "timestamp": base,
			"message": map[string]any{"id": "m", "usage": map[string]any{"input_tokens": 888, "output_tokens": 8}}},
	})
	claudeWriteJSONL(t, filepath.Join(sessionDir, "mcp-tasks", "agent-skip2.jsonl"), []any{
		map[string]any{"type": "assistant", "sessionId": "skip", "uuid": "us2", "timestamp": base,
			"message": map[string]any{"id": "m", "usage": map[string]any{"input_tokens": 777, "output_tokens": 7}}},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(sessions) != 4 {
		t.Fatalf("sessions=%d want 4: %+v", len(sessions), sessions)
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	mainS1, ok := byID["s1"]
	if !ok || mainS1.GitBranch != "feature/x" || len(mainS1.Turns) != 1 ||
		mainS1.Turns[0].InputTokens != 100 || mainS1.Turns[0].CacheReadTokens != 900 ||
		len(mainS1.Actions) != 1 || mainS1.Actions[0].ToolCallID != "call-main" ||
		len(mainS1.PromptSecrets) != 0 {
		t.Fatalf("main session wrong: %+v", mainS1)
	}
	if byID["s2"].Turns[0].InputTokens != 50 || len(byID["s2"].Actions) != 1 {
		t.Fatalf("compressed main wrong: %+v", byID["s2"])
	}
	childA, ok := byID["s1:childA"]
	if !ok {
		t.Fatalf("childA missing: %+v", byID)
	}
	if childA.ParentSessionID != sources.SessionID(slug, "s1") || childA.SubAgentID != "childA" ||
		len(childA.PromptSecrets) != 0 || len(childA.Turns) != 1 ||
		childA.Turns[0].InputTokens != 10 || childA.Turns[0].OutputTokens != 5 {
		t.Fatalf("childA lineage/turns wrong: %+v", childA)
	}
	if len(childA.Actions) != 1 || childA.Actions[0].SubAgentID != "childA" ||
		childA.Actions[0].ToolName != "Bash" || childA.Actions[0].Input != "echo child" {
		t.Fatalf("childA actions wrong: %+v", childA.Actions)
	}
	childB, ok := byID["s1:childB"]
	if !ok || childB.ParentSessionID != sources.SessionID(slug, "s1") || childB.SubAgentID != "childB" ||
		len(childB.PromptSecrets) != 0 || len(childB.Turns) != 1 || childB.Turns[0].InputTokens != 20 ||
		len(childB.Actions) != 1 || childB.Actions[0].Kind != "read" ||
		childB.Actions[0].Input != "/repo/b.go" || childB.Actions[0].SubAgentID != "childB" {
		t.Fatalf("compressed nested child wrong: %+v", childB)
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		claudeSec('A'), claudeSec('B'), claudeSec('C'), claudeSec('D'),
		"main prompt", "child prompt", "nested child", "sidechain", "echo sidechain",
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("excluded content leaked: %q", bad)
		}
	}
	if !(Adapter{}).Discover() {
		t.Fatal("CLAUDE_CONFIG_DIR root should be discovered")
	}
	claudeValidateV2(t, sessions)
	filtered, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), SinceMillis: 2_000_000_000_000})
	if err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestClaudePromptGatingAndRedaction(t *testing.T) {
	dir := claudeSetupProject(t)
	base := "2026-12-01T10:00:00Z"
	human := map[string]any{"kind": "human"}
	lines := []any{
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": base,
			"origin": human, "promptSource": "typed",
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "typed " + claudeSec('A')},
				map[string]any{"type": "image", "source": map[string]any{"data": claudeSec('B')}},
			}},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:01Z",
			"origin": human, "promptSource": "queued",
			"message": map[string]any{"role": "user", "content": "queued " + claudeSec('C')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:02Z",
			"origin": human, "promptSource": "typed",
			"message": map[string]any{
				"role": "user",
				"content": "<system-reminder>internal " + claudeSec('D') +
					"</system-reminder> actual " + claudeSec('E'),
			},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:03Z",
			"isMeta": true, "message": map[string]any{"role": "user", "content": "meta " + claudeSec('F')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:04Z",
			"sourceToolUseID": "toolu_x",
			"message":         map[string]any{"role": "user", "content": "envelope " + claudeSec('G')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:05Z",
			"isCompactSummary": true,
			"message":          map[string]any{"role": "user", "content": "compact " + claudeSec('H')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:06Z",
			"isVisibleInTranscriptOnly": true,
			"message":                   map[string]any{"role": "user", "content": "visible " + claudeSec('I')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:07Z",
			"toolUseResult": map[string]any{"stdout": "result " + claudeSec('J')},
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "callx", "content": "raw " + claudeSec('K')},
			}},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:08Z",
			"sourceToolAssistantUUID": "assistant-x",
			"message":                 map[string]any{"role": "user", "content": "assistantref " + claudeSec('L')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:09Z",
			"origin": map[string]any{"kind": "task-notification"}, "promptSource": "system",
			"message": map[string]any{"role": "user", "content": "<task-notification>" + claudeSec('M')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:10Z",
			"promptSource": "system",
			"message":      map[string]any{"role": "user", "content": "system " + claudeSec('N')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:11Z",
			"origin":  map[string]any{"kind": "agent"},
			"message": map[string]any{"role": "user", "content": "agent " + claudeSec('O')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:12Z",
			"origin": human, "promptSource": "typed",
			"message": map[string]any{"role": "user", "content": "<task-notification>prefix " + claudeSec('P')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:13Z",
			"origin": human, "promptSource": "typed",
			"message": map[string]any{"role": "user", "content": "[SYSTEM NOTIFICATION - NOT USER INPUT] " + claudeSec('Q')},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:14Z",
			"origin": human, "promptSource": "typed",
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "mixed " + claudeSec('R')},
				map[string]any{"type": "tool_result", "tool_use_id": "callx", "content": "foo"},
			}},
		},
		map[string]any{
			"type": "user", "isSidechain": true, "sessionId": "pg1", "timestamp": "2026-12-01T10:00:15Z",
			"message": map[string]any{"role": "user", "content": "sidechain " + claudeSec('S')},
		},
		map[string]any{
			"type": "assistant", "sessionId": "pg1", "uuid": "a1", "requestId": "req-pg",
			"timestamp": "2026-12-01T10:00:16Z",
			"message": map[string]any{
				"id": "msg_pg", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "text", "text": "assistant text " + claudeSec('T')},
					map[string]any{"type": "thinking", "thinking": "thinking " + claudeSec('U')},
					map[string]any{
						"type": "tool_use", "id": "call1", "name": "Bash",
						"input": map[string]any{"command": "echo " + claudeSec('V'), "content": "arguments " + claudeSec('W')},
					},
				},
			},
		},
		map[string]any{
			"type": "user", "sessionId": "pg1", "timestamp": "2026-12-01T10:00:17Z",
			"toolUseResult": map[string]any{"stdout": "stdout " + claudeSec('Y')},
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "call1", "content": "output " + claudeSec('X')},
			}},
		},
	}
	claudeWriteJSONL(t, filepath.Join(dir, "pg1.jsonl"), lines)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	s := sessions[0]
	if len(s.PromptSecrets) != 3 {
		t.Fatalf("prompt hits=%d want 3: %+v", len(s.PromptSecrets), s.PromptSecrets)
	}
	wantHits := map[string]bool{
		"ghp_AA…AAAA": false,
		"ghp_CC…CCCC": false,
		"ghp_EE…EEEE": false,
	}
	for _, hit := range s.PromptSecrets {
		if hit.Pattern != "github_pat" {
			t.Fatalf("unexpected hit pattern: %+v", hit)
		}
		if _, ok := wantHits[hit.Redacted]; ok {
			wantHits[hit.Redacted] = true
		}
	}
	for redacted, found := range wantHits {
		if !found {
			t.Fatalf("missing expected prompt hit %q: %+v", redacted, s.PromptSecrets)
		}
	}
	blob, _ := json.Marshal(sessions)
	diagBlob, _ := json.Marshal(diag.List())
	for ch := byte('A'); ch <= 'Y'; ch++ {
		secret := claudeSec(ch)
		if strings.Contains(string(blob), secret) || strings.Contains(string(diagBlob), secret) {
			t.Fatalf("raw secret leaked: %c", ch)
		}
	}
	for _, marker := range []string{
		"typed ", "queued ", "internal ", "actual ", "meta ", "envelope ", "compact ",
		"visible ", "result ", "raw ", "assistantref ", "system ", "agent ", "prefix ",
		"mixed ", "sidechain ", "assistant text ", "thinking ", "arguments ", "stdout ",
		"output ",
	} {
		if strings.Contains(string(blob), marker) {
			t.Fatalf("excluded prompt/content marker leaked: %q", marker)
		}
	}
	if len(s.Actions) != 2 {
		t.Fatalf("actions=%d want call+result: %+v", len(s.Actions), s.Actions)
	}
	result := s.Actions[1]
	if result.EventType != "command.result" || result.ExitCode == nil || *result.ExitCode != 0 {
		t.Fatalf("paired result wrong: %+v", result)
	}
	if strings.Contains(result.Input, claudeSec('V')) || result.Input != "" {
		t.Fatalf("result emitted input: %+v", result)
	}
	claudeValidateV2(t, sessions)
}

func TestClaudeToolInputsAndResultOutcomes(t *testing.T) {
	dir := claudeSetupProject(t)
	secretContent := "RAW_FILE_CONTENT_SHOULD_NOT_EMIT " + claudeSec('Q')
	outMarker := "RAW_STDOUT_MARKER_SHOULD_NOT_EMIT"
	callTS := "2026-12-01T10:00:10Z"
	resultTS := "2026-12-01T10:00:17Z"

	type callCase struct {
		id       string
		name     string
		args     map[string]any
		wantTool string
		wantKind string
		wantType string
		wantIn   string
		wantHost string
		wantPath string
		wantExit *int
		wantDur  *int64
	}
	cases := []callCase{
		{id: "b1", name: "Bash", args: map[string]any{"command": "echo hi", "description": "d", "content": secretContent}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "echo hi", wantExit: claudeIntPtr(0), wantDur: claudeInt64Ptr(7000)},
		{id: "b2", name: "Bash", args: map[string]any{"command": "false"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "false", wantExit: claudeIntPtr(7), wantDur: claudeInt64Ptr(1500)},
		{id: "b3", name: "Bash", args: map[string]any{"command": "boom"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "boom", wantExit: claudeIntPtr(1), wantDur: claudeInt64Ptr(7000)},
		{id: "b4", name: "Bash", args: map[string]any{"command": "sleep 60", "run_in_background": true}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "sleep 60", wantDur: claudeInt64Ptr(7000)},
		{id: "b5", name: "Bash", args: map[string]any{"command": "tail -f x"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "tail -f x", wantDur: claudeInt64Ptr(250)},
		{id: "b6", name: "Bash", args: map[string]any{"command": "sleep 99"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "sleep 99", wantDur: claudeInt64Ptr(7000)},
		{id: "b7", name: "Bash", args: map[string]any{"command": "exit"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "exit", wantExit: claudeIntPtr(42), wantDur: claudeInt64Ptr(7000)},
		{id: "b8", name: "Bash", args: map[string]any{"command": "deniedcmd"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "deniedcmd", wantExit: claudeIntPtr(1), wantDur: claudeInt64Ptr(7000)},
		{id: "r1", name: "Read", args: map[string]any{"file_path": "/repo/a.go", "content": secretContent}, wantTool: "Read", wantKind: "read", wantType: "file.read", wantIn: "/repo/a.go", wantPath: "/repo/a.go", wantExit: claudeIntPtr(1), wantDur: claudeInt64Ptr(5000)},
		{id: "w1", name: "Write", args: map[string]any{"file_path": "/repo/out.txt", "content": secretContent}, wantTool: "Write", wantKind: "write", wantType: "file.write", wantIn: "/repo/out.txt", wantPath: "/repo/out.txt", wantDur: claudeInt64Ptr(1000)},
		{id: "e1", name: "Edit", args: map[string]any{"file_path": "/repo/e.go", "old_string": secretContent, "new_string": "new " + secretContent}, wantTool: "Edit", wantKind: "edit", wantType: "file.write", wantIn: "/repo/e.go", wantPath: "/repo/e.go", wantDur: claudeInt64Ptr(7000)},
		{id: "me1", name: "MultiEdit", args: map[string]any{"file_path": "/repo/me.go", "edits": []any{map[string]any{"old_string": secretContent, "new_string": "x"}}}, wantTool: "MultiEdit", wantKind: "edit", wantType: "file.write", wantIn: "/repo/me.go", wantPath: "/repo/me.go", wantDur: claudeInt64Ptr(7000)},
		{id: "n1", name: "NotebookEdit", args: map[string]any{"notebook_path": "/repo/n.ipynb", "new_source": secretContent}, wantTool: "NotebookEdit", wantKind: "edit", wantType: "file.write", wantIn: "/repo/n.ipynb", wantPath: "/repo/n.ipynb", wantExit: claudeIntPtr(1), wantDur: claudeInt64Ptr(7000)},
		{id: "g1", name: "Glob", args: map[string]any{"pattern": "**/*.go", "path": "/repo"}, wantTool: "Glob", wantKind: "search", wantType: "tool.call", wantIn: "**/*.go", wantDur: claudeInt64Ptr(7000)},
		{id: "gr1", name: "Grep", args: map[string]any{"pattern": "needle", "path": "/repo"}, wantTool: "Grep", wantKind: "search", wantType: "tool.call", wantIn: "needle", wantDur: claudeInt64Ptr(7000)},
		{id: "wf1", name: "WebFetch", args: map[string]any{"url": "https://example.com/a?x=1", "prompt": "summarize " + secretContent}, wantTool: "WebFetch", wantKind: "fetch", wantType: "network.indicator", wantIn: "https://example.com/a?x=1", wantHost: "example.com", wantExit: claudeIntPtr(1), wantDur: claudeInt64Ptr(1200)},
		{id: "ws1", name: "WebSearch", args: map[string]any{"query": "weather today"}, wantTool: "WebSearch", wantKind: "search", wantType: "tool.call", wantIn: "weather today", wantDur: claudeInt64Ptr(7000)},
		{id: "t1", name: "Task", args: map[string]any{"description": "Explore repo", "subagent_type": "Explore", "prompt": "sub " + secretContent}, wantTool: "Task", wantKind: "agent", wantType: "tool.call", wantIn: "Explore repo", wantDur: claudeInt64Ptr(1234)},
		{id: "aq1", name: "AskUserQuestion", args: map[string]any{"questions": []any{map[string]any{"question": "Pick one", "options": []any{map[string]any{"label": secretContent}}}}}, wantTool: "AskUserQuestion", wantKind: "other", wantType: "tool.call", wantIn: "Pick one", wantDur: claudeInt64Ptr(7000)},
		{id: "sk1", name: "Skill", args: map[string]any{"skill": "my-skill", "args": secretContent}, wantTool: "Skill", wantKind: "other", wantType: "tool.call", wantIn: "my-skill", wantDur: claudeInt64Ptr(7000)},
		{id: "mcp1", name: "mcp__svc__tool", args: map[string]any{"server": "svc", "tool": "run", "path": "/repo/z", "content": secretContent, "arguments": secretContent}, wantTool: "mcp__svc__tool", wantKind: "mcp", wantType: "tool.call", wantIn: "svc", wantDur: claudeInt64Ptr(75)},
		{id: "claude-code:call:0", name: "Bash", args: map[string]any{"command": "pwd"}, wantTool: "Bash", wantKind: "bash", wantType: "command.exec", wantIn: "pwd", wantExit: claudeIntPtr(3), wantDur: claudeInt64Ptr(7000)},
	}

	content := make([]any, 0, len(cases))
	resultBlocks := make([]any, 0, len(cases))
	envelopes := make([]any, 0, len(cases))
	for i, tc := range cases {
		callID := tc.id
		if i == len(cases)-1 {
			callID = "" // ID-less call receives the synthetic ID above.
		}
		content = append(content, map[string]any{
			"type": "tool_use", "id": callID, "name": tc.name, "input": tc.args,
		})
		block := map[string]any{"type": "tool_result", "tool_use_id": tc.id, "content": "ok"}
		var env map[string]any
		switch tc.id {
		case "b1":
			env = map[string]any{"stdout": outMarker}
		case "b2":
			env = map[string]any{"exit_code": 7, "durationMs": 1500, "stdout": outMarker}
		case "b3":
			block["content"] = "boom"
			block["is_error"] = true
			env = map[string]any{"stderr": "boom " + outMarker}
		case "b4":
			block["content"] = "Command running in background"
			env = map[string]any{"backgroundTaskId": "bg1"}
		case "b5":
			block["content"] = "interrupted by user"
			env = map[string]any{"interrupted": true, "durationMs": 250}
		case "b6":
			block["content"] = "Command timed out after 30s"
			env = map[string]any{}
		case "b7":
			block["content"] = "Exit code: 42\n" + outMarker
			env = map[string]any{}
		case "b8":
			block["content"] = "permission denied"
			block["is_error"] = true
			env = map[string]any{"status": "denied"}
		case "r1":
			block["content"] = "read failed"
			block["is_error"] = true
			env = map[string]any{"totalDurationMs": 5000, "error": outMarker}
		case "w1":
			env = map[string]any{"durationMs": 1000}
		case "e1", "me1", "g1", "gr1", "ws1", "aq1", "sk1":
			env = map[string]any{}
		case "n1":
			block["content"] = "notebook error"
			block["is_error"] = true
			env = map[string]any{}
		case "wf1":
			block["content"] = "fetch failed"
			block["is_error"] = true
			env = map[string]any{"status": "failed", "durationMs": 1200}
		case "t1":
			env = map[string]any{"totalDurationMs": 1234, "agentId": "agent-1"}
		case "mcp1":
			env = map[string]any{"durationMs": 75}
		case "claude-code:call:0":
			block["content"] = "Exit code: 3\n" + outMarker
			env = map[string]any{}
		}
		resultBlocks = append(resultBlocks, block)
		envelopes = append(envelopes, env)
	}
	lines := []any{
		map[string]any{
			"type": "user", "sessionId": "tools1", "timestamp": "2026-12-01T10:00:00Z",
			"message": map[string]any{"role": "user", "content": "run all tools"},
		},
		map[string]any{
			"type": "assistant", "sessionId": "tools1", "uuid": "ut1", "requestId": "req-tools",
			"timestamp": callTS,
			"message": map[string]any{
				"id": "msg_tools", "model": "claude-sonnet-4-5",
				"usage":   map[string]any{"input_tokens": 10, "output_tokens": 20},
				"content": content,
			},
		},
		map[string]any{
			"type": "user", "sessionId": "tools1", "timestamp": resultTS,
			"toolUseResult": envelopes,
			"message":       map[string]any{"role": "user", "content": resultBlocks},
		},
	}
	claudeWriteJSONL(t, filepath.Join(dir, "tools1.jsonl"), lines)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	s := sessions[0]
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	if len(s.Turns) != 1 || s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 20 ||
		s.Turns[0].ToolCallCount == nil || *s.Turns[0].ToolCallCount != len(cases) {
		t.Fatalf("turn wrong: %+v", s.Turns)
	}
	if len(s.Actions) != len(cases)*2 {
		t.Fatalf("actions=%d want %d: %+v", len(s.Actions), len(cases)*2, s.Actions)
	}
	byCall := map[string][]contract.ActionEvent{}
	for _, a := range s.Actions {
		byCall[a.ToolCallID] = append(byCall[a.ToolCallID], a)
	}
	for _, tc := range cases {
		actions := byCall[tc.id]
		if len(actions) != 2 {
			t.Fatalf("%s: actions=%d want 2: %+v", tc.id, len(actions), actions)
		}
		call, result := actions[0], actions[1]
		wantTargetPath := ""
		if tc.wantPath != "" {
			wantTargetPath = sources.TargetPath(tc.wantPath)
		}
		if call.EventType != tc.wantType || call.ToolName != tc.wantTool || call.Kind != tc.wantKind ||
			call.Input != tc.wantIn || call.TargetHost != tc.wantHost || call.TargetPath != wantTargetPath ||
			call.ToolClass == "" || call.ToolCallID != tc.id {
			t.Fatalf("%s: call wrong: %+v (want tool=%s kind=%s type=%s input=%q host=%q path=%q)",
				tc.id, call, tc.wantTool, tc.wantKind, tc.wantType, tc.wantIn, tc.wantHost, wantTargetPath)
		}
		wantResultType := "tool.result"
		if tc.wantKind == "bash" {
			wantResultType = "command.result"
		}
		if result.EventType != wantResultType || result.ToolName != tc.wantTool ||
			result.Kind != tc.wantKind || result.ToolCallID != tc.id || result.Input != "" ||
			result.TargetHost != "" || result.TargetPath != "" || result.TS != resultTS {
			t.Fatalf("%s: result wrong: %+v", tc.id, result)
		}
		if tc.wantExit == nil {
			if result.ExitCode != nil {
				t.Fatalf("%s: exit=%d want nil", tc.id, *result.ExitCode)
			}
		} else if result.ExitCode == nil || *result.ExitCode != *tc.wantExit {
			t.Fatalf("%s: exit=%v want %d", tc.id, result.ExitCode, *tc.wantExit)
		}
		if tc.wantDur == nil {
			if result.DurationMS != nil {
				t.Fatalf("%s: duration=%d want nil", tc.id, *result.DurationMS)
			}
		} else if result.DurationMS == nil || *result.DurationMS != *tc.wantDur {
			t.Fatalf("%s: duration=%v want %d", tc.id, result.DurationMS, *tc.wantDur)
		}
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		secretContent, outMarker, "RAW_FILE_CONTENT", "summarize ", "sub ",
		"should-not-emit", "new " + secretContent,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("excluded content leaked: %q", bad)
		}
	}
	if strings.Contains(string(blob), claudeSec('Q')) {
		t.Fatal("raw secret leaked from tool arguments/content")
	}
	claudeValidateV2(t, sessions)
}

func claudeInt64Ptr(v int64) *int64 { return &v }

func TestClaudeRollupSingleResultMapDiagnosticsAndSymlinks(t *testing.T) {
	dir := claudeSetupProject(t)
	base := "2026-12-01T10:00:00Z"
	claudeWriteJSONL(t, filepath.Join(dir, "rollup.jsonl"), []any{
		map[string]any{
			"type": "user", "sessionId": "rollup", "timestamp": base, "gitBranch": "main",
			"message": map[string]any{"role": "user", "content": "rollup prompt"},
		},
		map[string]any{
			"type": "assistant", "sessionId": "rollup", "uuid": "ur1", "timestamp": "2026-12-01T10:00:05Z",
			"message": map[string]any{
				"id": "msg_rollup", "model": "claude-sonnet-4-5",
				"content": []any{
					map[string]any{"type": "tool_use", "id": "rc1", "name": "Bash", "input": map[string]any{"command": "false"}},
				},
			},
		},
		map[string]any{
			"type": "user", "sessionId": "rollup", "timestamp": "2026-12-01T10:00:07Z",
			"toolUseResult": map[string]any{"exitCode": 5, "durationMs": 100},
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "rc1", "content": "failed"},
			}},
		},
	})

	claudeWriteRaw(t, filepath.Join(dir, "bad.jsonl"), []byte(strings.Join([]string{
		`not json at all`,
		`{"type":"assistant","sessionId":"bad","uuid":"ub","timestamp":"` + base + `","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1},"content":[]}}`,
		`{"broken":`,
	}, "\n")+"\n"))
	claudeWriteRaw(t, filepath.Join(dir, "corrupt.jsonl.zst"), []byte("not zstd"))

	linkOK := true
	realTranscript := filepath.Join(t.TempDir(), "real.jsonl")
	claudeWriteJSONL(t, realTranscript, []any{
		map[string]any{
			"type": "assistant", "sessionId": "linked", "uuid": "ul", "timestamp": base,
			"message": map[string]any{
				"id": "ml", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 777, "output_tokens": 7},
			},
		},
	})
	if err := os.Symlink(realTranscript, filepath.Join(dir, "linked.jsonl")); err != nil {
		t.Logf("symlink unavailable: %v", err)
		linkOK = false
	}
	subLinkOK := true
	realChild := filepath.Join(t.TempDir(), "agent-linked.jsonl")
	claudeWriteJSONL(t, realChild, []any{
		map[string]any{
			"type": "assistant", "isSidechain": true, "sessionId": "rollup", "timestamp": base,
			"message": map[string]any{
				"id": "mc", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 666, "output_tokens": 6},
			},
		},
	})
	linkSubDir := filepath.Join(dir, "rollup", "subagents")
	if err := os.MkdirAll(linkSubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realChild, filepath.Join(linkSubDir, "agent-linked.jsonl")); err != nil {
		t.Logf("subagent symlink unavailable: %v", err)
		subLinkOK = false
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	wantSessions := 2
	if len(sessions) != wantSessions {
		t.Fatalf("sessions=%d want %d: %+v", len(sessions), wantSessions, sessions)
	}
	if claudeDiagCount(diag, "malformed-jsonl-line") != 2 {
		t.Fatalf("malformed diagnostic wrong: %+v", diag.List())
	}
	if claudeDiagCount(diag, "zstd-decode-failed") != 1 {
		t.Fatalf("zstd diagnostic wrong: %+v", diag.List())
	}
	wantUnsafe := 0
	if linkOK {
		wantUnsafe++
	}
	if subLinkOK {
		wantUnsafe++
	}
	if claudeDiagCount(diag, "unsafe-claude-artifact") != wantUnsafe {
		t.Fatalf("unsafe diagnostic=%d want %d: %+v", claudeDiagCount(diag, "unsafe-claude-artifact"), wantUnsafe, diag.List())
	}
	var rollup contract.Session
	for _, s := range sessions {
		if s.ExternalSessionID == "rollup" {
			rollup = s
		}
		if s.ExternalSessionID == "linked" || strings.Contains(s.ExternalSessionID, "linked") {
			t.Fatalf("symlinked transcript emitted session: %+v", s)
		}
		if len(s.Turns) == 1 && s.Turns[0].InputTokens == 777 {
			t.Fatalf("symlinked content parsed: %+v", s)
		}
	}
	if rollup.ExternalSessionID != "rollup" || rollup.GitBranch != "main" ||
		len(rollup.Turns) != 1 || rollup.Turns[0].TurnID != "session_rollup" ||
		rollup.Turns[0].InputTokens != 0 || rollup.Turns[0].OutputTokens != 0 ||
		rollup.Turns[0].ToolCallCount == nil || *rollup.Turns[0].ToolCallCount != 1 ||
		rollup.Turns[0].TS != "2026-12-01T10:00:07Z" {
		t.Fatalf("rollup wrong: %+v", rollup)
	}
	if len(rollup.Actions) != 2 {
		t.Fatalf("rollup actions=%d want 2: %+v", len(rollup.Actions), rollup.Actions)
	}
	result := rollup.Actions[1]
	if result.EventType != "command.result" || result.ExitCode == nil || *result.ExitCode != 5 ||
		result.DurationMS == nil || *result.DurationMS != 100 {
		t.Fatalf("single-map result wrong: %+v", result)
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{"rollup prompt", "RAW", "linked.jsonl", "real.jsonl", "corrupt.jsonl"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content/path: %s", diagBlob)
		}
	}
	claudeValidateV2(t, sessions)

	// Symlinked root is refused and not discovered.
	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	t.Setenv("USERPROFILE", home2)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	rootLink := filepath.Join(home2, ".claude", "projects")
	if err := os.MkdirAll(filepath.Dir(rootLink), 0o755); err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(t.TempDir(), "real-root")
	if err := os.MkdirAll(filepath.Join(realRoot, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	claudeWriteJSONL(t, filepath.Join(realRoot, "p", "x.jsonl"), []any{
		map[string]any{
			"type": "assistant", "sessionId": "x", "uuid": "ux", "timestamp": base,
			"message": map[string]any{"id": "mx", "usage": map[string]any{"input_tokens": 3, "output_tokens": 3}},
		},
	})
	if err := os.Symlink(realRoot, rootLink); err != nil {
		t.Logf("symlinked root unavailable: %v", err)
		return
	}
	if (Adapter{}).Discover() {
		t.Fatal("symlinked root must not report discovered")
	}
	diag2 := sources.NewDiagnostics()
	sessions2, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag2})
	if err != nil || len(sessions2) != 0 || claudeDiagCount(diag2, "unsafe-claude-artifact") < 1 {
		t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions2), diag2.List())
	}
}

func TestClaudeStreamingNativeUnionAndFullestAnon(t *testing.T) {
	dir := claudeSetupProject(t)
	base := "2026-12-01T10:00:00Z"
	claudeWriteJSONL(t, filepath.Join(dir, "stream.jsonl"), []any{
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s1", "requestId": "req-a",
			"timestamp": base,
			"message": map[string]any{
				"id": "msg_a1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 20, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "tool_use", "name": "Bash", "input": map[string]any{"command": "ls"}},
					map[string]any{"type": "tool_use", "name": "Read", "input": map[string]any{"file_path": "/tmp/x"}},
				},
			},
		},
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s2", "requestId": "req-a",
			"timestamp": base,
			"message": map[string]any{
				"id": "msg_a1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 20, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "tool_use", "name": "Bash", "input": map[string]any{"command": "ls"}},
				},
			},
		},
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s3", "requestId": "req-b",
			"timestamp": "2026-12-01T10:00:05Z",
			"message": map[string]any{
				"id": "msg_b1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 30, "output_tokens": 7},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "c1", "name": "Bash", "input": map[string]any{"command": "ls"}},
				},
			},
		},
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s4", "requestId": "req-b",
			"timestamp": "2026-12-01T10:00:05Z",
			"message": map[string]any{
				"id": "msg_b1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 30, "output_tokens": 7},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "c1", "name": "Bash", "input": map[string]any{"command": "ls -la"}},
					map[string]any{"type": "tool_use", "id": "c2", "name": "Read", "input": map[string]any{"file_path": "/tmp/y"}},
				},
			},
		},
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s5", "requestId": "req-c",
			"timestamp": "2026-12-01T10:00:06Z",
			"message": map[string]any{
				"id": "msg_c1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 40, "output_tokens": 8},
				"content": []any{
					map[string]any{"type": "tool_use", "name": "Bash", "input": map[string]any{"command": "pwd"}},
				},
			},
		},
		map[string]any{
			"type": "assistant", "sessionId": "stream", "uuid": "s6", "requestId": "req-c",
			"timestamp": "2026-12-01T10:00:06Z",
			"message": map[string]any{
				"id": "msg_c1", "model": "claude-sonnet-4-5",
				"usage": map[string]any{"input_tokens": 40, "output_tokens": 8},
				"content": []any{
					map[string]any{"type": "tool_use", "id": "c3", "name": "Bash", "input": map[string]any{"command": "pwd"}},
				},
			},
		},
	})
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 3 || *s.Turns[0].ToolCallCount != 2 || *s.Turns[1].ToolCallCount != 2 ||
		*s.Turns[2].ToolCallCount != 1 ||
		s.Turns[0].InputTokens != 20 || s.Turns[1].InputTokens != 30 || s.Turns[2].InputTokens != 40 {
		t.Fatalf("turns wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 5 {
		t.Fatalf("actions=%d want 5: %+v", len(s.Actions), s.Actions)
	}
	if s.Actions[0].ToolName != "Bash" || s.Actions[0].Input != "ls" ||
		s.Actions[1].ToolName != "Read" || s.Actions[1].Input != "/tmp/x" ||
		s.Actions[2].ToolCallID != "c1" || s.Actions[2].Input != "ls -la" ||
		s.Actions[3].ToolCallID != "c2" || s.Actions[3].Input != "/tmp/y" ||
		s.Actions[4].ToolCallID != "c3" || s.Actions[4].Input != "pwd" {
		t.Fatalf("streaming union/fullest calls wrong: %+v", s.Actions)
	}
	claudeValidateV2(t, sessions)
}

func TestClaudeParseLimits(t *testing.T) {
	dir := claudeSetupProject(t)

	// 51 assistant lines x 100 calls = 5100 call actions, capped at 5000.
	var actionLines []any
	for i := 0; i < 51; i++ {
		content := make([]any, 0, 100)
		for j := 0; j < 100; j++ {
			content = append(content, map[string]any{
				"type": "tool_use", "id": fmt.Sprintf("a_%d_%d", i, j),
				"name": "Bash", "input": map[string]any{"command": "true"},
			})
		}
		actionLines = append(actionLines, map[string]any{
			"type": "assistant", "sessionId": "limits", "uuid": fmt.Sprintf("u-%d", i),
			"requestId": fmt.Sprintf("req-%d", i), "timestamp": time.Date(2026, 12, 1, 10, 0, i, 0, time.UTC).Format(time.RFC3339),
			"message": map[string]any{
				"id": fmt.Sprintf("m-%d", i), "model": "claude-sonnet-4-5",
				"usage":   map[string]any{"input_tokens": 1, "output_tokens": 1},
				"content": content,
			},
		})
	}
	claudeWriteJSONL(t, filepath.Join(dir, "limits.jsonl"), actionLines)

	// Exceed the line parser limit; the final record must not be reached.
	var lineLimitLines []string
	for i := 0; i < maxTranscriptLines+1; i++ {
		lineLimitLines = append(lineLimitLines, `{"type":"summary"}`)
	}
	claudeWriteRaw(t, filepath.Join(dir, "line-limit.jsonl"), []byte(strings.Join(lineLimitLines, "\n")+"\n"))

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(sessions[0].Actions) != maxActions {
		t.Fatalf("actions=%d want cap %d", len(sessions[0].Actions), maxActions)
	}
	if claudeDiagCount(diag, "parse-limit-reached") < 2 {
		t.Fatalf("expected action and line parse limits: %+v", diag.List())
	}
	claudeValidateV2(t, sessions)
}
