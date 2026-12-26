package cursor

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "cursor:default", ToolSlug: "cursor",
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

func msTS(iso string) int64 {
	tm, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		panic(err)
	}
	return tm.UnixMilli()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestScanComposerMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Match the host OS layout via the registry's own expansion so the
	// test tracks production path resolution on every platform.
	dir := paths.ExpandFor("{appsup}/Cursor/User/globalStorage", paths.CurrentOS())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "state.vscdb")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	composer := `{"composerId":"c-1","createdAt":1796000000000,"lastUpdatedAt":1796000600000,"modelConfig":{"modelName":"claude-sonnet-4-5"},"fullConversationHeadersOnly":[{"type":1,"createdAt":"2026-12-01T10:00:00Z","bubbleId":"b1"},{"type":2,"createdAt":"2026-12-01T10:00:05Z","bubbleId":"b2"}]}`
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:c-1", composer); err != nil {
		t.Fatal(err)
	}
	// A pathological giant value must be skipped by the length filter.
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:giant", make([]byte, 13*1024*1024)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 composer (giant skipped), got %d", len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "c-1" || len(s.Turns) != 1 || s.Turns[0].TurnID != "b2" {
		t.Fatalf("composer parse wrong: %+v", s)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestBubbleToolForensicsAndLineage(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := paths.ExpandFor("{appsup}/Cursor/User/globalStorage", paths.CurrentOS())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "state.vscdb")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	put := func(key string, value any) {
		t.Helper()
		body := value
		if _, ok := value.(string); !ok {
			body = mustJSON(t, value)
		}
		if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, key, body); err != nil {
			t.Fatal(err)
		}
	}

	titleSecret := sec('A')
	prompt1Secret := sec('B')
	richTextSecret := sec('C')
	assistantSecret := sec('D')
	thinkingSecret := sec('E')
	rawArgSecret := sec('F')
	outputSecret := sec('G')
	editOldSecret := sec('H')
	editNewSecret := sec('I')
	diffSecret := sec('J')
	thinkBubbleSecret := sec('K')
	prompt2Secret := sec('L')
	childOutputSecret := sec('M')
	childPromptSecret := sec('N')
	childAnswerSecret := sec('O')

	rootCreated := msTS("2026-12-01T10:00:00Z")
	rootUpdated := msTS("2026-12-01T10:00:20Z")
	put("composerData:c-root", map[string]any{
		"composerId": "c-root", "name": "title " + titleSecret,
		"createdAt": rootCreated, "lastUpdatedAt": rootUpdated,
		"modelConfig": map[string]any{"modelName": "claude-sonnet-4-5"},
		"gitWorktree": map[string]any{"branchName": "feature/cursor"},
		"fullConversationHeadersOnly": []any{
			map[string]any{"bubbleId": "b-u1", "type": 1, "createdAt": "2026-12-01T10:00:00Z"},
			map[string]any{"bubbleId": "b-a1", "type": 2, "createdAt": "2026-12-01T10:00:05Z"},
			map[string]any{"bubbleId": "b-term", "type": 2, "createdAt": "2026-12-01T10:00:06Z"},
			map[string]any{"bubbleId": "b-edit", "type": 2, "createdAt": "2026-12-01T10:00:07Z"},
			map[string]any{"bubbleId": "b-think", "type": 2, "createdAt": "2026-12-01T10:00:08Z"},
			map[string]any{"bubbleId": "b-u2", "type": 1, "createdAt": "2026-12-01T10:00:09Z"},
			map[string]any{"bubbleId": "b-a2", "type": 2, "createdAt": "2026-12-01T10:00:10Z"},
		},
	})
	put("bubbleId:c-root:b-u1", map[string]any{
		"bubbleId": "b-u1", "type": 1, "text": "user prompt " + prompt1Secret,
		"richText": "rich " + richTextSecret, "createdAt": "2026-12-01T10:00:00Z",
	})
	put("bubbleId:c-root:b-a1", map[string]any{
		"bubbleId": "b-a1", "type": 2, "text": "assistant answer " + assistantSecret,
		"thinking":   map[string]any{"text": "thinking " + thinkingSecret},
		"modelInfo":  map[string]any{"modelName": "claude-sonnet-4-5"},
		"tokenCount": map[string]any{"inputTokens": 100, "outputTokens": 20},
		"createdAt":  "2026-12-01T10:00:05Z",
	})
	termStart := msTS("2026-12-01T10:00:06Z")
	put("bubbleId:c-root:b-term", map[string]any{
		"bubbleId": "b-term", "type": 2, "capabilityType": 15,
		"createdAt": "2026-12-01T10:00:06Z",
		"toolFormerData": map[string]any{
			"tool": 7, "toolCallId": "call-term-1", "name": "run_terminal_cmd",
			"status": "completed", "userDecision": "accepted",
			"rawArgs": mustJSON(t, map[string]any{"command": "rm -rf /tmp/cursor", "timeout": 5000, "content": rawArgSecret}),
			"params":  mustJSON(t, map[string]any{"cwd": "/tmp"}),
			"result":  mustJSON(t, map[string]any{"output": "tool output " + outputSecret, "exitCodeV2": 7}),
		},
		"timingInfo": map[string]any{"clientStartTime": termStart, "clientEndTime": termStart + 2500},
	})
	editStart := msTS("2026-12-01T10:00:07Z")
	put("bubbleId:c-root:b-edit", map[string]any{
		"bubbleId": "b-edit", "type": 2, "capabilityType": 15,
		"createdAt": "2026-12-01T10:00:07Z",
		"toolFormerData": map[string]any{
			"toolCallId": "call-edit-1", "name": "edit_file_v2", "status": "completed",
			"params": mustJSON(t, map[string]any{
				"relativeWorkspacePath": "src/a.go",
				"old_string":            "old " + editOldSecret,
				"new_string":            "new " + editNewSecret,
			}),
			"result": mustJSON(t, map[string]any{"diff": "diff " + diffSecret}),
		},
		"timingInfo": map[string]any{"clientStartTime": editStart, "clientEndTime": editStart + 1000},
	})
	put("bubbleId:c-root:b-think", map[string]any{
		"bubbleId": "b-think", "type": 2, "capabilityType": 30,
		"createdAt": "2026-12-01T10:00:08Z",
		"thinking":  map[string]any{"text": "thinking bubble " + thinkBubbleSecret},
	})
	put("bubbleId:c-root:b-u2", map[string]any{
		"bubbleId": "b-u2", "type": 1, "text": "second prompt " + prompt2Secret,
		"createdAt": "2026-12-01T10:00:09Z",
	})
	put("bubbleId:c-root:b-a2", map[string]any{
		"bubbleId": "b-a2", "type": 2, "text": "final answer",
		"modelInfo":  map[string]any{"modelName": "gpt-5.2"},
		"tokenCount": map[string]any{"inputTokens": 50, "outputTokens": 10},
		"createdAt":  "2026-12-01T10:00:10Z",
	})
	put("bubbleId:c-root:bad", `{bad`)

	put("composerData:c-child", map[string]any{
		"composerId": "c-child",
		"subagentInfo": map[string]any{
			"parentComposerId": "c-root",
		},
		"createdAt":     msTS("2026-12-01T10:00:12Z"),
		"lastUpdatedAt": msTS("2026-12-01T10:00:16Z"),
		"modelConfig":   map[string]any{"modelName": "claude-sonnet-4-5"},
		"fullConversationHeadersOnly": []any{
			map[string]any{"bubbleId": "b-cu", "type": 1, "createdAt": "2026-12-01T10:00:12Z"},
			map[string]any{"bubbleId": "b-ca", "type": 2, "createdAt": "2026-12-01T10:00:13Z"},
			map[string]any{"bubbleId": "b-ctool", "type": 2, "createdAt": "2026-12-01T10:00:14Z"},
		},
	})
	put("bubbleId:c-child:b-cu", map[string]any{
		"bubbleId": "b-cu", "type": 1, "text": "child prompt " + childPromptSecret,
		"createdAt": "2026-12-01T10:00:12Z",
	})
	put("bubbleId:c-child:b-ca", map[string]any{
		"bubbleId": "b-ca", "type": 2, "text": "child answer " + childAnswerSecret,
		"tokenCount": map[string]any{"inputTokens": 10, "outputTokens": 5},
		"createdAt":  "2026-12-01T10:00:13Z",
	})
	childStart := msTS("2026-12-01T10:00:14Z")
	put("bubbleId:c-child:b-ctool", map[string]any{
		"bubbleId": "b-ctool", "type": 2, "capabilityType": 15,
		"createdAt": "2026-12-01T10:00:14Z",
		"toolFormerData": map[string]any{
			"toolCallId": "call-child-read", "name": "read_file", "status": "completed",
			"params": mustJSON(t, map[string]any{"target_file": "/repo/child.txt"}),
			"result": mustJSON(t, map[string]any{"contents": "child output " + childOutputSecret}),
		},
		"timingInfo": map[string]any{"clientStartTime": childStart, "clientEndTime": childStart + 500},
	})
	db.Close()

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-cursor-bubble") != 1 {
		t.Fatalf("malformed bubble diagnostic wrong: %+v", diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report Cursor state database")
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	root, ok := byID["c-root"]
	if !ok || root.StartedAt != msToRFC3339(rootCreated) || root.EndedAt != msToRFC3339(rootUpdated) ||
		root.GitBranch != "feature/cursor" || root.ParentSessionID != "" || root.SubAgentID != "" {
		t.Fatalf("root session metadata wrong: %+v", root)
	}
	if len(root.Turns) != 2 {
		t.Fatalf("root turns=%d want 2: %+v", len(root.Turns), root.Turns)
	}
	if root.Turns[0].TurnID != "b-a1" || root.Turns[0].ModelProvider != "anthropic" ||
		root.Turns[0].ModelSlug != "claude-sonnet-4-5" || root.Turns[0].InputTokens != 100 ||
		root.Turns[0].OutputTokens != 20 || root.Turns[0].TS != "2026-12-01T10:00:05Z" ||
		root.Turns[1].TurnID != "b-a2" || root.Turns[1].ModelProvider != "openai" ||
		root.Turns[1].ModelSlug != "gpt-5.2" || root.Turns[1].InputTokens != 50 ||
		root.Turns[1].OutputTokens != 10 || root.Turns[1].TS != "2026-12-01T10:00:10Z" {
		t.Fatalf("root turns wrong: %+v", root.Turns)
	}
	if len(root.Actions) != 4 {
		t.Fatalf("root actions=%d want 4: %+v", len(root.Actions), root.Actions)
	}
	termCall, termResult, editCall, editResult := root.Actions[0], root.Actions[1], root.Actions[2], root.Actions[3]
	if termCall.ToolName != "run_terminal_cmd" || termCall.Kind != "bash" ||
		termCall.ToolClass != "destructive" || termCall.Input != "rm -rf /tmp/cursor" ||
		termCall.EventType != "command.exec" || termCall.ToolCallID != "call-term-1" ||
		termCall.TS != "2026-12-01T10:00:06Z" || termCall.SourceRef == nil ||
		termCall.SourceType != "artifact" || termCall.Confidence != "high" {
		t.Fatalf("term call wrong: %+v", termCall)
	}
	if termResult.EventType != "command.result" || termResult.ToolCallID != "call-term-1" ||
		termResult.ExitCode == nil || *termResult.ExitCode != 7 || termResult.DurationMS == nil ||
		*termResult.DurationMS != 2500 || termResult.Input != "" ||
		termResult.TS != msToRFC3339(termStart+2500) {
		t.Fatalf("term result wrong: %+v", termResult)
	}
	if editCall.ToolName != "edit_file_v2" || editCall.Kind != "edit" ||
		editCall.ToolClass != "write" || editCall.Input != "src/a.go" ||
		editCall.EventType != "file.write" || editCall.ToolCallID != "call-edit-1" {
		t.Fatalf("edit call wrong: %+v", editCall)
	}
	if editResult.EventType != "tool.result" || editResult.ToolCallID != "call-edit-1" ||
		editResult.ExitCode != nil || editResult.DurationMS == nil || *editResult.DurationMS != 1000 ||
		editResult.TS != msToRFC3339(editStart+1000) {
		t.Fatalf("edit result wrong: %+v", editResult)
	}
	if len(root.PromptSecrets) != 2 {
		t.Fatalf("root prompt secrets wrong: %+v", root.PromptSecrets)
	}

	child, ok := byID["c-child"]
	if !ok || child.ParentSessionID != sources.SessionID("cursor", "c-root") ||
		child.SubAgentID != "c-child" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Turns) != 1 || child.Turns[0].TurnID != "b-ca" ||
		child.Turns[0].InputTokens != 10 || child.Turns[0].OutputTokens != 5 {
		t.Fatalf("child turns wrong: %+v", child.Turns)
	}
	if len(child.Actions) != 2 || child.Actions[0].ToolName != "read_file" ||
		child.Actions[0].Kind != "read" || child.Actions[0].Input != "/repo/child.txt" ||
		child.Actions[0].SubAgentID != "c-child" ||
		child.Actions[1].EventType != "tool.result" ||
		child.Actions[1].SubAgentID != "c-child" ||
		child.Actions[1].DurationMS == nil || *child.Actions[1].DurationMS != 500 {
		t.Fatalf("child actions wrong: %+v", child.Actions)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		titleSecret, prompt1Secret, richTextSecret, assistantSecret, thinkingSecret,
		rawArgSecret, outputSecret, editOldSecret, editNewSecret, diffSecret,
		thinkBubbleSecret, prompt2Secret, childOutputSecret, childPromptSecret, childAnswerSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"title ", "user prompt", "rich ", "assistant answer", "thinking ",
		"tool output", "old ", "new ", "diff ", "second prompt", "final answer",
		"child prompt", "child answer", "child output",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{titleSecret, prompt1Secret, "c-root", "c-child"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content: %s", bad)
		}
	}
	validateV2(t, sessions)

	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: rootUpdated + 1000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestInlineConversationFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := paths.ExpandFor("{appsup}/Cursor/User/globalStorage", paths.CurrentOS())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "state.vscdb")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	secret := sec('P')
	composer := map[string]any{
		"composerId": "c-inline", "createdAt": msTS("2026-12-01T11:00:00Z"),
		"lastUpdatedAt": msTS("2026-12-01T11:00:05Z"),
		"modelConfig":   map[string]any{"modelName": "gpt-4o"},
		"conversation": []any{
			map[string]any{
				"bubbleId": "in-u", "type": 1, "text": "inline prompt " + secret,
				"createdAt": "2026-12-01T11:00:01Z",
			},
			map[string]any{
				"bubbleId": "in-a", "type": 2, "text": "inline answer",
				"tokenCount": map[string]any{"inputTokens": 30, "outputTokens": 7},
				"createdAt":  "2026-12-01T11:00:02Z",
			},
		},
	}
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:c-inline", mustJSON(t, composer)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("inline scan: %v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 1 || s.Turns[0].TurnID != "in-a" || s.Turns[0].InputTokens != 30 ||
		s.Turns[0].OutputTokens != 7 || len(s.PromptSecrets) != 1 {
		t.Fatalf("inline session wrong: %+v", s)
	}
	validateV2(t, sessions)
}

func TestCursorMissingSchemaAndSymlinkRefusal(t *testing.T) {
	t.Run("missing schema", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		dir := paths.ExpandFor("{appsup}/Cursor/User/globalStorage", paths.CurrentOS())
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(dir, "state.vscdb")
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE unrelated (id INTEGER)`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "missing-cursor-schema") != 1 {
			t.Fatalf("missing schema: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})

	t.Run("symlink refused", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		realDir := paths.ExpandFor("{appsup}/Cursor/User/globalStorage", paths.CurrentOS())
		into := t.TempDir()
		realDB := filepath.Join(into, "state.vscdb")
		db, err := sql.Open("sqlite", realDB)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:c-link",
			`{"composerId":"c-link","createdAt":1796000000000,"lastUpdatedAt":1796000001000}`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(realDir, "state.vscdb")
		if err := os.Symlink(realDB, linkPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if (Adapter{}).Discover() {
			t.Fatal("symlinked state database must not report discovered")
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-cursor-artifact") != 1 {
			t.Fatalf("symlinked db: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}
