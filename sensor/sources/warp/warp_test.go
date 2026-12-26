package warp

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
		AgentID: "warp:default", ToolSlug: "warp",
	}
}

func sec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func setupFirstWarpDB(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	b := paths.Find("warp.sqlite")
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("warp.sqlite bundle missing")
	}
	dbPath := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	return dbPath, home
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

func TestAgentConversations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Use the registry's own expansion so the fixture lands where the
	// adapter probes on every OS (Warp win32 candidate is localappdata).
	dbPath := paths.ExpandFor("{localappdata}/warp/warp.sqlite", paths.CurrentOS())
	if paths.CurrentOS() == paths.Darwin {
		dbPath = paths.ExpandFor("{appsup}/dev.warp.Warp-Stable/warp.sqlite", paths.CurrentOS())
	}
	if paths.CurrentOS() == paths.Linux {
		dbPath = filepath.Join(home, ".config", "warp", "warp.sqlite")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE agent_conversations (
		id TEXT, conversation_id TEXT, active_task_id TEXT,
		conversation_data TEXT, last_modified_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	blob := `{"messages":[
		{"role":"user","ts":"2026-12-01T10:00:00Z","content":"hi"},
		{"role":"assistant","ts":"2026-12-01T10:00:05Z","model":"claude-sonnet-4-5","content":"hello"},
		{"role":"assistant","ts":"2026-12-01T10:01:00Z","model":"claude-sonnet-4-5","content":"done"}
	]}`
	if _, err := db.Exec(`INSERT INTO agent_conversations VALUES ('1','convo-1','task-1',?,'2026-12-01T10:01:00Z')`, blob); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "convo-1" || len(s.Turns) != 2 {
		t.Fatalf("assistant turns wrong: %+v", s)
	}
	if s.Turns[0].ModelProvider != "warp" || s.StartedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("metadata wrong: %+v", s)
	}
	validateV2(t, sessions)
}

func TestWarpDesktopStoreForensics(t *testing.T) {
	dbPath, _ := setupFirstWarpDB(t)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE agent_conversations (
			id INTEGER PRIMARY KEY, conversation_id TEXT, conversation_data TEXT,
			last_modified_at TEXT, summary TEXT)`,
		`CREATE TABLE ai_queries (
			id INTEGER PRIMARY KEY, exchange_id TEXT, conversation_id TEXT,
			start_ts TEXT, input TEXT, working_directory TEXT, output_status TEXT,
			model_id TEXT, planning_model_id TEXT, coding_model_id TEXT)`,
		`CREATE TABLE blocks (
			id INTEGER PRIMARY KEY, block_id TEXT, stylized_command BLOB,
			stylized_output BLOB, pwd TEXT, git_branch_name TEXT, exit_code INTEGER,
			did_execute BOOLEAN, completed_ts TEXT, start_ts TEXT, ai_metadata TEXT,
			agent_view_visibility TEXT, is_background BOOLEAN)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixMilli()
	promptSecret := sec('A')
	initialSecret := sec('B')
	contextSecret := sec('C')
	attachmentSecret := sec('D')
	serverTokenSecret := sec('E')
	outputSecret := sec('F')
	titleSecret := sec('G')
	childPromptSecret := sec('H')
	childInitialSecret := sec('I')
	orphanPromptSecret := sec('J')
	blockOutputSecret := sec('K')

	rootData := `{"server_conversation_token":"tok ` + serverTokenSecret + `",
		"conversation_usage_metadata":{
			"was_summarized":false,"context_window_usage":0.166,"credits_spent":12.5,
			"token_usage":[{"model_id":"claude-4-5-opus","warp_tokens":11300,"byok_tokens":0,"custom_endpoint_tokens":0,"warp_token_usage_by_category":{"input":10000,"output":1300}}],
			"tool_usage_metadata":{"run_command_stats":{"count":2,"commands_executed":2},"apply_file_diff_stats":{"count":1,"lines_added":5,"lines_removed":2}}
		}}`
	rootSummary := `{"title":"root title ` + titleSecret + `","initial_query":"initial query ` + initialSecret + `","initial_working_directory":"/repo","is_restorable":true}`
	if _, err := db.Exec(`INSERT INTO agent_conversations VALUES (1,?,?,?,?)`,
		"conv-root", rootData, "2026-12-01 10:10:00", rootSummary); err != nil {
		t.Fatal(err)
	}
	childData := `{"parent_conversation_id":"conv-root","server_conversation_token":null}`
	childSummary := `{"initial_query":"child initial ` + childInitialSecret + `","title":"child title"}`
	if _, err := db.Exec(`INSERT INTO agent_conversations VALUES (2,?,?,?,?)`,
		"conv-child", childData, "2026-12-01 10:07:00", childSummary); err != nil {
		t.Fatal(err)
	}

	q1Input := `[{"Query":{"text":"root prompt ` + promptSecret + `","context":[{"Directory":{"pwd":"/repo"}},{"CurrentTime":{"current_time":"2026-12-01T10:00:00-06:00"}},{"ProjectRules":{"root_path":"/repo","active_rules":"context ` + contextSecret + `"}}],"referenced_attachments":[{"name":"att ` + attachmentSecret + `"}]}}]`
	queries := []struct {
		exchange, conv, start, input, model, status string
	}{
		{"ex-1", "conv-root", "2026-12-01 10:00:00", q1Input, "claude-4-5-opus", `"Completed"`},
		{"ex-2", "conv-root", "2026-12-01 10:05:00", `[{"Query":{"text":"second prompt"}}]`, "claude-4-5-opus", `"Completed"`},
		{"ex-3", "conv-root", "2026-12-01 10:06:00", `[]`, "gpt-5-1-high-reasoning", `"Completed"`},
		{"ex-child", "conv-child", "2026-12-01 10:06:30", `[{"Query":{"text":"child prompt ` + childPromptSecret + `"}}]`, "claude-4-5-haiku", `"Completed"`},
		{"ex-orphan", "conv-orphan", "2026-12-01 11:00:00", `[{"Query":{"text":"orphan prompt ` + orphanPromptSecret + `"}}]`, "auto", `"Completed"`},
	}
	for i, q := range queries {
		if _, err := db.Exec(`INSERT INTO ai_queries VALUES (?,?,?,?,?,?,?,?,?,?)`,
			i+1, q.exchange, q.conv, q.start, q.input, "/repo", q.status, q.model, "", ""); err != nil {
			t.Fatal(err)
		}
	}

	insertBlock := func(id int, blockID string, cmd []byte, out []byte, exitCode int, didExecute bool, start, completed any, aiMeta, visibility any, background bool) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, blockID, cmd, out, "/repo", "main", exitCode, didExecute, completed, start, aiMeta, visibility, background); err != nil {
			t.Fatal(err)
		}
	}
	insertBlock(1, "blk-1", []byte("\x1b[31mrm -rf /tmp/warp\x1b[0m"), []byte("output "+outputSecret), 7, true,
		"2026-12-01 10:01:00", "2026-12-01 10:01:02",
		`{"conversation_id":"conv-root","requested_command_action_id":"toolu_1","conversation_phase":null}`, nil, false)
	insertBlock(2, "blk-2", []byte("echo hi"), []byte(blockOutputSecret), 0, true,
		"2026-12-01 10:02:00", "2026-12-01 10:02:01",
		nil, `{"Agent":{"origin_conversation_id":"conv-root","pending_other_conversation_ids":[],"other_conversation_ids":[]}}`, false)
	insertBlock(3, "blk-3", []byte("sleep 30"), []byte(""), 0, true,
		"2026-12-01 10:03:00", nil,
		`{"conversation_id":"conv-root","requested_command_action_id":"toolu_3"}`, nil, true)
	insertBlock(4, "blk-ctx", []byte("pwd"), []byte(""), 0, true,
		"2026-12-01 10:03:30", "2026-12-01 10:03:31",
		nil, `{"Terminal":{"pending_conversation_ids":[],"conversation_ids":["conv-root"]}}`, false)
	insertBlock(5, "blk-child", []byte("echo child"), []byte(""), 0, true,
		"2026-12-01 10:06:40", "2026-12-01 10:06:41",
		`{"conversation_id":"conv-child","requested_command_action_id":"toolu_child"}`, nil, false)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 3 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	root := byID["conv-root"]
	if root.StartedAt != msToTS(base) || root.EndedAt != msToTS(base+10*60*1000) {
		t.Fatalf("root bounds wrong: %+v", root)
	}
	if len(root.PromptSecrets) != 2 {
		t.Fatalf("root prompt secrets=%+v want 2", root.PromptSecrets)
	}
	if len(root.Turns) != 3 {
		t.Fatalf("root turns=%d want 3: %+v", len(root.Turns), root.Turns)
	}
	wantTurns := []struct {
		id, model string
		offset    time.Duration
	}{
		{"conv-root:query:ex-1", "claude-4-5-opus", 0},
		{"conv-root:query:ex-2", "claude-4-5-opus", 5 * time.Minute},
		{"conv-root:query:ex-3", "gpt-5-1-high-reasoning", 6 * time.Minute},
	}
	for i, want := range wantTurns {
		got := root.Turns[i]
		if got.TurnID != want.id || got.TS != msToTS(base+want.offset.Milliseconds()) ||
			got.ModelProvider != "warp" || got.ModelSlug != want.model ||
			got.InputTokens != 0 || got.OutputTokens != 0 || got.ToolCallCount != nil {
			t.Fatalf("root turn %d wrong: %+v", i, got)
		}
	}
	if len(root.Actions) != 6 {
		t.Fatalf("root actions=%d want 6: %+v", len(root.Actions), root.Actions)
	}
	actionsByCall := map[string][]contract.ActionEvent{}
	for _, a := range root.Actions {
		if a.SourceRef == nil || a.SourceType != "artifact" || a.Confidence != "high" {
			t.Fatalf("root action metadata wrong: %+v", a)
		}
		actionsByCall[a.ToolCallID] = append(actionsByCall[a.ToolCallID], a)
	}
	blk1 := actionsByCall["toolu_1"]
	if len(blk1) != 2 || blk1[0].EventType != "command.exec" || blk1[0].Kind != "bash" ||
		blk1[0].ToolClass != "destructive" || blk1[0].Input != "rm -rf /tmp/warp" ||
		blk1[0].TS != msToTS(base+60*1000) ||
		blk1[1].EventType != "command.result" || blk1[1].ExitCode == nil || *blk1[1].ExitCode != 7 ||
		blk1[1].DurationMS == nil || *blk1[1].DurationMS != 2000 ||
		blk1[1].TS != msToTS(base+62*1000) {
		t.Fatalf("blk1 actions wrong: %+v", blk1)
	}
	blk2 := actionsByCall["warp:block:blk-2"]
	if len(blk2) != 2 || blk2[0].Input != "echo hi" ||
		blk2[1].ExitCode == nil || *blk2[1].ExitCode != 0 ||
		blk2[1].DurationMS == nil || *blk2[1].DurationMS != 1000 {
		t.Fatalf("blk2 actions wrong: %+v", blk2)
	}
	blk3 := actionsByCall["toolu_3"]
	if len(blk3) != 2 || blk3[0].Input != "sleep 30" ||
		blk3[1].ExitCode != nil || blk3[1].DurationMS != nil {
		t.Fatalf("background blk3 actions wrong: %+v", blk3)
	}
	for callID, acts := range actionsByCall {
		if callID == "warp:block:blk-ctx" {
			t.Fatalf("terminal-context block must not be attributed: %+v", acts)
		}
	}

	child := byID["conv-child"]
	if child.ParentSessionID != sources.SessionID("warp", "conv-root") ||
		child.SubAgentID != "conv-child" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Turns) != 1 || child.Turns[0].TurnID != "conv-child:query:ex-child" ||
		child.Turns[0].ModelSlug != "claude-4-5-haiku" || child.Turns[0].InputTokens != 0 ||
		child.Turns[0].OutputTokens != 0 {
		t.Fatalf("child turns wrong: %+v", child.Turns)
	}
	if len(child.Actions) != 2 || child.Actions[0].Input != "echo child" ||
		child.Actions[0].SubAgentID != "conv-child" || child.Actions[1].SubAgentID != "conv-child" ||
		child.Actions[1].ExitCode == nil || *child.Actions[1].ExitCode != 0 {
		t.Fatalf("child actions wrong: %+v", child.Actions)
	}

	orphan := byID["conv-orphan"]
	if orphan.ParentSessionID != "" || orphan.SubAgentID != "" ||
		len(orphan.PromptSecrets) != 1 || len(orphan.Actions) != 0 ||
		len(orphan.Turns) != 1 || orphan.Turns[0].TurnID != "conv-orphan:query:ex-orphan" ||
		orphan.Turns[0].ModelSlug != "auto" || orphan.StartedAt != msToTS(base+60*60*1000) {
		t.Fatalf("orphan query session wrong: %+v", orphan)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		promptSecret, initialSecret, contextSecret, attachmentSecret, serverTokenSecret,
		outputSecret, titleSecret, childPromptSecret, childInitialSecret,
		orphanPromptSecret, blockOutputSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{"root prompt", "initial query", "child prompt", "child initial", "orphan prompt", "root title"} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw prompt content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestWarpDiagnosticsSymlinksAndSchema(t *testing.T) {
	dbPath, _ := setupFirstWarpDB(t)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE agent_conversations (id INTEGER PRIMARY KEY, conversation_id TEXT, conversation_data TEXT, last_modified_at TEXT, summary TEXT)`,
		`CREATE TABLE ai_queries (id INTEGER PRIMARY KEY, exchange_id TEXT, conversation_id TEXT, start_ts TEXT, input TEXT, working_directory TEXT, output_status TEXT, model_id TEXT, planning_model_id TEXT, coding_model_id TEXT)`,
		`CREATE TABLE blocks (id INTEGER PRIMARY KEY, block_id TEXT, stylized_command BLOB, stylized_output BLOB, pwd TEXT, git_branch_name TEXT, exit_code INTEGER, did_execute BOOLEAN, completed_ts TEXT, start_ts TEXT, ai_metadata TEXT, agent_view_visibility TEXT, is_background BOOLEAN)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	writeConv := func(id int, convID, data, summary string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO agent_conversations VALUES (?,?,?,?,?)`,
			id, convID, data, "2026-12-01 12:00:00", summary); err != nil {
			t.Fatal(err)
		}
	}
	writeConv(1, "conv-badmeta", "{bad", "")
	writeConv(2, "conv-badsummary", `{"server_conversation_token":null}`, "{bad")
	writeConv(3, "conv-query", `{"server_conversation_token":null}`, "")
	if _, err := db.Exec(`INSERT INTO ai_queries VALUES (1,'bad-ts','conv-query','not-a-time','[]','/repo','\"Completed\"','auto','','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO ai_queries VALUES (2,'bad-input','conv-query','2026-12-01 12:00:00','{bad','/repo','\"Completed\"','auto','','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO blocks VALUES (1,'bad-block',X'6C73',X'','/repo','',0,1,'2026-12-01 12:01:00','2026-12-01 12:00:30','{bad',NULL,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO blocks VALUES (2,'good-block',X'1B5B33326D747275651B5B306D',X'','/repo','',0,1,'2026-12-01 12:02:01','2026-12-01 12:02:00','{"conversation_id":"conv-query","requested_command_action_id":"c1"}',NULL,0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-conversation-json") != 2 ||
		diagCount(diag, "malformed-warp-query-json") != 2 ||
		diagCount(diag, "malformed-warp-block-json") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{"bad-input", "conv-query", "bad-block"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content/path: %s", diagBlob)
		}
	}
	s := sessions[0]
	if s.ExternalSessionID != "conv-query" || len(s.Turns) != 1 ||
		len(s.Actions) != 2 || s.Actions[0].Input != "true" ||
		s.Actions[1].ExitCode == nil || *s.Actions[1].ExitCode != 0 ||
		s.Actions[1].DurationMS == nil || *s.Actions[1].DurationMS != 1000 {
		t.Fatalf("query/tool session wrong: %+v", s)
	}
	validateV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: 4_000_000_000_000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}

	// Symlinked store root path is refused.
	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	t.Setenv("USERPROFILE", home2)
	b := paths.Find("warp.sqlite")
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("warp.sqlite bundle missing")
	}
	linkPath := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	realDB := filepath.Join(t.TempDir(), "real.sqlite")
	if err := os.WriteFile(realDB, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDB, linkPath); err != nil {
		t.Logf("symlink unavailable: %v", err)
	} else {
		if (Adapter{}).Discover() {
			t.Fatal("symlinked store must not report discovered")
		}
		diag = sources.NewDiagnostics()
		sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-warp-artifact") < 1 {
			t.Fatalf("symlinked store: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	}
}
