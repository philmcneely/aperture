package goose

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "goose:default", ToolSlug: "goose",
	}
}

func TestLegacyJSONLRollupAndToolCalls(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Use the registry's own expansion — goose's Windows layout differs
	// from the XDG-style unix path.
	dir := paths.ExpandFor("{appsup}/Block/goose/data/sessions", paths.CurrentOS())
	if paths.CurrentOS() != paths.Win32 {
		dir = filepath.Join(home, ".local", "share", "goose", "sessions")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		`{"working_dir":"/tmp/proj","provider_name":"anthropic","model":"claude-sonnet-4-5","created":"2026-12-01T10:00:00Z"}`,
		`{"role":"user","created":"2026-12-01T10:00:01Z","content":[{"type":"text","text":"hi"}]}`,
		`{"role":"assistant","created":"2026-12-01T10:00:02Z","content":[{"type":"toolCall","toolCall":{"name":"developer__shell","arguments":{"command":"rm -rf /tmp/x"}}}],"usage":{"input_tokens":100,"output_tokens":50}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "20261201_1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Turns[0].InputTokens != 100 || s.Turns[0].ModelProvider != "anthropic" {
		t.Fatalf("rollup wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolClass != "destructive" {
		t.Fatalf("toolCall extraction/classification: %+v", s.Actions)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

const gooseFullSchema = `
CREATE TABLE sessions (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	user_set_name BOOLEAN DEFAULT FALSE,
	session_type TEXT NOT NULL DEFAULT 'user',
	working_dir TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	extension_data TEXT DEFAULT '{}',
	total_tokens INTEGER,
	input_tokens INTEGER,
	output_tokens INTEGER,
	cache_read_tokens INTEGER,
	cache_write_tokens INTEGER,
	accumulated_total_tokens INTEGER,
	accumulated_input_tokens INTEGER,
	accumulated_output_tokens INTEGER,
	accumulated_cache_read_tokens INTEGER,
	accumulated_cache_write_tokens INTEGER,
	accumulated_cost REAL,
	schedule_id TEXT,
	recipe_json TEXT,
	user_recipe_values_json TEXT,
	provider_name TEXT,
	model_config_json TEXT,
	goose_mode TEXT,
	archived_at TIMESTAMP,
	project_id TEXT,
	parent_session_id TEXT,
	system_prompt_override TEXT,
	system_prompt_extras_json TEXT,
	container_id TEXT
);
CREATE TABLE messages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	message_id TEXT,
	session_id TEXT REFERENCES sessions(id),
	role TEXT NOT NULL,
	content_json TEXT NOT NULL,
	created_timestamp INTEGER,
	timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	tokens INTEGER,
	metadata_json TEXT
);`

func setupGooseDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := paths.ExpandFor("{appdata}/Block/goose/data/sessions", paths.CurrentOS())
	if paths.CurrentOS() != paths.Win32 {
		dir = filepath.Join(home, ".local", "share", "goose", "sessions")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db, dir
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func insertMessage(t *testing.T, db *sql.DB, sessionID, role, content string, ts int64, meta string) {
	t.Helper()
	mustExec(t, db,
		`INSERT INTO messages (session_id, role, content_json, created_timestamp, metadata_json) VALUES (?,?,?,?,?)`,
		sessionID, role, content, ts, meta,
	)
}

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func TestSQLiteSessionsRollupActionsPromptsAndLineage(t *testing.T) {
	db, _ := setupGooseDB(t)
	mustExec(t, db, gooseFullSchema)

	mustExec(t, db,
		`INSERT INTO sessions (id, name, description, session_type, working_dir, created_at, updated_at,
			provider_name, model_config_json, accumulated_input_tokens, accumulated_output_tokens,
			accumulated_cache_read_tokens, accumulated_cache_write_tokens)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"root-session", "Investigate logs", "ignored description", "user", "/tmp/proj",
		"2026-12-01 10:00:00", "2026-12-01 10:05:00",
		"anthropic", `{"model_name":"claude-sonnet-4-5"}`, 1200, 300, 50, 25,
	)
	mustExec(t, db,
		`INSERT INTO sessions (id, name, session_type, working_dir, created_at, updated_at,
			provider_name, model_config_json, accumulated_input_tokens, accumulated_output_tokens,
			parent_session_id)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"child-session", "Sub agent", "sub_agent", "/tmp/proj",
		"2026-12-01 10:02:00", "2026-12-01 10:03:00",
		"openai", `{"model":"gpt-5"}`, 40, 10, "root-session",
	)

	promptSecret := "ghp_" + strings.Repeat("A", 36)
	toolSecret := "ghp_" + strings.Repeat("B", 36)
	assistantSecret := "ghp_" + strings.Repeat("C", 36)
	hiddenSecret := "ghp_" + strings.Repeat("D", 36)

	insertMessage(t, db, "root-session", "user",
		`[{"type":"text","text":"debug `+promptSecret+` please"}]`, 1796119201, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "assistant",
		`[{"type":"toolRequest","id":"call_shell_1","toolCall":{"status":"success","value":{"name":"developer__shell","arguments":{"command":"rm -rf /tmp/x"}}}}]`,
		1796119202, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "user",
		`[{"type":"toolResponse","id":"call_shell_1","toolResult":{"status":"success","value":{"resultType":"complete","content":[{"type":"text","text":"output `+toolSecret+`"}]}}}]`,
		1796119203, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "assistant",
		`[{"type":"text","text":"assistant echo `+assistantSecret+`"}]`,
		1796119204, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "user",
		`[{"type":"text","text":"hidden internal `+hiddenSecret+`"}]`,
		1796119205, `{"userVisible":false}`)
	insertMessage(t, db, "root-session", "assistant",
		`[{"type":"toolRequest","id":"call_write_2","toolCall":{"status":"success","value":{"name":"developer__write","arguments":{"path":"/tmp/proj/notes.txt","content":"hello"}}}}]`,
		1796119206, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "assistant",
		`[{"type":"toolRequest","id":"call_fetch_3","toolCall":{"status":"success","value":{"name":"web__fetch","arguments":{"url":"https://example.com/path?x=1"}}}}]`,
		1796119207, `{"userVisible":true}`)
	insertMessage(t, db, "root-session", "assistant", `{broken`, 1796119208, `{"userVisible":true}`)
	insertMessage(t, db, "child-session", "assistant",
		`[{"type":"toolRequest","id":"call_read_1","toolCall":{"status":"success","value":{"name":"developer__read","arguments":{"path":"/etc/shadow"}}}}]`,
		1796119320, `{"userVisible":true}`)

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	byExt := map[string]contract.Session{}
	for _, s := range sessions {
		byExt[s.ExternalSessionID] = s
	}
	root, ok := byExt["root-session"]
	if !ok {
		t.Fatal("root session missing")
	}
	if root.SessionID != sources.SessionID(slug, "root-session") {
		t.Fatalf("root session id: %q", root.SessionID)
	}
	if root.StartedAt != "2026-12-01T10:00:00Z" || root.EndedAt != "2026-12-01T10:05:00Z" {
		t.Fatalf("root times: %q -> %q", root.StartedAt, root.EndedAt)
	}
	if root.Turns[0].InputTokens != 1125 || root.Turns[0].OutputTokens != 300 ||
		root.Turns[0].CacheReadTokens != 50 || root.Turns[0].CacheWriteTokens != 25 {
		t.Fatalf("root tokens: %+v", root.Turns[0])
	}
	if root.Turns[0].ModelProvider != "anthropic" || root.Turns[0].ModelSlug != "claude-sonnet-4-5" {
		t.Fatalf("root model: %+v", root.Turns[0])
	}
	if root.Turns[0].ToolCallCount == nil || *root.Turns[0].ToolCallCount != 3 {
		t.Fatalf("root tool count: %+v", root.Turns[0].ToolCallCount)
	}
	if len(root.Actions) != 4 {
		t.Fatalf("root actions: %+v", root.Actions)
	}
	shell := root.Actions[0]
	if shell.ToolName != "developer__shell" || shell.Kind != "bash" || shell.ToolClass != "destructive" ||
		shell.Input != "rm -rf /tmp/x" || shell.ToolCallID != "call_shell_1" ||
		shell.TS != "2026-12-01T10:00:02Z" || shell.Seq != 0 {
		t.Fatalf("shell action: %+v", shell)
	}
	shellResult := root.Actions[1]
	if shellResult.EventType != "command.result" || shellResult.ToolCallID != "call_shell_1" ||
		shellResult.ToolName != "developer__shell" || shellResult.Seq != 1 ||
		shellResult.ExitCode == nil || *shellResult.ExitCode != 0 ||
		shellResult.DurationMS == nil || *shellResult.DurationMS != 1000 ||
		shellResult.Input != "" {
		t.Fatalf("shell result: %+v", shellResult)
	}
	write := root.Actions[2]
	if write.ToolName != "developer__write" || write.Kind != "write" || write.ToolClass != "write" ||
		write.TargetPath != filepath.Clean("/tmp/proj/notes.txt") || write.ToolCallID != "call_write_2" || write.Seq != 2 {
		t.Fatalf("write action: %+v", write)
	}
	fetch := root.Actions[3]
	if fetch.ToolName != "web__fetch" || fetch.Kind != "fetch" || fetch.ToolClass != "sensitive" ||
		fetch.TargetHost != "example.com" || fetch.ToolCallID != "call_fetch_3" || fetch.Seq != 3 {
		t.Fatalf("fetch action: %+v", fetch)
	}
	hasSignal := func(signals []string, want string) bool {
		for _, s := range signals {
			if s == want {
				return true
			}
		}
		return false
	}
	if !hasSignal(fetch.RiskSignals, "egress_path") || !hasSignal(fetch.RiskSignals, "untrusted_content") {
		t.Fatalf("fetch signals: %+v", fetch.RiskSignals)
	}
	if len(root.PromptSecrets) != 1 {
		t.Fatalf("only visible user text should be scanned, got %+v", root.PromptSecrets)
	}
	hit := root.PromptSecrets[0]
	if hit.Pattern != "github_pat" || strings.Contains(hit.Redacted, promptSecret) || !strings.Contains(hit.Redacted, "…") {
		t.Fatalf("prompt evidence wrong: %+v", hit)
	}

	child, ok := byExt["child-session"]
	if !ok {
		t.Fatal("child session missing")
	}
	if child.ParentSessionID != root.SessionID {
		t.Fatalf("child parent=%q want root %q", child.ParentSessionID, root.SessionID)
	}
	if child.SubAgentID != "child-session" {
		t.Fatalf("child subagent id=%q", child.SubAgentID)
	}
	if len(child.Actions) != 1 {
		t.Fatalf("child actions: %+v", child.Actions)
	}
	read := child.Actions[0]
	if read.Kind != "read" || read.ToolClass != "sensitive" || read.TargetPath != filepath.Clean("/etc/shadow") ||
		!hasSignal(read.RiskSignals, "sensitive_path") || !hasSignal(read.RiskSignals, "private_data_reach") {
		t.Fatalf("read action: %+v", read)
	}
	if child.Turns[0].ModelProvider != "openai" || child.Turns[0].ModelSlug != "gpt-5" {
		t.Fatalf("child model: %+v", child.Turns[0])
	}
	if got := diagCount(diag, "malformed-message-json"); got != 1 {
		t.Fatalf("malformed-message-json count=%d want 1 (%+v)", got, diag.List())
	}
	for _, d := range diag.List() {
		if strings.Contains(d.Message, "{broken") || strings.Contains(d.Message, "ghp_") {
			t.Fatalf("diagnostic leaked content: %+v", d)
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: root.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestSQLiteLegacyJSONLDedupe(t *testing.T) {
	db, dir := setupGooseDB(t)
	mustExec(t, db, gooseFullSchema)
	mustExec(t, db,
		`INSERT INTO sessions (id, name, created_at, updated_at, provider_name, model_config_json,
			accumulated_input_tokens, accumulated_output_tokens)
		 VALUES (?,?,?,?,?,?,?,?)`,
		"20261201_1", "DB session", "2026-12-01 10:00:00", "2026-12-01 10:05:00",
		"anthropic", `{"model_name":"claude-sonnet-4-5"}`, 100, 50,
	)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	legacy := func(id, provider, model string, in, out int) string {
		return strings.Join([]string{
			`{"working_dir":"/tmp/proj","provider_name":"` + provider + `","model":"` + model + `","created":"2026-12-01T10:00:00Z"}`,
			`{"role":"assistant","created":"2026-12-01T10:00:01Z","content":[],"usage":{"input_tokens":` + strconv.Itoa(in) + `,"output_tokens":` + strconv.Itoa(out) + `}}`,
		}, "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "20261201_1.jsonl"), []byte(legacy("20261201_1", "legacy", "legacy-duplicate", 999, 9)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20261201_2.jsonl"), []byte(legacy("20261201_2", "legacy-provider", "legacy-model", 10, 5)), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	byExt := map[string]contract.Session{}
	for _, s := range sessions {
		byExt[s.ExternalSessionID] = s
	}
	dbSess, ok := byExt["20261201_1"]
	if !ok || dbSess.Turns[0].ModelSlug != "claude-sonnet-4-5" || dbSess.Turns[0].InputTokens != 100 {
		t.Fatalf("SQLite session should win over legacy JSONL: %+v", dbSess)
	}
	legacySess, ok := byExt["20261201_2"]
	if !ok || legacySess.Turns[0].ModelProvider != "legacy-provider" ||
		legacySess.Turns[0].ModelSlug != "legacy-model" || legacySess.Turns[0].InputTokens != 10 {
		t.Fatalf("non-duplicate legacy JSONL missing: %+v", legacySess)
	}
}

func TestSQLiteMinimalSchemaAndMissingMessagesTable(t *testing.T) {
	db, _ := setupGooseDB(t)
	mustExec(t, db, `CREATE TABLE sessions (id TEXT PRIMARY KEY, created_at TEXT, updated_at TEXT, input_tokens INTEGER, output_tokens INTEGER)`)
	mustExec(t, db, `CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, timestamp TEXT)`)
	mustExec(t, db, `INSERT INTO sessions VALUES ('old-session', NULL, NULL, 7, 3)`)
	secret := "ghp_" + strings.Repeat("Z", 36)
	mustExec(t, db, `INSERT INTO messages VALUES (1,'old-session','user',?,'2026-12-01 12:00:00')`,
		`"please check `+secret+`"`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.StartedAt != "2026-12-01T12:00:00Z" || s.EndedAt != "2026-12-01T12:00:00Z" {
		t.Fatalf("fallback timestamps: %q -> %q", s.StartedAt, s.EndedAt)
	}
	if s.Turns[0].InputTokens != 7 || s.Turns[0].OutputTokens != 3 {
		t.Fatalf("tokens: %+v", s.Turns[0])
	}
	if len(s.PromptSecrets) != 1 || s.PromptSecrets[0].Pattern != "github_pat" {
		t.Fatalf("bare string prompt not scanned: %+v", s.PromptSecrets)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema:", err)
	}

	// Fresh home: sessions table without messages table emits session and a
	// content-free diagnostic.
	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	t.Setenv("USERPROFILE", home2)
	dir2 := paths.ExpandFor("{appdata}/Block/goose/data/sessions", paths.CurrentOS())
	if paths.CurrentOS() != paths.Win32 {
		dir2 = filepath.Join(home2, ".local", "share", "goose", "sessions")
	}
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	db2, err := sql.Open("sqlite", filepath.Join(dir2, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db2, `CREATE TABLE sessions (id TEXT PRIMARY KEY, created_at TEXT, updated_at TEXT, input_tokens INTEGER, output_tokens INTEGER)`)
	mustExec(t, db2, `INSERT INTO sessions VALUES ('solo', '2026-12-01 09:00:00', '2026-12-01 09:01:00', 11, 2)`)
	if err := db2.Close(); err != nil {
		t.Fatal(err)
	}
	diag2 := sources.NewDiagnostics()
	sessions2, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag2})
	if err != nil || len(sessions2) != 1 || sessions2[0].ExternalSessionID != "solo" {
		t.Fatalf("scan without messages table: %v %+v", err, sessions2)
	}
	if got := diagCount(diag2, "sqlite-query-failed"); got != 1 {
		t.Fatalf("sqlite-query-failed count=%d (%+v)", got, diag2.List())
	}
}

func TestSQLiteActiveWALStore(t *testing.T) {
	db, _ := setupGooseDB(t)
	defer db.Close()
	for _, stmt := range []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA wal_autocheckpoint=0`,
		gooseFullSchema,
	} {
		mustExec(t, db, stmt)
	}
	mustExec(t, db,
		`INSERT INTO sessions (id, name, created_at, updated_at, provider_name, model_config_json,
			accumulated_input_tokens, accumulated_output_tokens)
		 VALUES (?,?,?,?,?,?,?,?)`,
		"wal-session", "WAL session", "2026-12-01 10:00:00", "2026-12-01 10:05:00",
		"anthropic", `{"model_name":"claude-sonnet-4-5"}`, 33, 11,
	)
	insertMessage(t, db, "wal-session", "assistant",
		`[{"type":"toolRequest","id":"call_wal","toolCall":{"status":"success","value":{"name":"developer__shell","arguments":{"command":"echo ok"}}}}]`,
		1796119202, `{"userVisible":true}`)
	// Writer stays open with uncheckpointed WAL frames during the scan.
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "wal-session" {
		t.Fatalf("live WAL scan failed: %v %+v", err, sessions)
	}
	if len(sessions[0].Actions) != 1 || sessions[0].Actions[0].ToolCallID != "call_wal" {
		t.Fatalf("live WAL actions: %+v", sessions[0].Actions)
	}
}

func TestSQLTimeUnitsAndMalformed(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"seconds", int64(1796119200), "2026-12-01T10:00:00Z"},
		{"millis", int64(1796119200000), "2026-12-01T10:00:00Z"},
		{"sqlite-text", "2026-12-01 10:00:01", "2026-12-01T10:00:01Z"},
		{"offset-text", "2026-12-01 10:00:01.500000+02:00", "2026-12-01T08:00:01Z"},
		{"zero", int64(0), ""},
		{"bad", "not-a-time", ""},
		{"nil", nil, ""},
	}
	for _, tc := range cases {
		if got := sqlTime(tc.in); got != tc.want {
			t.Errorf("%s: sqlTime(%v)=%q want %q", tc.name, tc.in, got, tc.want)
		}
	}
}
