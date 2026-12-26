package chatgptdesktop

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
		AgentID: "chatgpt-desktop:default", ToolSlug: "chatgpt-desktop",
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

func desktopRoot(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/com.openai.chat", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{appdata}/OpenAI/ChatGPT", paths.CurrentOS())
	}
	return root
}

func msTS(seconds float64) string {
	return time.UnixMilli(int64(seconds * 1000)).UTC().Format(time.RFC3339)
}

func TestReadableAndOpaqueShells(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/com.openai.chat", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{appdata}/OpenAI/ChatGPT", paths.CurrentOS())
	}
	convDir := filepath.Join(root, "conversations-v2-uuid1")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Readable legacy JSON.
	readable := `{"id":"conv-1","title":"t","create_time":1796000000,"update_time":1796000600}`
	os.WriteFile(filepath.Join(convDir, "conv-1.json"), []byte(readable), 0o600)
	// Opaque encrypted blob — still an activity signal.
	os.WriteFile(filepath.Join(convDir, "opaque.bin"), []byte{0x00, 0x01, 0x02, 0xff}, 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	var foundReadable bool
	for _, s := range sessions {
		if s.ExternalSessionID == "conv-1" {
			foundReadable = true
			if s.StartedAt != msTS(1796000000) || s.EndedAt != msTS(1796000600) {
				t.Fatalf("legacy bounds wrong: %+v", s)
			}
		}
		// Turn-less shell invariant.
		if len(s.Turns) != 1 || s.Turns[0].InputTokens != 0 {
			t.Fatalf("shell must be zero-token: %+v", s)
		}
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 1, Attribution: attr(),
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatal("schema:", err)
		}
	}
	if !foundReadable {
		t.Fatal("readable conversation id not extracted")
	}
	validateV2(t, sessions)
}

func TestLegacyMappingForensics(t *testing.T) {
	root := desktopRoot(t)
	convDir := filepath.Join(root, "conversations-v1-account")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}

	titleSecret := sec('A')
	hiddenUserSecret := sec('B')
	promptSecretA := sec('C')
	imageSecret := sec('D')
	assistantSecret := sec('E')
	oldBranchSecret := sec('F')
	codeSecret := sec('G')
	outputSecret := sec('H')
	querySecret := sec('I')
	promptSecretB := sec('J')
	finalSecret := sec('K')

	mapping := map[string]any{}
	addNode := func(key, parent string, msg any) {
		var p any
		if parent != "" {
			p = parent
		}
		mapping[key] = map[string]any{
			"id": key, "parent": p, "message": msg, "children": []any{},
		}
	}
	textMessage := func(id, role, recipient, contentType string, ts float64, parts []any, metadata map[string]any) map[string]any {
		return map[string]any{
			"id": id, "author": map[string]any{"role": role},
			"create_time": ts, "recipient": recipient, "metadata": metadata,
			"content": map[string]any{"content_type": contentType, "parts": parts},
		}
	}
	addNode("client-created-root", "", nil)
	addNode("n-system", "client-created-root", map[string]any{
		"id": "m-system", "author": map[string]any{"role": "system"},
		"create_time": 1796000001.0,
		"content":     map[string]any{"content_type": "text", "parts": []any{"system primer " + sec('L')}},
		"metadata":    map[string]any{"is_visually_hidden_from_conversation": true},
	})
	addNode("n-hidden-user", "n-system", textMessage("m-hidden-user", "user", "all", "text", 1796000002.0,
		[]any{"hidden primer " + hiddenUserSecret},
		map[string]any{"is_visually_hidden_from_conversation": true}))
	addNode("n-user-1", "n-hidden-user", textMessage("m-user-1", "user", "all", "multimodal_text", 1796000010.0,
		[]any{"visible prompt " + promptSecretA, map[string]any{
			"content_type": "image_asset_pointer", "asset_pointer": "file-service://file-" + imageSecret,
		}}, map[string]any{}))
	addNode("n-old-user", "n-hidden-user", textMessage("m-old-user", "user", "all", "text", 1796000011.0,
		[]any{"abandoned prompt " + oldBranchSecret}, nil))
	addNode("n-old-assistant", "n-old-user", textMessage("m-old-assistant", "assistant", "all", "text", 1796000012.0,
		[]any{"abandoned answer"}, map[string]any{"model_slug": "gpt-old"}))
	addNode("n-assistant-1", "n-user-1", textMessage("m-assistant-1", "assistant", "all", "text", 1796000015.0,
		[]any{"assistant answer " + assistantSecret}, map[string]any{"model_slug": "gpt-5.2"}))
	addNode("n-python-call", "n-assistant-1", map[string]any{
		"id": "m-python-call", "author": map[string]any{"role": "assistant"},
		"create_time": 1796000020.0, "recipient": "python",
		"metadata": map[string]any{"model_slug": "gpt-5.2"},
		"content":  map[string]any{"content_type": "code", "language": "python", "text": "print('" + codeSecret + "')"},
	})
	addNode("n-tool-result", "n-python-call", map[string]any{
		"id": "m-tool-result", "author": map[string]any{"role": "tool", "name": "python"},
		"create_time": 1796000023.0,
		"content":     map[string]any{"content_type": "execution_output", "text": "tool output " + outputSecret},
	})
	addNode("n-browser-call", "n-tool-result", map[string]any{
		"id": "m-browser-call", "author": map[string]any{"role": "assistant"},
		"create_time": 1796000030.0, "recipient": "browser",
		"metadata": map[string]any{"model_slug": "gpt-5.2"},
		"content":  map[string]any{"content_type": "code", "language": "json", "text": `{"query":"` + querySecret + `"}`},
	})
	addNode("n-user-2", "n-browser-call", textMessage("m-user-2", "user", "all", "text", 1796000040.0,
		[]any{"second prompt " + promptSecretB}, nil))
	addNode("n-final", "n-user-2", textMessage("m-final", "assistant", "all", "text", 1796000050.0,
		[]any{"final answer " + finalSecret}, map[string]any{"model_slug": "gpt-5.2"}))

	doc := map[string]any{
		"id": "conv-legacy-1", "conversation_id": "conv-legacy-1",
		"title":       "secret title " + titleSecret,
		"create_time": 1796000000.0, "update_time": 1796000600.0,
		"default_model_slug": "gpt-5.2", "current_node": "n-final",
		"mapping": mapping,
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(convDir, "conv-legacy-1.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report an existing conversational store")
	}
	s := sessions[0]
	if s.ExternalSessionID != "conv-legacy-1" || s.StartedAt != msTS(1796000000) || s.EndedAt != msTS(1796000600) {
		t.Fatalf("session metadata wrong: %+v", s)
	}
	if len(s.PromptSecrets) != 2 {
		t.Fatalf("prompt secrets=%+v want 2 (visible prompts only)", s.PromptSecrets)
	}
	if len(s.Turns) != 4 {
		t.Fatalf("turns=%d want 4 (visible active-branch assistant messages): %+v", len(s.Turns), s.Turns)
	}
	for i, turn := range s.Turns {
		if turn.ModelProvider != "openai" || turn.ModelSlug != "gpt-5.2" ||
			turn.InputTokens != 0 || turn.OutputTokens != 0 || turn.CacheReadTokens != 0 || turn.CacheWriteTokens != 0 {
			t.Fatalf("turn %d wrong: %+v", i, turn)
		}
	}
	if s.Turns[1].ToolCallCount == nil || *s.Turns[1].ToolCallCount != 1 ||
		s.Turns[2].ToolCallCount == nil || *s.Turns[2].ToolCallCount != 1 ||
		s.Turns[0].ToolCallCount != nil || s.Turns[3].ToolCallCount != nil {
		t.Fatalf("turn tool counts wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 3 {
		t.Fatalf("actions=%d want 3: %+v", len(s.Actions), s.Actions)
	}
	pythonCall, pythonResult, browserCall := s.Actions[0], s.Actions[1], s.Actions[2]
	if pythonCall.ToolName != "Python" || pythonCall.Kind != "other" || pythonCall.ToolClass != "write" ||
		pythonCall.EventType != "tool.call" || pythonCall.Input != "" || pythonCall.ToolCallID != "m-python-call" ||
		pythonCall.TS != msTS(1796000020) || pythonCall.SourceType != "artifact" ||
		pythonCall.SourceRef == nil || pythonCall.Confidence != "high" {
		t.Fatalf("python call wrong: %+v", pythonCall)
	}
	if pythonResult.ToolName != "Python" || pythonResult.EventType != "tool.result" ||
		pythonResult.ToolCallID != pythonCall.ToolCallID || pythonResult.Input != "" ||
		pythonResult.DurationMS == nil || *pythonResult.DurationMS != 3000 ||
		pythonResult.ExitCode != nil || pythonResult.TS != msTS(1796000023) {
		t.Fatalf("python result wrong: %+v", pythonResult)
	}
	if browserCall.ToolName != "Browser" || browserCall.Kind != "fetch" ||
		browserCall.ToolClass != "sensitive" || browserCall.EventType != "network.indicator" ||
		browserCall.Input != "" || browserCall.ToolCallID != "m-browser-call" ||
		len(browserCall.RiskSignals) == 0 {
		t.Fatalf("browser call wrong: %+v", browserCall)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		titleSecret, hiddenUserSecret, promptSecretA, imageSecret, assistantSecret,
		oldBranchSecret, codeSecret, outputSecret, querySecret, promptSecretB, finalSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"secret title", "system primer", "hidden primer", "visible prompt",
		"abandoned prompt", "abandoned answer", "assistant answer", "tool output",
		"second prompt", "final answer", "print('",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestLegacyFlatMessagesAndSince(t *testing.T) {
	root := desktopRoot(t)
	convDir := filepath.Join(root, "conversations-v1-account")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := sec('L')
	doc := map[string]any{
		"id": "conv-flat", "conversation_id": "conv-flat",
		"title": "flat title", "create_time": 1796000000.0, "update_time": 1796000060.0,
		"default_model_slug": "gpt-4o",
		"messages": []any{
			map[string]any{
				"id": "m1", "author": map[string]any{"role": "user"},
				"create_time": 1796000001.0, "recipient": "all",
				"content": map[string]any{"content_type": "text", "parts": []any{"flat prompt " + secret}},
			},
			map[string]any{
				"id": "m2", "author": map[string]any{"role": "assistant"},
				"create_time": 1796000002.0, "recipient": "all",
				"metadata": map[string]any{"model_slug": "gpt-4o"},
				"content":  map[string]any{"content_type": "text", "parts": []any{"flat answer"}},
			},
		},
	}
	body, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(convDir, "conv-flat.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "conv-flat" || len(s.Turns) != 1 ||
		s.Turns[0].ModelProvider != "openai" || s.Turns[0].ModelSlug != "gpt-4o" ||
		len(s.PromptSecrets) != 1 || s.StartedAt != msTS(1796000000) || s.EndedAt != msTS(1796000060) {
		t.Fatalf("flat session wrong: %+v", s)
	}
	validateV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: int64(1796000061) * 1000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestMalformedOpaqueAndSymlinkArtifacts(t *testing.T) {
	root := desktopRoot(t)
	convDir := filepath.Join(root, "conversations-v2-account")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(convDir, "bad.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(convDir, "encrypted.data"), []byte{0xAA, 0xBB, 0xCC}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(convDir, ".DS_Store"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(real, []byte(`{"id":"linked","create_time":1796000000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(convDir, "linked.json")
	symlinked := os.Symlink(real, linkPath) == nil

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatal(err)
	}
	wantSessions := 2
	if len(sessions) != wantSessions {
		t.Fatalf("sessions=%d want %d diags=%+v", len(sessions), wantSessions, diag.List())
	}
	if diagCount(diag, "malformed-chatgpt-conversation-json") != 1 {
		t.Fatalf("malformed diagnostic missing: %+v", diag.List())
	}
	if symlinked {
		if diagCount(diag, "unsafe-chatgpt-artifact") != 1 {
			t.Fatalf("unsafe symlink diagnostic missing: %+v", diag.List())
		}
		for _, s := range sessions {
			if s.ExternalSessionID == "linked" {
				t.Fatalf("symlinked conversation must be refused: %+v", s)
			}
		}
	}
	blob, _ := json.Marshal(diag.List())
	if strings.Contains(string(blob), "bad.json") || strings.Contains(string(blob), "linked.json") ||
		strings.Contains(string(blob), "real.json") {
		t.Fatalf("diagnostics leaked path/content: %s", blob)
	}
	validateV2(t, sessions)
}

func TestSymlinkedRootRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/com.openai.chat", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{appdata}/OpenAI/ChatGPT", paths.CurrentOS())
	}
	if err := os.MkdirAll(filepath.Dir(root), 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(t.TempDir(), "realroot")
	if err := os.MkdirAll(filepath.Join(real, "conversations-v1-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "conversations-v1-x", "c.json"),
		[]byte(`{"id":"x","create_time":1796000000,"update_time":1796000001}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, root); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if (Adapter{}).Discover() {
		t.Fatal("symlinked root must not report discovered")
	}
	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-chatgpt-artifact") < 1 {
		t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
}

func createCatalogDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE local_thread_catalog (
		host_id TEXT, thread_id TEXT, display_title TEXT,
		source_created_at REAL, source_updated_at REAL, cwd TEXT,
		source_kind TEXT, source_detail TEXT, model_provider TEXT,
		git_branch TEXT, observation_sequence INTEGER, missing_candidate INTEGER,
		thread_source TEXT, source_recency_at REAL, pending_observed_title TEXT,
		project_id TEXT, conversation_origin TEXT, trial_conversation_type TEXT,
		chatgpt_async_status TEXT)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestCodexCatalogChatGPTHistory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dbPath := filepath.Join(home, ".codex", "sqlite", "codex-dev.db")
	db := createCatalogDB(t, dbPath)

	titleSecret := sec('M')
	hostSecret := sec('N')
	cwdSecret := sec('O')
	insert := `INSERT INTO local_thread_catalog
		(host_id, thread_id, display_title, source_created_at, source_updated_at, cwd, source_kind, conversation_origin)
		VALUES (?,?,?,?,?,?,?,?)`
	if _, err := db.Exec(insert,
		"chatgpt:workspace-"+hostSecret+":user-1", "conv-remote-1", "remote title "+titleSecret,
		1796000000.25, 1796000600.75, "/repo/"+cwdSecret, "chatgpt", "tpp"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(insert, "chatgpt:ws:user-1", "conv-remote-2", "", nil, nil, nil, "chatgpt", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(insert, "local", "codex-thread", "codex title", 1796000100.0, 1796000101.0, "/repo", "vscode", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(insert, "chatgpt:ws:user-1", nil, "missing id", 1796000100.0, 1796000101.0, "", "chatgpt", ""); err != nil {
		t.Fatal(err)
	}
	db.Close()
	oldTime := time.Unix(1796000700, 0)
	if err := os.Chtimes(dbPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-chatgpt-catalog-row") != 1 {
		t.Fatalf("catalog diagnostics wrong: %+v", diag.List())
	}
	if !(Adapter{}).Discover() {
		t.Fatal("Discover must report catalog database")
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	one, ok := byID["conv-remote-1"]
	if !ok || one.StartedAt != msTS(1796000000.25) || one.EndedAt != msTS(1796000600.75) {
		t.Fatalf("catalog row 1 wrong: %+v", one)
	}
	if len(one.Turns) != 1 || one.Turns[0].TurnID != "shell" ||
		one.Turns[0].InputTokens != 0 || len(one.Actions) != 0 ||
		len(one.Tags) != 1 || one.Tags[0] != "surface:desktop" {
		t.Fatalf("catalog shell wrong: %+v", one)
	}
	two, ok := byID["conv-remote-2"]
	if !ok || two.StartedAt != two.EndedAt || two.StartedAt != msTS(1796000700) {
		t.Fatalf("catalog fallback row wrong: %+v", two)
	}
	blob, _ := json.Marshal(sessions)
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{titleSecret, hostSecret, cwdSecret, "remote title", "codex title", "workspace-"} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("catalog metadata leaked session output: %s", bad[:8])
		}
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("catalog metadata leaked diagnostics: %s", bad[:8])
		}
	}
	validateV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: int64(1796000800) * 1000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("catalog since filter wrong: %v %d", err, len(filtered))
	}
}

func TestCatalogMissingSchemaAndSymlink(t *testing.T) {
	t.Run("missing schema", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		dbPath := filepath.Join(home, ".codex", "sqlite", "codex-dev.db")
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			t.Fatal(err)
		}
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
		if err != nil || len(sessions) != 0 || diagCount(diag, "missing-chatgpt-schema") != 1 {
			t.Fatalf("missing schema: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})

	t.Run("symlinked catalog", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		realDB := filepath.Join(t.TempDir(), "codex-dev.db")
		db := createCatalogDB(t, realDB)
		if _, err := db.Exec(`INSERT INTO local_thread_catalog (thread_id, source_kind, source_created_at, source_updated_at)
			VALUES ('conv-linked','chatgpt',1796000000,1796000001)`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		linkPath := filepath.Join(home, ".codex", "sqlite", "codex-dev.db")
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDB, linkPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if (Adapter{}).Discover() {
			t.Fatal("symlinked catalog must not report discovered")
		}
		diag := sources.NewDiagnostics()
		sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-chatgpt-artifact") < 1 {
			t.Fatalf("symlinked catalog: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	})
}

func TestLegacyReadablePreferredOverCatalogShell(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/com.openai.chat", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{appdata}/OpenAI/ChatGPT", paths.CurrentOS())
	}
	convDir := filepath.Join(root, "conversations-v1-account")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"id": "conv-shared", "conversation_id": "conv-shared",
		"create_time": 1796000000.0, "update_time": 1796000050.0,
		"messages": []any{
			map[string]any{
				"id": "m1", "author": map[string]any{"role": "assistant"},
				"create_time": 1796000001.0, "recipient": "all",
				"metadata": map[string]any{"model_slug": "gpt-5.1"},
				"content":  map[string]any{"content_type": "text", "parts": []any{"readable answer"}},
			},
		},
	}
	body, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(convDir, "conv-shared.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(home, ".codex", "sqlite", "codex-dev.db")
	db := createCatalogDB(t, dbPath)
	if _, err := db.Exec(`INSERT INTO local_thread_catalog (thread_id, source_kind, source_created_at, source_updated_at)
		VALUES ('conv-shared','chatgpt',1796000000,1796000100)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("dedupe scan: %v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "conv-shared" || len(s.Turns) != 1 ||
		s.Turns[0].TurnID == "shell" || s.Turns[0].ModelSlug != "gpt-5.1" {
		t.Fatalf("readable legacy should win over catalog shell: %+v", s)
	}
	validateV2(t, sessions)
}
