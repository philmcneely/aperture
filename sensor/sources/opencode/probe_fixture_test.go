package opencode

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedV2SessionFixture guards the real 2.7.0 v2 SQLite row shape
// captured by the deep-session probe (sanitized synthetic copy under testdata).
func TestProbeObservedV2SessionFixture(t *testing.T) {
	home := ocSetupHome(t)
	dbPath := filepath.Join(home, ".local", "share", "opencode", "opencode.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	schema := `
	CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, time_created INTEGER, time_updated INTEGER, tokens_input INTEGER DEFAULT 0, tokens_output INTEGER DEFAULT 0, tokens_reasoning INTEGER DEFAULT 0, tokens_cache_read INTEGER DEFAULT 0, tokens_cache_write INTEGER DEFAULT 0);
	CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, time_created INTEGER, time_updated INTEGER, data TEXT);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "probe_session.json"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	var fixture struct {
		Sessions []struct {
			ID              string `json:"id"`
			ProjectID       string `json:"project_id"`
			ParentID        string `json:"parent_id"`
			TimeCreated     int64  `json:"time_created"`
			TimeUpdated     int64  `json:"time_updated"`
			TokensInput     int64  `json:"tokens_input"`
			TokensOutput    int64  `json:"tokens_output"`
			TokensReasoning int64  `json:"tokens_reasoning"`
			TokensCacheRead int64  `json:"tokens_cache_read"`
			TokensCacheWr   int64  `json:"tokens_cache_write"`
		} `json:"sessions"`
		Messages []struct {
			ID          string          `json:"id"`
			SessionID   string          `json:"session_id"`
			Type        string          `json:"type"`
			Seq         int             `json:"seq"`
			TimeCreated int64           `json:"time_created"`
			TimeUpdated int64           `json:"time_updated"`
			Data        json.RawMessage `json:"data"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		db.Close()
		t.Fatal(err)
	}
	for _, row := range fixture.Sessions {
		if _, err := db.Exec(`INSERT INTO session_v2 VALUES (?,?,?,?,?,?,?,?,?,?)`, row.ID, row.ProjectID, row.ParentID, row.TimeCreated, row.TimeUpdated, row.TokensInput, row.TokensOutput, row.TokensReasoning, row.TokensCacheRead, row.TokensCacheWr); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	for _, row := range fixture.Messages {
		if _, err := db.Exec(`INSERT INTO session_message VALUES (?,?,?,?,?,?,?)`, row.ID, row.SessionID, row.Type, row.Seq, row.TimeCreated, row.TimeUpdated, string(row.Data)); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "ses_probe_fixture" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "local-probe" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
