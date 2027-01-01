package openclaw

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedSQLiteFixture guards the real 2026.9.2 agent SQLite
// session/window/transcript_events row shape captured by the deep-session
// probe (sanitized synthetic copy under testdata).
func TestProbeObservedSQLiteFixture(t *testing.T) {
	stateDir := setupOpenClawHome(t)
	agentDir := filepath.Join(stateDir, "agents", "main", "agent")
	db := openDB(t, filepath.Join(agentDir, "openclaw-agent.sqlite"))
	mustExec(t, db, openClawSQLiteSchema)
	raw, err := os.ReadFile(filepath.Join("testdata", "probe_session.json"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	var fixture struct {
		Session struct {
			ID            string `json:"id"`
			SessionKey    string `json:"sessionKey"`
			CreatedAt     int64  `json:"createdAt"`
			UpdatedAt     int64  `json:"updatedAt"`
			StartedAt     int64  `json:"startedAt"`
			EndedAt       int64  `json:"endedAt"`
			ModelProvider string `json:"modelProvider"`
			Model         string `json:"model"`
		} `json:"session"`
		Events []struct {
			Seq       int             `json:"seq"`
			CreatedAt int64           `json:"createdAt"`
			Event     json.RawMessage `json:"event"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		db.Close()
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO session_nodes VALUES (?,?)`, fixture.Session.SessionKey, fixture.Session.ID)
	mustExec(t, db,
		`INSERT INTO session_windows (session_id, session_key, created_at, updated_at, started_at, ended_at, model_provider, model) VALUES (?,?,?,?,?,?,?,?)`,
		fixture.Session.ID, fixture.Session.SessionKey, fixture.Session.CreatedAt, fixture.Session.UpdatedAt,
		fixture.Session.StartedAt, fixture.Session.EndedAt, fixture.Session.ModelProvider, fixture.Session.Model)
	for _, event := range fixture.Events {
		mustExec(t, db,
			`INSERT INTO transcript_events (session_id, seq, event_json, created_at) VALUES (?,?,?,?)`,
			fixture.Session.ID, event.Seq, string(event.Event), event.CreatedAt)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-openclaw" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "probe-model" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
