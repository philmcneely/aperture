package crush

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedSQLiteFixture guards the real 1.2.1 project/session/message
// SQLite row shape captured by the deep-session probe (sanitized copy).
func TestProbeObservedSQLiteFixture(t *testing.T) {
	dataDir := setupCrushHome(t)
	projectDir := filepath.Join(t.TempDir(), "workspace")
	crushDataDir := filepath.Join(projectDir, ".crush")
	writeProjects(t, dataDir, []map[string]any{
		{"path": projectDir, "data_dir": crushDataDir, "last_accessed": "2027-01-01T19:01:22Z"},
	})
	raw, err := os.ReadFile(filepath.Join("testdata", "probe_session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Sessions []struct {
			ID               string  `json:"id"`
			ParentSessionID  *string `json:"parent_session_id"`
			Title            string  `json:"title"`
			MessageCount     int     `json:"message_count"`
			PromptTokens     int     `json:"prompt_tokens"`
			CompletionTokens int     `json:"completion_tokens"`
			Cost             float64 `json:"cost"`
			CreatedAt        int64   `json:"created_at"`
			UpdatedAt        int64   `json:"updated_at"`
		} `json:"sessions"`
		Messages []struct {
			ID               string `json:"id"`
			SessionID        string `json:"session_id"`
			Role             string `json:"role"`
			Parts            string `json:"parts"`
			Model            string `json:"model"`
			ModelName        string `json:"model_name"`
			Provider         string `json:"provider"`
			CreatedAt        int64  `json:"created_at"`
			UpdatedAt        int64  `json:"updated_at"`
			FinishedAt       *int64 `json:"finished_at"`
			IsSummaryMessage int    `json:"is_summary_message"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	db := openCrushDB(t, filepath.Join(crushDataDir, "crush.db"))
	mustExec(t, db, crushFullSchema)
	for _, row := range fixture.Sessions {
		mustExec(t, db,
			`INSERT INTO sessions (id, parent_session_id, title, message_count, prompt_tokens, completion_tokens, cost, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)`,
			row.ID, row.ParentSessionID, row.Title, row.MessageCount, row.PromptTokens, row.CompletionTokens, row.Cost, row.CreatedAt, row.UpdatedAt)
	}
	for _, row := range fixture.Messages {
		mustExec(t, db,
			`INSERT INTO messages (id, session_id, role, parts, model, model_name, provider, created_at, updated_at, finished_at, is_summary_message) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			row.ID, row.SessionID, row.Role, row.Parts, row.Model, row.ModelName, row.Provider, row.CreatedAt, row.UpdatedAt, row.FinishedAt, row.IsSummaryMessage)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "probe-crush-session" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
