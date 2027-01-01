package tau

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedSessionFixture guards the real 0.5.0 per-project session
// JSONL shape captured by the deep-session probe (sanitized synthetic copy).
func TestProbeObservedSessionFixture(t *testing.T) {
	home := setupHome(t)
	projectDir := filepath.Join(home, ".tau", "sessions", "home-workspace-fixture")
	sessionPath := filepath.Join(projectDir, "fixture-tau.jsonl")
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessionPath, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	index, err := json.Marshal(map[string]any{"id": "fixture-tau", "path": sessionPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "index.jsonl"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-tau" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "probe-model" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
