package openinterpreter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedSessionFixture guards the real 0.0.75 rollout JSONL shape
// captured by the deep-session probe (sanitized synthetic copy).
func TestProbeObservedSessionFixture(t *testing.T) {
	home := setupHome(t)
	rollout := filepath.Join(home, ".openinterpreter", "sessions", "2027", "01", "02",
		"rollout-2027-01-02T03-00-00-019fcf70-0000-7000-8000-000000000101.jsonl")
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(rollout), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rollout, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "019fcf70-0000-7000-8000-000000000101" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	turn := s.Turns[0]
	if turn.InputTokens != 10 || turn.OutputTokens != 5 || turn.ModelSlug != "probe-model" {
		t.Fatalf("turn shape: %+v", turn)
	}
}
