package pi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedSessionFixture guards the real 0.73.1 v3 JSONL session
// shape captured by the deep-session probe (sanitized synthetic copy).
func TestProbeObservedSessionFixture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PI_CODING_AGENT_DIR", "")
	t.Setenv("PI_CODING_AGENT_SESSION_DIR", "")
	dir := filepath.Join(home, ".pi", "agent", "sessions", "--probe-workspace--")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2027-01-01T19-01-23-976Z_fixture-pi.jsonl"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-pi" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelProvider != "local-probe" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
