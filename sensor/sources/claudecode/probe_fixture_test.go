package claudecode

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedTranscriptFixture guards the real 2.1.358 print-mode
// transcript shape captured by the deep-session probe (sanitized synthetic
// copy under testdata).
func TestProbeObservedTranscriptFixture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	dir := filepath.Join(home, ".claude", "projects", "-probe-workspace")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-claude.jsonl"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-claude" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "probe-model" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
