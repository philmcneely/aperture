package geminicli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedChatFixture guards the real 0.74.1 headless chat JSONL
// shape captured by the deep-session probe (sanitized synthetic copy).
func TestProbeObservedChatFixture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("GEMINI_CLI_HOME", "")
	dir := filepath.Join(home, ".gemini", "tmp", "fixture-project", "chats")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_chat.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session-fixture.jsonl"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-gemini" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "gemini-probe" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
	if len(s.PromptSecrets) != 0 {
		t.Fatalf("synthetic probe prompt must not trip secret scanning: %+v", s.PromptSecrets)
	}
}
