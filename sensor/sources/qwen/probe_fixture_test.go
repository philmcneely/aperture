package qwen

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

// TestProbeObservedChatFixture guards the real 0.36.0 per-project chat JSONL
// shape captured by the deep-session probe (sanitized synthetic copy).
func TestProbeObservedChatFixture(t *testing.T) {
	home := setupQwenHome(t)
	dir := filepath.Join(home, ".qwen", "projects", "-probe-workspace", "chats")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("testdata", "probe_chat.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-qwen.jsonl"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan fixture: err=%v sessions=%d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "fixture-qwen" || len(s.Turns) != 1 {
		t.Fatalf("session shape: %+v", s)
	}
	if s.Turns[0].InputTokens != 10 || s.Turns[0].OutputTokens != 5 || s.Turns[0].ModelSlug != "probe-model" {
		t.Fatalf("turn shape: %+v", s.Turns[0])
	}
}
