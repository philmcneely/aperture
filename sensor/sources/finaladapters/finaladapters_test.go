package finaladapters

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "x:default", ToolSlug: "x",
	}
}

func validate(t *testing.T, s contract.Session) {
	t.Helper()
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: s.Attribution,
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestKiroSessions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Use the registry's own expansion so the fixture works on every OS.
	root := filepath.Join(paths.ExpandFor("{appsup}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions", paths.CurrentOS()), "ws1")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"sessionId":"kiro-1","selectedModel":"claude","history":[{"message":{"role":"user","content":"hi"}}]}`
	os.WriteFile(filepath.Join(root, "kiro-1.json"), []byte(doc), 0o600)
	os.WriteFile(filepath.Join(root, "sessions.json"), []byte(`[]`), 0o600)
	sessions, err := Kiro{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("kiro (darwin layout): %v %d", err, len(sessions))
	}
	validate(t, sessions[0])
}

func TestOpenHandsEvents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	evDir := filepath.Join(home, ".openhands", "conversations", "conv1", "events")
	os.MkdirAll(evDir, 0o755)
	os.WriteFile(filepath.Join(evDir, "event-1.json"), []byte(`{"kind":"MessageEvent","source":"user","timestamp":"2026-12-01T10:00:00Z","llm_message":{"role":"user","content":"hello"}}`), 0o600)
	os.WriteFile(filepath.Join(evDir, "event-2.json"), []byte(`{"kind":"MessageEvent","source":"agent","timestamp":"2026-12-01T10:00:05Z","llm_message":{"role":"assistant","content":"hi"}}`), 0o600)
	sessions, err := OpenHands{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("openhands: %v %d", err, len(sessions))
	}
	if sessions[0].StartedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("event timestamps: %+v", sessions[0])
	}
	validate(t, sessions[0])
}
