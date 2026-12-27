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
