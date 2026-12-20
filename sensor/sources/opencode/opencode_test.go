package opencode

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "opencode:default", ToolSlug: "opencode",
	}
}

func TestPromptSecretsFromUserTextParts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".local", "share", "opencode")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "opencode.db"))
	if err != nil {
		t.Fatal(err)
	}
	schema := `
	CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, slug TEXT, directory TEXT, title TEXT, version TEXT, time_created INTEGER, time_updated INTEGER, agent TEXT, model TEXT, cost REAL DEFAULT 0, tokens_input INTEGER DEFAULT 0, tokens_output INTEGER DEFAULT 0, tokens_reasoning INTEGER DEFAULT 0, tokens_cache_read INTEGER DEFAULT 0, tokens_cache_write INTEGER DEFAULT 0, metadata TEXT);
	CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
	CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT INTO session (id, project_id, slug, directory, title, version, time_created, time_updated) VALUES ('ses_1','p','s','/tmp','t','1',1796000000000,1796000600000)`)
	db.Exec(`INSERT INTO message VALUES ('m1','ses_1',1796000000000,1796000000000,'{"role":"user"}')`)
	db.Exec(`INSERT INTO message VALUES ('m2','ses_1',1796000001000,1796000001000,'{"role":"assistant"}')`)
	secret := "sk-ant-api03-" + strings.Repeat("q", 40)
	db.Exec(`INSERT INTO part VALUES ('p1','m1','ses_1',1796000000000,1796000000000,?)`,
		`{"type":"text","text":"debug `+secret+` please"}`)
	// Assistant text with the same secret must NOT be scanned as a prompt.
	db.Exec(`INSERT INTO part VALUES ('p2','m2','ses_1',1796000001000,1796000001000,?)`,
		`{"type":"text","text":"assistant echo `+secret+`"}`)
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.PromptSecrets) == 0 {
		t.Fatal("expected prompt-secret hits from the user part")
	}
	found := false
	for _, h := range s.PromptSecrets {
		if h.Pattern == "anthropic_api_key" {
			found = true
			if strings.Contains(h.Redacted, secret) || !strings.Contains(h.Redacted, "…") {
				t.Fatal("evidence must be masked")
			}
		}
	}
	if !found {
		t.Fatalf("anthropic pattern missing: %+v", s.PromptSecrets)
	}
}

func TestScanReadsActiveWALStore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".local", "share", "opencode")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "opencode.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA wal_autocheckpoint=0`,
		`CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, parent_id TEXT, slug TEXT, directory TEXT, title TEXT, version TEXT, time_created INTEGER, time_updated INTEGER, agent TEXT, model TEXT, cost REAL DEFAULT 0, tokens_input INTEGER DEFAULT 0, tokens_output INTEGER DEFAULT 0, tokens_reasoning INTEGER DEFAULT 0, tokens_cache_read INTEGER DEFAULT 0, tokens_cache_write INTEGER DEFAULT 0, metadata TEXT)`,
		`CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT)`,
		`CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT)`,
		`INSERT INTO session (id, project_id, slug, directory, title, version, time_created, time_updated) VALUES ('ses_wal','p','s','/tmp','t','1',1796000000000,1796000600000)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	// Writer stays open with uncheckpointed WAL frames while the adapter scans.
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "ses_wal" {
		t.Fatalf("live WAL scan failed: %v %+v", err, sessions)
	}
}
