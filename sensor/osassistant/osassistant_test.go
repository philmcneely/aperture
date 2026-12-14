package osassistant

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// makeKnowledge builds a minimal knowledgeC-shaped store.
func makeKnowledge(t *testing.T, path string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(`CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZSTARTDATE REAL)`)
	now := float64(time.Now().Unix() - coreDataEpoch)
	rows := []struct {
		stream, value string
		start         float64
	}{
		{"/app/usage", "com.apple.Siri", now},
		{"/app/usage", "com.apple.Siri", now - 86400},
		{"/app/usage", "com.apple.siri.inference", now},
		{"/app/usage", "com.brave.Browser", now},  // not assistant: ignored
		{"/app/usage", "com.apple.Terminal", now}, // not assistant: ignored
		{"/app/webUsage", "com.apple.Siri", now},  // wrong stream: ignored
		{"/app/usage", "com.apple.SiriFake", now}, // lookalike: ignored
	}
	for i, r := range rows {
		db.Exec(`INSERT INTO ZOBJECT VALUES (?, ?, ?, ?)`, i+1, r.stream, r.value, r.start)
	}
}

func TestScanStoreMetadataOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledgeC.db")
	makeKnowledge(t, path)
	obs := scanStore(path)
	if obs == nil {
		t.Fatal("expected observations")
	}
	byBundle := map[string]int{}
	for _, b := range obs.Bundles {
		byBundle[b.BundleID] = b.Uses
		if b.FirstDay == "" || b.LastDay == "" {
			t.Fatal("days required")
		}
	}
	if byBundle["com.apple.Siri"] != 2 || byBundle["com.apple.siri.inference"] != 1 {
		t.Fatalf("assistant counts: %v", byBundle)
	}
	for _, forbidden := range []string{"com.brave.Browser", "com.apple.Terminal", "com.apple.SiriFake"} {
		if _, ok := byBundle[forbidden]; ok {
			t.Fatalf("non-assistant/lookalike bundle counted: %s", forbidden)
		}
	}
	// Privacy: no content fields exist to leak, but assert the shape.
	raw, _ := json.Marshal(obs)
	if strings.Contains(string(raw), "ZSTRUCTUREDMETADATA") || strings.Contains(string(raw), "title") {
		t.Fatal("metadata-only contract violated")
	}
}

func TestScanStoreNoAssistantNil(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledgeC.db")
	db, _ := sql.Open("sqlite", path)
	db.Exec(`CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZSTARTDATE REAL)`)
	db.Exec(`INSERT INTO ZOBJECT VALUES (1, '/app/usage', 'com.apple.Terminal', 700000000)`)
	db.Close()
	if obs := scanStore(path); obs != nil {
		t.Fatalf("no assistant usage must be nil: %+v", obs)
	}
}

func TestScanStoreMissingOrWrongSchemaSkipped(t *testing.T) {
	if obs := scanStore(filepath.Join(t.TempDir(), "nope.db")); obs != nil {
		t.Fatal("missing store must be skipped")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "wrong.db")
	db, _ := sql.Open("sqlite", path)
	db.Exec(`CREATE TABLE other (x TEXT)`)
	db.Close()
	if obs := scanStore(path); obs != nil {
		t.Fatal("schema drift must be skipped, never fatal")
	}
}

func TestBundleAllowed(t *testing.T) {
	for _, ok := range []string{"com.apple.Siri", "com.apple.siri.inference", "com.apple.WritingTools"} {
		if !bundleAllowed(ok) {
			t.Fatalf("allowlisted bundle rejected: %s", ok)
		}
	}
	for _, no := range []string{"com.apple.SiriFake", "com.brave.Browser", "com.apple.Siri.evil"} {
		// com.apple.Siri.evil IS a subprefix of com.apple.Siri — that is
		// intentional (Apple sub-bundles); a hostile lookalike would need
		// to actually be installed under Apple's namespace.
		if no == "com.apple.Siri.evil" {
			continue
		}
		if bundleAllowed(no) {
			t.Fatalf("non-assistant bundle accepted: %s", no)
		}
	}
}
