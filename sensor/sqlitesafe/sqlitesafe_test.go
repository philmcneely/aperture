package sqlitesafe

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestSnapshotReadsActiveWALWithoutTouchingOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live.db")
	writer, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`INSERT INTO items VALUES (1, 'from-wal')`); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.TempRoot = t.TempDir()
	db, cleanup, err := Open(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db.QueryRow(`SELECT value FROM items WHERE id = 1`).Scan(&got); err != nil {
		t.Fatalf("snapshot read failed: %v", err)
	}
	if got != "from-wal" {
		t.Fatalf("snapshot value = %q", got)
	}
	// Snapshot is isolated: later commits on the live connection do not mutate it.
	tx, err := writer.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO items VALUES (2, 'after-snapshot')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("snapshot mutated after live commit: count=%d", count)
	}
	cleanup()
	entries, err := os.ReadDir(opts.TempRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("snapshot temp dir not removed: %v", entries)
	}
	// Original WAL data is still visible to a fresh reader after cleanup.
	db2, cleanup2, err := Open(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	if err := db2.QueryRow(`SELECT count(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("fresh snapshot count=%d want 2", count)
	}
}

func TestLargeStoreUsesDirectReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.db")
	writer, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('ok');`); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	opts := DefaultOptions()
	opts.MaxSnapshotBytes = 1 // force direct path
	opts.TempRoot = t.TempDir()
	db, cleanup, err := Open(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var got string
	if err := db.QueryRow(`SELECT v FROM t`).Scan(&got); err != nil || got != "ok" {
		t.Fatalf("direct read failed: %q %v", got, err)
	}
	entries, err := os.ReadDir(opts.TempRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("direct open should not create snapshots: %v", entries)
	}
	// Caller cannot write through the read-only connection.
	if _, err := db.Exec(`INSERT INTO t VALUES ('nope')`); err == nil {
		t.Fatal("read-only direct connection accepted a write")
	}
}

func TestOpenRejectsSymlinksAndNonRegularPaths(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "real.db")
	writer, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(dbPath, link); err != nil {
		t.Skip("symlink unavailable:", err)
	}
	if _, _, err := Open(link, DefaultOptions()); err == nil {
		t.Fatal("symlink database path must be rejected")
	}
	if _, _, err := Open(dir, DefaultOptions()); err == nil {
		t.Fatal("directory path must be rejected")
	}
	if _, _, err := Open(filepath.Join(dir, "missing.db"), DefaultOptions()); err == nil {
		t.Fatal("missing database must be rejected")
	}
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(empty, DefaultOptions()); err == nil {
		t.Fatal("empty database must be rejected")
	}
}
