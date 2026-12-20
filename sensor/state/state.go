// Package state is the sensor's local SQLite state: per-source cursors
// (watermarks) and the push outbox. Cursors advance ONLY after the server
// acks a batch — failed pushes retry losslessly.
package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// DB wraps the sensor state store.
type DB struct {
	db *sql.DB
}

// Open creates/opens the state DB at dir/state.db with 0600 perms.
func Open(dir string) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(3000)")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		db.Close()
		return nil, err
	}
	s := &DB{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *DB) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS cursors (
			source TEXT PRIMARY KEY,
			watermark_ms INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS outbox (
			batch_id TEXT PRIMARY KEY,
			payload BLOB NOT NULL,
			created_ms INTEGER NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS spool_state (
			segment TEXT PRIMARY KEY,
			offset INTEGER NOT NULL DEFAULT 0,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_ms INTEGER NOT NULL DEFAULT 0,
			updated_ms INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS rule_catalog_state (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			generation INTEGER NOT NULL,
			digest TEXT NOT NULL,
			updated_ms INTEGER NOT NULL
		);`)
	return err
}

func (s *DB) Close() error { return s.db.Close() }

// Cursor returns the watermark for a source (0 if never pushed).
func (s *DB) Cursor(source string) (int64, error) {
	var ms int64
	err := s.db.QueryRow(`SELECT watermark_ms FROM cursors WHERE source = ?`, source).Scan(&ms)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return ms, err
}

// AdvanceCursor moves a source watermark forward (never backward).
func (s *DB) AdvanceCursor(source string, ms int64) error {
	_, err := s.db.Exec(`
		INSERT INTO cursors (source, watermark_ms) VALUES (?, ?)
		ON CONFLICT(source) DO UPDATE SET watermark_ms = MAX(watermark_ms, excluded.watermark_ms)`,
		source, ms)
	return err
}

// Enqueue stages a sealed batch payload for push.
func (s *DB) Enqueue(batchID string, payload []byte, createdMS int64) error {
	_, err := s.db.Exec(`
		INSERT INTO outbox (batch_id, payload, created_ms) VALUES (?, ?, ?)
		ON CONFLICT(batch_id) DO NOTHING`, batchID, payload, createdMS)
	return err
}

// Pending returns staged batches oldest-first.
func (s *DB) Pending(limit int) ([]OutboxItem, error) {
	rows, err := s.db.Query(`SELECT batch_id, payload, attempts FROM outbox ORDER BY created_ms LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.BatchID, &it.Payload, &it.Attempts); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// OutboxItem is one staged batch.
type OutboxItem struct {
	BatchID  string
	Payload  []byte
	Attempts int
}

// Ack removes a batch after the server accepted it.
func (s *DB) Ack(batchID string) error {
	_, err := s.db.Exec(`DELETE FROM outbox WHERE batch_id = ?`, batchID)
	return err
}

// MarkAttempt records a failed push attempt.
func (s *DB) MarkAttempt(batchID string) error {
	_, err := s.db.Exec(`UPDATE outbox SET attempts = attempts + 1 WHERE batch_id = ?`, batchID)
	return err
}

// SpoolProgress returns the durable acknowledged offset and retry state for
// one spool segment (zero values when never attempted).
func (s *DB) SpoolProgress(segment string) (offset int64, attempts int, nextAttemptMS int64, err error) {
	err = s.db.QueryRow(`
		SELECT offset, attempts, next_attempt_ms FROM spool_state WHERE segment = ?`,
		segment).Scan(&offset, &attempts, &nextAttemptMS)
	if err == sql.ErrNoRows {
		return 0, 0, 0, nil
	}
	return offset, attempts, nextAttemptMS, err
}

// SpoolAdvance durably records the acknowledged byte offset for a segment
// (never moves backward) and clears retry backoff.
func (s *DB) SpoolAdvance(segment string, offset int64, nowMS int64) error {
	if offset < 0 {
		return fmt.Errorf("spool offset must be nonnegative")
	}
	_, err := s.db.Exec(`
		INSERT INTO spool_state (segment, offset, attempts, next_attempt_ms, updated_ms)
		VALUES (?, ?, 0, 0, ?)
		ON CONFLICT(segment) DO UPDATE SET
			offset = MAX(offset, excluded.offset),
			attempts = 0,
			next_attempt_ms = 0,
			updated_ms = excluded.updated_ms`,
		segment, offset, nowMS)
	return err
}

// SpoolFail records a failed segment delivery and the next retry time.
func (s *DB) SpoolFail(segment string, attempts int, nextAttemptMS int64, nowMS int64) error {
	if attempts < 0 {
		return fmt.Errorf("spool attempts must be nonnegative")
	}
	_, err := s.db.Exec(`
		INSERT INTO spool_state (segment, offset, attempts, next_attempt_ms, updated_ms)
		VALUES (?, 0, ?, ?, ?)
		ON CONFLICT(segment) DO UPDATE SET
			attempts = excluded.attempts,
			next_attempt_ms = excluded.next_attempt_ms,
			updated_ms = excluded.updated_ms`,
		segment, attempts, nextAttemptMS, nowMS)
	return err
}

// SpoolReset removes checkpoint state for a removed segment.
func (s *DB) SpoolReset(segment string) error {
	_, err := s.db.Exec(`DELETE FROM spool_state WHERE segment = ?`, segment)
	return err
}

// RuleCatalogState returns the last applied signed rule bundle generation and
// digest (zero values when no signed bundle has been applied).
func (s *DB) RuleCatalogState() (generation int64, digest string, err error) {
	err = s.db.QueryRow(`SELECT generation, digest FROM rule_catalog_state WHERE id = 1`).Scan(&generation, &digest)
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	return generation, digest, err
}

// SetRuleCatalogState durably records the applied signed bundle generation
// and digest. Callers enforce monotonic rollback checks first.
func (s *DB) SetRuleCatalogState(generation int64, digest string, nowMS int64) error {
	if generation < 1 {
		return fmt.Errorf("rule catalog generation must be positive")
	}
	if digest == "" {
		return fmt.Errorf("rule catalog digest required")
	}
	_, err := s.db.Exec(`
		INSERT INTO rule_catalog_state (id, generation, digest, updated_ms)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			generation = excluded.generation,
			digest = excluded.digest,
			updated_ms = excluded.updated_ms`,
		generation, digest, nowMS)
	return err
}

// Stats reports state sizes for `doctor`.
func (s *DB) Stats() (cursors, pending int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM cursors`).Scan(&cursors)
	if err != nil {
		return 0, 0, fmt.Errorf("cursors: %w", err)
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM outbox`).Scan(&pending)
	return cursors, pending, err
}
