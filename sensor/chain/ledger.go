package chain

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/records"
)

// ChainID derives the stable sensor namespace:
// sensor-<signing-key-fingerprint16>-<sha256(machineID)[:12]>.
func ChainID(publicKey []byte, machineID string) string {
	sum := sha256.Sum256([]byte(machineID))
	return fmt.Sprintf("sensor-%s-%s", KeyFingerprint(publicKey), hex.EncodeToString(sum[:6]))
}

// Meta is the persistent chain identity/head and ship retry state.
type Meta struct {
	ChainID           string
	SignerFingerprint string
	HeadHash          string
	LastSeq           int
	ShipFailures      int
	ShipLastError     string
	ShipNextAttemptMS int64
	UpdatedMS         int64
}

// EntryInput is one new hash-chain entry.
type EntryInput struct {
	ID     string
	TS     string
	Actor  string
	Action string
	Target string
	Detail any
}

// StoredCheckpoint is a checkpoint plus delivery state.
type StoredCheckpoint struct {
	Checkpoint CheckpointArtifact
	Delivered  bool
	CreatedMS  int64
}

// Ledger is the local SQLite-backed sensor hash chain.
type Ledger struct {
	db *sql.DB
}

// Open creates/opens the private chain database under dir.
func Open(dir string) (*Ledger, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("chain: state directory required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "chain.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(3000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		_ = db.Close()
		return nil, err
	}
	l := &Ledger{db: db}
	if err := l.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return l, nil
}

// Close closes the chain database.
func (l *Ledger) Close() error {
	if l == nil || l.db == nil {
		return nil
	}
	return l.db.Close()
}

func (l *Ledger) migrate() error {
	_, err := l.db.Exec(`
		CREATE TABLE IF NOT EXISTS chain_meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			chain_id TEXT NOT NULL,
			signer_fingerprint TEXT NOT NULL,
			head_hash TEXT NOT NULL,
			last_seq INTEGER NOT NULL DEFAULT 0,
			ship_failures INTEGER NOT NULL DEFAULT 0,
			ship_last_error TEXT NOT NULL DEFAULT '',
			ship_next_attempt_ms INTEGER NOT NULL DEFAULT 0,
			updated_ms INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS chain_entries (
			seq INTEGER PRIMARY KEY,
			entry_id TEXT NOT NULL UNIQUE,
			ts TEXT NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT NOT NULL,
			detail TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			entry_hash TEXT NOT NULL,
			delivered INTEGER NOT NULL DEFAULT 0,
			created_ms INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS chain_checkpoints (
			checkpoint_seq INTEGER PRIMARY KEY,
			checkpoint_id TEXT NOT NULL UNIQUE,
			chain_id TEXT NOT NULL,
			head_hash TEXT NOT NULL,
			head_seq INTEGER NOT NULL,
			row_count INTEGER NOT NULL,
			previous_checkpoint_id TEXT,
			previous_head_hash TEXT,
			previous_row_count INTEGER,
			created_at TEXT NOT NULL,
			key_fingerprint TEXT NOT NULL,
			signature TEXT NOT NULL,
			delivered INTEGER NOT NULL DEFAULT 0,
			created_ms INTEGER NOT NULL
		);`)
	return err
}

func (l *Ledger) withImmediateTx(fn func(conn *sql.Conn) error) error {
	ctx := context.Background()
	conn, err := l.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

// EnsureMeta initializes/validates the chain identity; a changed key/machine
// or existing state with a different chain ID is refused rather than forked.
func (l *Ledger) EnsureMeta(chainID, signerFingerprint string) (Meta, error) {
	if !strings.HasPrefix(chainID, "sensor-") || signerFingerprint == "" {
		return Meta{}, fmt.Errorf("chain: invalid chain id or signer fingerprint")
	}
	var meta Meta
	err := l.withImmediateTx(func(conn *sql.Conn) error {
		row := conn.QueryRowContext(context.Background(), `SELECT chain_id, signer_fingerprint, head_hash, last_seq,
			ship_failures, ship_last_error, ship_next_attempt_ms, updated_ms FROM chain_meta WHERE id = 1`)
		err := row.Scan(&meta.ChainID, &meta.SignerFingerprint, &meta.HeadHash, &meta.LastSeq,
			&meta.ShipFailures, &meta.ShipLastError, &meta.ShipNextAttemptMS, &meta.UpdatedMS)
		if err == sql.ErrNoRows {
			now := time.Now().UTC().UnixMilli()
			if _, err := conn.ExecContext(context.Background(), `INSERT INTO chain_meta
				(id, chain_id, signer_fingerprint, head_hash, last_seq, updated_ms)
				VALUES (1, ?, ?, ?, 0, ?)`, chainID, signerFingerprint, Genesis, now); err != nil {
				return err
			}
			meta = Meta{ChainID: chainID, SignerFingerprint: signerFingerprint, HeadHash: Genesis, UpdatedMS: now}
			return nil
		}
		if err != nil {
			return err
		}
		if meta.ChainID != chainID || meta.SignerFingerprint != signerFingerprint {
			return fmt.Errorf("chain: state belongs to a different chain/key (%s/%s); refusing to fork",
				meta.ChainID, meta.SignerFingerprint)
		}
		return nil
	})
	return meta, err
}

// Meta returns the current chain metadata.
func (l *Ledger) Meta() (Meta, error) {
	var m Meta
	err := l.db.QueryRow(`SELECT chain_id, signer_fingerprint, head_hash, last_seq,
		ship_failures, ship_last_error, ship_next_attempt_ms, updated_ms FROM chain_meta WHERE id = 1`).
		Scan(&m.ChainID, &m.SignerFingerprint, &m.HeadHash, &m.LastSeq,
			&m.ShipFailures, &m.ShipLastError, &m.ShipNextAttemptMS, &m.UpdatedMS)
	if err == sql.ErrNoRows {
		return Meta{}, fmt.Errorf("chain: not initialized")
	}
	return m, err
}

func sanitizeError(msg string) string {
	msg = strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " ")
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}

// Append adds one hash-linked entry (SQLite IMMEDIATE transaction).
func (l *Ledger) Append(in EntryInput) (Entry, error) {
	now := time.Now().UTC()
	if strings.TrimSpace(in.ID) == "" || len(in.ID) > 256 {
		return Entry{}, fmt.Errorf("chain: entry id required")
	}
	if strings.TrimSpace(in.TS) == "" {
		in.TS = now.Format(time.RFC3339Nano)
	}
	if _, err := time.Parse(time.RFC3339Nano, in.TS); err != nil {
		return Entry{}, fmt.Errorf("chain: entry timestamp must be RFC3339")
	}
	if in.Actor == "" || in.Action == "" || in.Target == "" {
		return Entry{}, fmt.Errorf("chain: actor, action, and target are required")
	}
	detail := in.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	detailStr, err := canonicalJSON(detail)
	if err != nil {
		return Entry{}, fmt.Errorf("chain: detail: %w", err)
	}
	if len(detailStr) > 64*1024 {
		return Entry{}, fmt.Errorf("chain: entry detail exceeds 64 KiB")
	}
	var out Entry
	err = l.withImmediateTx(func(conn *sql.Conn) error {
		var meta Meta
		err := conn.QueryRowContext(context.Background(), `SELECT chain_id, signer_fingerprint, head_hash, last_seq,
			ship_failures, ship_last_error, ship_next_attempt_ms, updated_ms FROM chain_meta WHERE id = 1`).
			Scan(&meta.ChainID, &meta.SignerFingerprint, &meta.HeadHash, &meta.LastSeq,
				&meta.ShipFailures, &meta.ShipLastError, &meta.ShipNextAttemptMS, &meta.UpdatedMS)
		if err != nil {
			return fmt.Errorf("chain: metadata unavailable: %w", err)
		}
		seq := meta.LastSeq + 1
		entry := Entry{
			Seq: seq, ID: in.ID, TS: in.TS, Actor: in.Actor, Action: in.Action,
			Target: in.Target, Detail: json.RawMessage(detailStr), PrevHash: meta.HeadHash,
		}
		hash, err := ComputeEntryHash(entry.PrevHash, entry.ID, entry.TS, entry.Actor,
			entry.Action, entry.Target, entry.Detail)
		if err != nil {
			return err
		}
		entry.EntryHash = hash
		if _, err := conn.ExecContext(context.Background(), `INSERT INTO chain_entries
			(seq, entry_id, ts, actor, action, target, detail, prev_hash, entry_hash, created_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			entry.Seq, entry.ID, entry.TS, entry.Actor, entry.Action, entry.Target,
			string(entry.Detail), entry.PrevHash, entry.EntryHash, now.UnixMilli()); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return fmt.Errorf("chain: duplicate entry id")
			}
			return err
		}
		if _, err := conn.ExecContext(context.Background(), `UPDATE chain_meta SET head_hash = ?, last_seq = ?, updated_ms = ? WHERE id = 1`,
			entry.EntryHash, entry.Seq, now.UnixMilli()); err != nil {
			return err
		}
		out = entry
		return nil
	})
	return out, err
}

func recordDigestFields(env records.Envelope) (map[string]any, error) {
	if err := records.ValidateEnvelope(&env); err != nil {
		return nil, err
	}
	dataCanon, err := canonicalJSON(json.RawMessage(env.Data))
	if err != nil {
		return nil, fmt.Errorf("chain: record data: %w", err)
	}
	envCanon, err := canonicalJSON(env)
	if err != nil {
		return nil, fmt.Errorf("chain: record envelope: %w", err)
	}
	return map[string]any{
		"format":          "aperture-sensor-record-v1",
		"schemaVersion":   env.SchemaVersion,
		"recordType":      env.RecordType,
		"recordId":        env.RecordID,
		"runId":           env.RunID,
		"observedAt":      env.ObservedAt,
		"redactionStatus": env.Redaction.Status,
		"dataSha256":      sha256Hex(dataCanon),
		"envelopeSha256":  sha256Hex(envCanon),
	}, nil
}

// AppendRecord chains a digest/manifest of a validated redacted record
// envelope. Record content is never copied into the chain/collector.
func (l *Ledger) AppendRecord(env records.Envelope) (Entry, error) {
	detail, err := recordDigestFields(env)
	if err != nil {
		return Entry{}, err
	}
	actor := env.Endpoint.MachineID
	if actor == "" {
		actor = env.Endpoint.Hostname
	}
	if actor == "" {
		actor = env.Endpoint.UserEmail
	}
	if actor == "" {
		actor = "sensor"
	}
	return l.Append(EntryInput{
		ID: env.RecordID, TS: env.ObservedAt, Actor: actor,
		Action: "record." + env.RecordType, Target: env.RecordType, Detail: detail,
	})
}

// AppendDecision chains a metadata-only enforcement decision.
func (l *Ledger) AppendDecision(agentID, toolName, toolClass, decision, rule, targetHost string, ts time.Time) (Entry, error) {
	if agentID == "" || toolName == "" || decision == "" || rule == "" {
		return Entry{}, fmt.Errorf("chain: enforcement decision missing required metadata")
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := ts.UTC().Format(time.RFC3339Nano)
	detail := map[string]any{
		"format":    "aperture-sensor-enforcement-v1",
		"agentId":   agentID,
		"toolName":  toolName,
		"toolClass": toolClass,
		"decision":  decision,
		"rule":      rule,
		"ts":        tsStr,
	}
	if targetHost != "" {
		detail["targetHost"] = targetHost
	}
	canon, err := canonicalJSON(detail)
	if err != nil {
		return Entry{}, err
	}
	id := "enf_" + sha256Hex(canon)[:32]
	return l.Append(EntryInput{
		ID: id, TS: tsStr, Actor: "sensor:enforce", Action: "enforcement.decision",
		Target: toolName, Detail: detail,
	})
}

func scanCheckpointRow(scan func(dest ...any) error) (StoredCheckpoint, error) {
	var cp CheckpointArtifact
	var prevID, prevHash sql.NullString
	var prevRows sql.NullInt64
	var delivered int
	var createdMS int64
	if err := scan(
		&cp.CheckpointSeq, &cp.CheckpointID, &cp.ChainID, &cp.HeadHash, &cp.HeadSeq, &cp.RowCount,
		&prevID, &prevHash, &prevRows, &cp.CreatedAt, &cp.KeyFingerprint, &cp.Signature,
		&delivered, &createdMS,
	); err != nil {
		return StoredCheckpoint{}, err
	}
	cp.Format = AuditCheckpointFormat
	cp.Version = 2
	cp.Algorithm = "ML-DSA-65"
	if prevID.Valid {
		v := prevID.String
		cp.PreviousCheckpointID = &v
	}
	if prevHash.Valid {
		v := prevHash.String
		cp.PreviousHeadHash = &v
	}
	if prevRows.Valid {
		v := int(prevRows.Int64)
		cp.PreviousRowCount = &v
	}
	return StoredCheckpoint{Checkpoint: cp, Delivered: delivered != 0, CreatedMS: createdMS}, nil
}

// LatestCheckpoint returns the newest local checkpoint or nil.
func (l *Ledger) LatestCheckpoint() (*StoredCheckpoint, error) {
	row := l.db.QueryRow(`SELECT checkpoint_seq, checkpoint_id, chain_id, head_hash, head_seq, row_count,
		previous_checkpoint_id, previous_head_hash, previous_row_count, created_at, key_fingerprint,
		signature, delivered, created_ms FROM chain_checkpoints ORDER BY checkpoint_seq DESC LIMIT 1`)
	cp, err := scanCheckpointRow(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// EnsureCheckpoint creates and signs a new checkpoint when the local head
// advanced past the latest checkpoint. No new entries returns (nil, false, nil).
func (l *Ledger) EnsureCheckpoint(key *Key, now time.Time) (*CheckpointArtifact, bool, error) {
	if key == nil {
		return nil, false, fmt.Errorf("chain: signing key required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var created *CheckpointArtifact
	didCreate := false
	err := l.withImmediateTx(func(conn *sql.Conn) error {
		var meta Meta
		err := conn.QueryRowContext(context.Background(), `SELECT chain_id, signer_fingerprint, head_hash, last_seq,
			ship_failures, ship_last_error, ship_next_attempt_ms, updated_ms FROM chain_meta WHERE id = 1`).
			Scan(&meta.ChainID, &meta.SignerFingerprint, &meta.HeadHash, &meta.LastSeq,
				&meta.ShipFailures, &meta.ShipLastError, &meta.ShipNextAttemptMS, &meta.UpdatedMS)
		if err != nil {
			return fmt.Errorf("chain: metadata unavailable: %w", err)
		}
		if meta.SignerFingerprint != key.Fingerprint {
			return fmt.Errorf("chain: signing key does not match ledger signer")
		}
		if meta.LastSeq == 0 {
			return nil
		}
		var latest *StoredCheckpoint
		row := conn.QueryRowContext(context.Background(), `SELECT checkpoint_seq, checkpoint_id, chain_id, head_hash, head_seq, row_count,
			previous_checkpoint_id, previous_head_hash, previous_row_count, created_at, key_fingerprint,
			signature, delivered, created_ms FROM chain_checkpoints ORDER BY checkpoint_seq DESC LIMIT 1`)
		cp, err := scanCheckpointRow(row.Scan)
		if err == nil {
			latest = &cp
			if cp.Checkpoint.HeadHash == meta.HeadHash && cp.Checkpoint.RowCount == meta.LastSeq {
				created = &cp.Checkpoint
				return nil
			}
		} else if err != sql.ErrNoRows {
			return err
		}
		seq := 1
		var prev *CheckpointFields
		if latest != nil {
			seq = latest.Checkpoint.CheckpointSeq + 1
			prev = &latest.Checkpoint.CheckpointFields
		}
		artifact, err := BuildCheckpoint(key, meta.ChainID, seq, meta.HeadHash, meta.LastSeq, meta.LastSeq, prev, now)
		if err != nil {
			return err
		}
		var prevID, prevHash any
		var prevRows any
		if artifact.PreviousCheckpointID != nil {
			prevID = *artifact.PreviousCheckpointID
			prevHash = *artifact.PreviousHeadHash
			prevRows = *artifact.PreviousRowCount
		}
		if _, err := conn.ExecContext(context.Background(), `INSERT INTO chain_checkpoints
			(checkpoint_seq, checkpoint_id, chain_id, head_hash, head_seq, row_count,
			 previous_checkpoint_id, previous_head_hash, previous_row_count, created_at,
			 key_fingerprint, signature, created_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			artifact.CheckpointSeq, artifact.CheckpointID, artifact.ChainID, artifact.HeadHash,
			artifact.HeadSeq, artifact.RowCount, prevID, prevHash, prevRows, artifact.CreatedAt,
			artifact.KeyFingerprint, artifact.Signature, now.UnixMilli()); err != nil {
			return err
		}
		created = artifact
		didCreate = true
		return nil
	})
	return created, didCreate, err
}

func scanEntryRow(scan func(dest ...any) error) (Entry, error) {
	var e Entry
	var detail string
	if err := scan(&e.Seq, &e.ID, &e.TS, &e.Actor, &e.Action, &e.Target,
		&detail, &e.PrevHash, &e.EntryHash); err != nil {
		return Entry{}, err
	}
	e.Detail = json.RawMessage(detail)
	return e, nil
}

// SnapshotTo writes a consistent SQLite copy of the ledger to path (mode
// 0600) without mutating the source. The target must not already exist.
func (l *Ledger) SnapshotTo(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("chain: snapshot path required")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("chain: snapshot target already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	quoted := strings.ReplaceAll(path, "'", "''")
	if _, err := l.db.Exec(`VACUUM INTO '` + quoted + `'`); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// EntryBySeq returns one entry by its local sequence number.
func (l *Ledger) EntryBySeq(seq int) (*Entry, error) {
	row := l.db.QueryRow(`SELECT seq, entry_id, ts, actor, action, target, detail, prev_hash, entry_hash
		FROM chain_entries WHERE seq = ?`, seq)
	e, err := scanEntryRow(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// PendingEntries returns oldest undelivered entries up to row/byte bounds.
func (l *Ledger) PendingEntries(limit int, maxBytes int) ([]Entry, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := l.db.Query(`SELECT seq, entry_id, ts, actor, action, target, detail,
		prev_hash, entry_hash FROM chain_entries WHERE delivered = 0 ORDER BY seq LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	total := 0
	for rows.Next() {
		e, err := scanEntryRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		size := len(e.Detail) + len(e.ID) + len(e.Actor) + len(e.Action) + len(e.Target) +
			len(e.PrevHash) + len(e.EntryHash) + 160
		if maxBytes > 0 && len(out) > 0 && total+size > maxBytes {
			break
		}
		out = append(out, e)
		total += size
	}
	return out, rows.Err()
}

// MarkEntriesDelivered marks entries through lastSeq delivered after receipt verification.
func (l *Ledger) MarkEntriesDelivered(lastSeq int) (int64, error) {
	res, err := l.db.Exec(`UPDATE chain_entries SET delivered = 1 WHERE seq <= ? AND delivered = 0`, lastSeq)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PendingCheckpoints returns oldest undelivered checkpoints.
func (l *Ledger) PendingCheckpoints(limit int) ([]StoredCheckpoint, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := l.db.Query(`SELECT checkpoint_seq, checkpoint_id, chain_id, head_hash, head_seq, row_count,
		previous_checkpoint_id, previous_head_hash, previous_row_count, created_at, key_fingerprint,
		signature, delivered, created_ms FROM chain_checkpoints WHERE delivered = 0
		ORDER BY checkpoint_seq LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredCheckpoint
	for rows.Next() {
		cp, err := scanCheckpointRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}

// MarkCheckpointDelivered marks a checkpoint delivered after receipt verification.
func (l *Ledger) MarkCheckpointDelivered(checkpointID string) error {
	_, err := l.db.Exec(`UPDATE chain_checkpoints SET delivered = 1 WHERE checkpoint_id = ?`, checkpointID)
	return err
}

// SetShipFailure persists bounded backoff state after a failed direct ship.
func (l *Ledger) SetShipFailure(failures int, message string, nextAttemptMS, nowMS int64) error {
	_, err := l.db.Exec(`UPDATE chain_meta SET ship_failures = ?, ship_last_error = ?,
		ship_next_attempt_ms = ?, updated_ms = ? WHERE id = 1`,
		failures, sanitizeError(message), nextAttemptMS, nowMS)
	return err
}

// ClearShipFailure clears retry state after successful delivery.
func (l *Ledger) ClearShipFailure(nowMS int64) error {
	_, err := l.db.Exec(`UPDATE chain_meta SET ship_failures = 0, ship_last_error = '',
		ship_next_attempt_ms = 0, updated_ms = ? WHERE id = 1`, nowMS)
	return err
}

// Status summarizes local ledger state for CLI/doctor.
type Status struct {
	Configured         bool   `json:"configured"`
	ChainID            string `json:"chainId,omitempty"`
	SignerFingerprint  string `json:"signerFingerprint,omitempty"`
	HeadHash           string `json:"headHash,omitempty"`
	LastSeq            int    `json:"lastSeq"`
	Entries            int    `json:"entries"`
	PendingEntries     int    `json:"pendingEntries"`
	Checkpoints        int    `json:"checkpoints"`
	PendingCheckpoints int    `json:"pendingCheckpoints"`
	ShipFailures       int    `json:"shipFailures"`
	ShipLastError      string `json:"shipLastError,omitempty"`
	ShipNextAttemptMS  int64  `json:"shipNextAttemptMs,omitempty"`
}

// Status returns current ledger counts/state.
func (l *Ledger) Status() (Status, error) {
	m, err := l.Meta()
	if err != nil {
		return Status{}, err
	}
	out := Status{
		Configured: true, ChainID: m.ChainID, SignerFingerprint: m.SignerFingerprint,
		HeadHash: m.HeadHash, LastSeq: m.LastSeq,
		ShipFailures: m.ShipFailures, ShipLastError: m.ShipLastError,
		ShipNextAttemptMS: m.ShipNextAttemptMS,
	}
	if err := l.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN delivered = 0 THEN 1 ELSE 0 END), 0)
		FROM chain_entries`).Scan(&out.Entries, &out.PendingEntries); err != nil {
		return out, err
	}
	if err := l.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN delivered = 0 THEN 1 ELSE 0 END), 0)
		FROM chain_checkpoints`).Scan(&out.Checkpoints, &out.PendingCheckpoints); err != nil {
		return out, err
	}
	return out, nil
}

// VerifyResult summarizes local chain verification.
type VerifyResult struct {
	OK                   bool     `json:"ok"`
	ChainID              string   `json:"chainId,omitempty"`
	SignerFingerprint    string   `json:"signerFingerprint,omitempty"`
	Entries              int      `json:"entries"`
	Checkpoints          int      `json:"checkpoints"`
	DeliveredEntries     int      `json:"deliveredEntries"`
	DeliveredCheckpoints int      `json:"deliveredCheckpoints"`
	HeadHash             string   `json:"headHash"`
	LastSeq              int      `json:"lastSeq"`
	Errors               []string `json:"errors,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

// Verify checks the local hash chain, metadata, checkpoint signatures/links
// and prefixes. Fail-closed: any inconsistency returns OK=false with errors.
func (l *Ledger) Verify(publicKey []byte) (VerifyResult, error) {
	var res VerifyResult
	meta, err := l.Meta()
	if err != nil {
		return res, err
	}
	res.ChainID = meta.ChainID
	res.SignerFingerprint = meta.SignerFingerprint
	if len(publicKey) > 0 && KeyFingerprint(publicKey) != meta.SignerFingerprint {
		res.Errors = append(res.Errors, "provided public key does not match ledger signer fingerprint")
	}
	rows, err := l.db.Query(`SELECT seq, entry_id, ts, actor, action, target, detail, prev_hash, entry_hash
		FROM chain_entries ORDER BY seq`)
	if err != nil {
		return res, err
	}
	var entries []Entry
	for rows.Next() {
		e, err := scanEntryRow(rows.Scan)
		if err != nil {
			rows.Close()
			return res, err
		}
		entries = append(entries, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	prev := Genesis
	for i := range entries {
		e := entries[i]
		if e.Seq != i+1 {
			res.Errors = append(res.Errors, fmt.Sprintf("entry sequence gap at seq %d", e.Seq))
			break
		}
		if e.PrevHash != prev {
			res.Errors = append(res.Errors, fmt.Sprintf("entry %d prevHash mismatch", e.Seq))
			break
		}
		h, err := ComputeEntryHash(e.PrevHash, e.ID, e.TS, e.Actor, e.Action, e.Target, e.Detail)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("entry %d detail invalid: %v", e.Seq, err))
			break
		}
		if h != e.EntryHash {
			res.Errors = append(res.Errors, fmt.Sprintf("entry %d entryHash mismatch", e.Seq))
			break
		}
		prev = h
	}
	res.Entries = len(entries)
	res.LastSeq = len(entries)
	res.HeadHash = prev
	if len(entries) == 0 {
		res.HeadHash = Genesis
	}
	if meta.LastSeq != len(entries) || meta.HeadHash != res.HeadHash {
		res.Errors = append(res.Errors, "chain metadata head/count does not match entries")
	}
	_ = l.db.QueryRow(`SELECT COUNT(*) FROM chain_entries WHERE delivered = 1`).Scan(&res.DeliveredEntries)
	cpRows, err := l.db.Query(`SELECT checkpoint_seq, checkpoint_id, chain_id, head_hash, head_seq, row_count,
		previous_checkpoint_id, previous_head_hash, previous_row_count, created_at, key_fingerprint,
		signature, delivered, created_ms FROM chain_checkpoints ORDER BY checkpoint_seq`)
	if err != nil {
		return res, err
	}
	var checkpoints []StoredCheckpoint
	for cpRows.Next() {
		cp, err := scanCheckpointRow(cpRows.Scan)
		if err != nil {
			cpRows.Close()
			return res, err
		}
		checkpoints = append(checkpoints, cp)
	}
	cpRows.Close()
	if err := cpRows.Err(); err != nil {
		return res, err
	}
	res.Checkpoints = len(checkpoints)
	for i := range checkpoints {
		sc := checkpoints[i]
		if sc.Delivered {
			res.DeliveredCheckpoints++
		}
		cp := sc.Checkpoint
		if i == 0 && cp.CheckpointSeq != 1 {
			res.Errors = append(res.Errors, "checkpoint sequence must start at 1")
		}
		if i > 0 {
			prevCP := checkpoints[i-1].Checkpoint
			if cp.CheckpointSeq != prevCP.CheckpointSeq+1 {
				res.Errors = append(res.Errors, fmt.Sprintf("checkpoint sequence gap at %d", cp.CheckpointSeq))
			}
			if cp.PreviousCheckpointID == nil || *cp.PreviousCheckpointID != prevCP.CheckpointID ||
				cp.PreviousHeadHash == nil || *cp.PreviousHeadHash != prevCP.HeadHash ||
				cp.PreviousRowCount == nil || *cp.PreviousRowCount != prevCP.RowCount {
				res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d previous link mismatch", cp.CheckpointSeq))
			}
		}
		if cp.ChainID != meta.ChainID {
			res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d chainId mismatch", cp.CheckpointSeq))
		}
		if len(publicKey) > 0 {
			if err := VerifyCheckpointArtifact(publicKey, &cp); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d invalid: %v", cp.CheckpointSeq, err))
			}
		}
		if cp.RowCount < 1 || cp.RowCount > len(entries) {
			res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d rowCount out of range", cp.CheckpointSeq))
		} else {
			e := entries[cp.RowCount-1]
			if e.Seq != cp.HeadSeq || e.EntryHash != cp.HeadHash {
				res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d head does not match entry prefix", cp.CheckpointSeq))
			}
		}
		if i > 0 {
			prevCP := checkpoints[i-1].Checkpoint
			if cp.RowCount < prevCP.RowCount {
				res.Errors = append(res.Errors, fmt.Sprintf("checkpoint %d rowCount rollback", cp.CheckpointSeq))
			}
		}
	}
	if len(entries) > 0 && len(checkpoints) == 0 {
		res.Warnings = append(res.Warnings, "no checkpoint yet; run chain ship/checkpoint")
	}
	if len(checkpoints) > 0 {
		last := checkpoints[len(checkpoints)-1].Checkpoint
		if last.RowCount != len(entries) || last.HeadHash != res.HeadHash {
			res.Warnings = append(res.Warnings, "uncheckpointed entries after latest checkpoint")
		}
	}
	res.OK = len(res.Errors) == 0
	return res, nil
}

// VerifyEntriesShape is used by shipping tests to validate entries before send.
func verifyEntriesShape(entries []Entry, chainID string) error {
	if len(entries) == 0 {
		return fmt.Errorf("empty entries")
	}
	prev := entries[0].PrevHash
	for i := range entries {
		e := entries[i]
		if e.Seq <= 0 || e.ID == "" || e.TS == "" || e.Actor == "" || e.Action == "" || e.Target == "" {
			return fmt.Errorf("entry %d missing required fields", i)
		}
		if i > 0 && e.Seq <= entries[i-1].Seq {
			return fmt.Errorf("entry sequence order invalid")
		}
		if e.PrevHash != prev {
			return fmt.Errorf("entry %d prevHash link mismatch", i)
		}
		h, err := ComputeEntryHash(e.PrevHash, e.ID, e.TS, e.Actor, e.Action, e.Target, e.Detail)
		if err != nil || h != e.EntryHash {
			return fmt.Errorf("entry %d hash invalid", i)
		}
		prev = e.EntryHash
	}
	_ = chainID
	return nil
}

// PublicKeyFingerprint is re-exported for callers verifying chain artifacts.
func PublicKeyFingerprint(publicKey []byte) string { return KeyFingerprint(publicKey) }
