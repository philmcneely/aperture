package chain

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/records"
)

func TestCanonicalProtocolVectorsMatchServer(t *testing.T) {
	detail := json.RawMessage(`{"recordType":"event","runId":"run_1","dataSha256":"abc"}`)
	const prev = Genesis
	hash, err := ComputeEntryHash(prev, "rec_0123456789abcdef", "2026-12-30T12:00:00.000Z",
		"machine-1", "record.event", "event", detail)
	if err != nil {
		t.Fatal(err)
	}
	const wantHash = "f3c24265d5f97a28cc623fd34a0fa2641096ec955e43e9d6049cead6e653245e"
	if hash != wantHash {
		t.Fatalf("entry hash = %s want %s", hash, wantHash)
	}
	entry := Entry{
		Seq: 1, ID: "rec_0123456789abcdef", TS: "2026-12-30T12:00:00.000Z",
		Actor: "machine-1", Action: "record.event", Target: "event",
		Detail: detail, PrevHash: prev, EntryHash: hash,
	}
	batch := BatchFields{
		Format: AuditBatchFormat, ChainID: "sensor-0123456789abcdef-abcdef012345",
		FirstSeq: 1, LastSeq: 1, FirstPrevHash: prev, LastEntryHash: hash,
		RowCount: 1, Entries: []Entry{entry}, ServerKeyFingerprint: "0123456789abcdef",
	}
	msg, err := batch.message()
	if err != nil {
		t.Fatal(err)
	}
	const wantBatch = `aperture-audit-batch-v1|{"chainId":"sensor-0123456789abcdef-abcdef012345","entries":[{"action":"record.event","actor":"machine-1","detail":{"dataSha256":"abc","recordType":"event","runId":"run_1"},"entryHash":"f3c24265d5f97a28cc623fd34a0fa2641096ec955e43e9d6049cead6e653245e","id":"rec_0123456789abcdef","prevHash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"target":"event","ts":"2026-12-30T12:00:00.000Z"}],"firstPrevHash":"0000000000000000000000000000000000000000000000000000000000000000","firstSeq":1,"format":"aperture-audit-batch-v1","lastEntryHash":"f3c24265d5f97a28cc623fd34a0fa2641096ec955e43e9d6049cead6e653245e","lastSeq":1,"rowCount":1,"serverKeyFingerprint":"0123456789abcdef"}`
	if string(msg) != wantBatch {
		t.Fatalf("batch message mismatch:\n got %s\nwant %s", msg, wantBatch)
	}
	cpID := CheckpointIDFor(batch.ChainID, 1, hash, 1)
	if cpID != "ckpt_e0a858ad614ed8aa5298f499a8d4a3da" {
		t.Fatalf("checkpoint id = %s", cpID)
	}
	cpMsg, err := CheckpointV2Message(CheckpointFields{
		Version: 2, ChainID: batch.ChainID, CheckpointSeq: 1, CheckpointID: cpID,
		HeadHash: hash, HeadSeq: 1, RowCount: 1,
		CreatedAt: "2026-12-30T12:00:00.000Z", KeyFingerprint: "0123456789abcdef", Algorithm: "ML-DSA-65",
	})
	if err != nil {
		t.Fatal(err)
	}
	const wantCP = `aperture-audit-checkpoint-v2|{"algorithm":"ML-DSA-65","chainId":"sensor-0123456789abcdef-abcdef012345","checkpointId":"ckpt_e0a858ad614ed8aa5298f499a8d4a3da","checkpointSeq":1,"createdAt":"2026-12-30T12:00:00.000Z","headHash":"f3c24265d5f97a28cc623fd34a0fa2641096ec955e43e9d6049cead6e653245e","headSeq":1,"keyFingerprint":"0123456789abcdef","previousCheckpointId":null,"previousHeadHash":null,"previousRowCount":null,"rowCount":1,"version":2}`
	if string(cpMsg) != wantCP {
		t.Fatalf("checkpoint message mismatch:\n got %s\nwant %s", cpMsg, wantCP)
	}
	fs, ls := 1, 1
	receipt := CollectorReceipt{
		Format: CollectorReceiptFormat, CollectorID: "collector_aaaaaaaaaaaaaaaa",
		ChainID: batch.ChainID, Kind: "entries", FirstSeq: &fs, LastSeq: &ls,
		RowCount: 1, HeadHash: hash, Storage: ReceiptStorage{Backend: "dir", URI: "/x"},
		StoredAt: "2026-12-30T12:00:00.000Z", CollectorKeyFingerprint: "aaaaaaaaaaaaaaaa",
	}
	idMap, err := canonicalJSON(receiptFieldsMap(&receipt, false))
	if err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptID = "rcpt_" + sha256Hex(idMap)[:32]
	if receipt.ReceiptID != "rcpt_99492509127ea28108399b29579c20df" {
		t.Fatalf("receipt id = %s", receipt.ReceiptID)
	}
	receiptMsg, err := canonicalJSON(receiptFieldsMap(&receipt, true))
	if err != nil {
		t.Fatal(err)
	}
	const wantReceipt = `aperture-collector-receipt-v1|{"chainId":"sensor-0123456789abcdef-abcdef012345","checkpointId":null,"collectorId":"collector_aaaaaaaaaaaaaaaa","collectorKeyFingerprint":"aaaaaaaaaaaaaaaa","firstSeq":1,"format":"aperture-collector-receipt-v1","headHash":"f3c24265d5f97a28cc623fd34a0fa2641096ec955e43e9d6049cead6e653245e","kind":"entries","lastSeq":1,"receiptId":"rcpt_99492509127ea28108399b29579c20df","rowCount":1,"storage":{"backend":"dir","uri":"/x"},"storedAt":"2026-12-30T12:00:00.000Z"}`
	if CollectorReceiptFormat+"|"+receiptMsg != wantReceipt {
		t.Fatalf("receipt message mismatch:\n got %s\nwant %s", CollectorReceiptFormat+"|"+receiptMsg, wantReceipt)
	}
}

func TestKeyFilesPermissionsAndLedgerVerify(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, DefaultSeedName)
	pubPath := filepath.Join(dir, DefaultPublicName)
	key, err := WriteKeyPair(seedPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKeyPair(seedPath, pubPath); err == nil {
		t.Fatal("keygen must refuse overwrite")
	}
	loaded, err := LoadKeyFile(seedPath)
	if err != nil || loaded.Fingerprint != key.Fingerprint {
		t.Fatalf("load key mismatch: %v", err)
	}
	pub, err := LoadPublicKeyFile(pubPath)
	if err != nil || !bytes.Equal(pub, key.PublicKey) {
		t.Fatalf("load pub mismatch: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(seedPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("seed mode = %o", info.Mode().Perm())
		}
		if err := os.Chmod(seedPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyFile(seedPath); err == nil {
			t.Fatal("world-readable seed must be refused")
		}
		if err := os.Chmod(seedPath, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "seed-link")
		if err := os.Symlink(seedPath, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyFile(link); err == nil {
			t.Fatal("symlink seed must be refused")
		}
	}

	ledger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	chainID := ChainID(key.PublicKey, "machine-1")
	if _, err := ledger.EnsureMeta(chainID, key.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.EnsureMeta(ChainID(key.PublicKey, "machine-2"), key.Fingerprint); err == nil {
		t.Fatal("different machine chain id must be refused")
	}
	env := records.Envelope{
		RecordType: records.RecordEvent, SchemaVersion: records.SchemaVersion,
		RunID: "run_0123456789", RecordID: "rec_0123456789abcdef",
		ObservedAt: "2026-12-30T12:00:00.000Z",
		Endpoint:   records.Endpoint{MachineID: "machine-1", Hostname: "host", UserEmail: "u@example.com"},
		Redaction:  records.Redaction{Status: "redacted", RawContentIncluded: false},
		Data:       json.RawMessage(`{"eventId":"evt_1","input":"redacted"}`),
	}
	if _, err := ledger.AppendRecord(env); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.AppendDecision("agent", "Bash", "write", "block", "class:dangerous", "paste.rs", time.Date(2026, 12, 30, 12, 0, 1, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	cp, created, err := ledger.EnsureCheckpoint(key, time.Date(2026, 12, 30, 12, 0, 2, 0, time.UTC))
	if err != nil || !created || cp == nil || cp.RowCount != 2 || cp.CheckpointSeq != 1 {
		t.Fatalf("checkpoint create wrong: cp=%+v created=%v err=%v", cp, created, err)
	}
	same, createdAgain, err := ledger.EnsureCheckpoint(key, time.Date(2026, 12, 30, 12, 0, 3, 0, time.UTC))
	if err != nil || createdAgain || same == nil || same.CheckpointID != cp.CheckpointID {
		t.Fatalf("same-head checkpoint must be idempotent: %+v %v %v", same, createdAgain, err)
	}
	if _, err := ledger.AppendDecision("agent", "Read", "read", "allow", "class:read", "", time.Date(2026, 12, 30, 12, 0, 4, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	cp2, created, err := ledger.EnsureCheckpoint(key, time.Date(2026, 12, 30, 12, 0, 5, 0, time.UTC))
	if err != nil || !created || cp2.CheckpointSeq != 2 || cp2.PreviousCheckpointID == nil ||
		*cp2.PreviousCheckpointID != cp.CheckpointID || cp2.PreviousRowCount == nil || *cp2.PreviousRowCount != 2 {
		t.Fatalf("second checkpoint link wrong: %+v %v %v", cp2, created, err)
	}
	res, err := ledger.Verify(key.PublicKey)
	if err != nil || !res.OK || res.Entries != 3 || res.Checkpoints != 2 || res.LastSeq != 3 {
		t.Fatalf("verify wrong: %+v err=%v", res, err)
	}
	status, err := ledger.Status()
	if err != nil || status.PendingEntries != 3 || status.PendingCheckpoints != 2 {
		t.Fatalf("status wrong: %+v err=%v", status, err)
	}
	// Tamper with an entry in SQLite; Verify must fail closed.
	if _, err := ledger.db.Exec(`UPDATE chain_entries SET action = 'tampered' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	bad, err := ledger.Verify(key.PublicKey)
	if err != nil || bad.OK || len(bad.Errors) == 0 {
		t.Fatalf("tampered ledger must fail verification: %+v err=%v", bad, err)
	}
}

func signTestReceipt(t *testing.T, collectorKey *apcrypto.SignKeyPair, r CollectorReceipt) CollectorReceipt {
	t.Helper()
	idMap, err := canonicalJSON(receiptFieldsMap(&r, false))
	if err != nil {
		t.Fatal(err)
	}
	r.ReceiptID = "rcpt_" + sha256Hex(idMap)[:32]
	r.CollectorKeyFingerprint = KeyFingerprint(collectorKey.PublicBytes())
	idMap, err = canonicalJSON(receiptFieldsMap(&r, false))
	if err != nil {
		t.Fatal(err)
	}
	r.ReceiptID = "rcpt_" + sha256Hex(idMap)[:32]
	msg, err := canonicalJSON(receiptFieldsMap(&r, true))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := collectorKey.Sign([]byte(CollectorReceiptFormat + "|" + msg))
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	return r
}

func TestDirectShipRetriesAndFailureState(t *testing.T) {
	dir := t.TempDir()
	sensorKey, err := WriteKeyPair(filepath.Join(dir, DefaultSeedName), filepath.Join(dir, DefaultPublicName))
	if err != nil {
		t.Fatal(err)
	}
	collectorKey, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	chainID := ChainID(sensorKey.PublicKey, "machine-1")
	if _, err := ledger.EnsureMeta(chainID, sensorKey.Fingerprint); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := ledger.AppendDecision("agent", "Bash", "write", "allow", "class:write", "", time.Unix(1700000000+int64(i), 0).UTC()); err != nil {
			t.Fatal(err)
		}
	}

	var mu sync.Mutex
	storedEntries := 0
	storedHead := Genesis
	storedCheckpoints := 0
	failEntries := 1
	hardConflict := false
	var batchCount, checkpointCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer sensor-write-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body []byte
		body, _ = io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/entries") {
			batchCount++
			if hardConflict {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"entries batch forks stored head"}`))
				return
			}
			if failEntries > 0 {
				failEntries--
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"temporary"}`))
				return
			}
			var batch AuditBatch
			if err := json.Unmarshal(body, &batch); err != nil {
				t.Errorf("batch json: %v", err)
				w.WriteHeader(422)
				return
			}
			fields := BatchFields{
				Format: batch.Format, ChainID: batch.ChainID,
				FirstSeq: batch.FirstSeq, LastSeq: batch.LastSeq,
				FirstPrevHash: batch.FirstPrevHash, LastEntryHash: batch.LastEntryHash,
				RowCount: batch.RowCount, Entries: batch.Entries,
				ServerKeyFingerprint: batch.ServerKeyFingerprint,
			}
			msg, err := fields.message()
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			sig, err := base64.StdEncoding.DecodeString(batch.Signature)
			if err != nil || apcrypto.VerifySign(apcrypto.MLDSA65, sensorKey.PublicKey, msg, sig) != nil {
				t.Errorf("batch signature invalid")
				w.WriteHeader(422)
				return
			}
			if batch.ChainID != chainID || batch.ServerKeyFingerprint != sensorKey.Fingerprint ||
				batch.FirstPrevHash != storedHead {
				t.Errorf("batch identity/head mismatch")
				w.WriteHeader(409)
				return
			}
			if err := verifyEntriesShape(batch.Entries, chainID); err != nil {
				t.Errorf("batch chain invalid: %v", err)
				w.WriteHeader(409)
				return
			}
			storedEntries += len(batch.Entries)
			storedHead = batch.LastEntryHash
			fs, ls := batch.FirstSeq, batch.LastSeq
			receipt := signTestReceipt(t, collectorKey, CollectorReceipt{
				Format: CollectorReceiptFormat, CollectorID: "collector_test", ChainID: chainID,
				Kind: "entries", FirstSeq: &fs, LastSeq: &ls, RowCount: storedEntries,
				HeadHash: storedHead, Storage: ReceiptStorage{Backend: "dir", URI: "/mem/entries"},
				StoredAt: "2026-12-30T12:00:00.000Z",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"receipt": receipt, "duplicate": false})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/checkpoints") {
			checkpointCount++
			var cp CheckpointArtifact
			if err := json.Unmarshal(body, &cp); err != nil {
				t.Errorf("checkpoint json: %v", err)
				w.WriteHeader(422)
				return
			}
			if err := VerifyCheckpointArtifact(sensorKey.PublicKey, &cp); err != nil ||
				cp.ChainID != chainID || cp.RowCount != storedEntries || cp.HeadHash != storedHead {
				t.Errorf("checkpoint invalid: %v", err)
				w.WriteHeader(409)
				return
			}
			storedCheckpoints++
			cid := cp.CheckpointID
			receipt := signTestReceipt(t, collectorKey, CollectorReceipt{
				Format: CollectorReceiptFormat, CollectorID: "collector_test", ChainID: chainID,
				Kind: "checkpoint", RowCount: cp.RowCount, HeadHash: cp.HeadHash,
				CheckpointID: &cid, Storage: ReceiptStorage{Backend: "dir", URI: "/mem/cp"},
				StoredAt: "2026-12-30T12:00:00.000Z",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"receipt": receipt, "duplicate": false})
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	client, err := NewCollectorClient(CollectorClientConfig{
		URL: srv.URL, WriteToken: "sensor-write-token", CollectorPublicKey: collectorKey.PublicBytes(),
		BatchRows: 2, MaxAttempts: 2, BaseBackoff: 20 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	res, err := Ship(context.Background(), ledger, sensorKey, client, ShipOptions{
		Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.EntriesDelivered != 3 || res.BatchesAcked != 2 || res.CheckpointsDelivered != 1 ||
		res.PendingEntries != 0 || res.PendingCheckpoints != 0 || !res.CheckpointCreated {
		t.Fatalf("ship result wrong: %+v", res)
	}
	mu.Lock()
	if storedEntries != 3 || storedCheckpoints != 1 || batchCount != 3 || checkpointCount != 1 {
		t.Fatalf("server stored wrong: entries=%d cp=%d batches=%d cpCalls=%d", storedEntries, storedCheckpoints, batchCount, checkpointCount)
	}
	if failEntries != 0 {
		t.Fatalf("expected one retry, failEntries=%d", failEntries)
	}
	// Second ship has nothing pending and must not duplicate.
	beforeBatches := batchCount
	res2, err := Ship(context.Background(), ledger, sensorKey, client, ShipOptions{
		Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if res2.EntriesDelivered != 0 || res2.CheckpointsDelivered != 0 || res2.PendingEntries != 0 {
		t.Fatalf("second ship should be empty: %+v", res2)
	}
	mu.Lock()
	if batchCount != beforeBatches {
		t.Fatalf("empty ship sent batches: %d -> %d", beforeBatches, batchCount)
	}
	// Hard conflict leaves pending entries + persisted failure/backoff.
	if _, err := ledger.AppendDecision("agent", "Bash", "write", "block", "class:dangerous", "", time.Unix(1700000100, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	hardConflict = true
	mu.Unlock()
	failRes, err := Ship(context.Background(), ledger, sensorKey, client, ShipOptions{
		Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err == nil {
		t.Fatal("hard 409 must fail")
	}
	if failRes.PendingEntries != 1 {
		t.Fatalf("pending after failure = %d", failRes.PendingEntries)
	}
	status, err := ledger.Status()
	if err != nil || status.ShipFailures != 1 || !strings.Contains(status.ShipLastError, "409") ||
		status.ShipNextAttemptMS <= now.UnixMilli() || status.PendingEntries != 1 {
		t.Fatalf("failure state wrong: %+v err=%v", status, err)
	}
	deferred, err := Ship(context.Background(), ledger, sensorKey, client, ShipOptions{
		Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil || !deferred.Deferred {
		t.Fatalf("backoff should defer: %+v err=%v", deferred, err)
	}
	mu.Lock()
	hardConflict = false
	mu.Unlock()
	caughtUp, err := Ship(context.Background(), ledger, sensorKey, client, ShipOptions{
		IgnoreBackoff: true, Now: func() time.Time { return now },
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil || caughtUp.EntriesDelivered != 1 || caughtUp.PendingEntries != 0 {
		t.Fatalf("forced catch-up wrong: %+v err=%v", caughtUp, err)
	}
	status, _ = ledger.Status()
	if status.ShipFailures != 0 || status.ShipLastError != "" || status.ShipNextAttemptMS != 0 {
		t.Fatalf("failure state not cleared: %+v", status)
	}

	// Receipt tampering is rejected fail-closed.
	fs, ls := 1, 1
	good := signTestReceipt(t, collectorKey, CollectorReceipt{
		Format: CollectorReceiptFormat, CollectorID: "collector_test", ChainID: chainID,
		Kind: "entries", FirstSeq: &fs, LastSeq: &ls, RowCount: 1, HeadHash: storedHead,
		Storage:  ReceiptStorage{Backend: "dir", URI: "/mem/entries"},
		StoredAt: "2026-12-30T12:00:00.000Z",
	})
	if err := VerifyCollectorReceipt(collectorKey.PublicBytes(), &good); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}
	tampered := good
	tampered.RowCount++
	if err := VerifyCollectorReceipt(collectorKey.PublicBytes(), &tampered); err == nil {
		t.Fatal("tampered receipt must be rejected")
	}
	wrongKey, _ := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err := VerifyCollectorReceipt(wrongKey.PublicBytes(), &good); err == nil {
		t.Fatal("wrong collector key must be rejected")
	}
}

func TestCollectorConfigValidation(t *testing.T) {
	dir := t.TempDir()
	collectorKey, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "collector.pub")
	tokPath := filepath.Join(dir, "collector-write.token")
	if err := os.WriteFile(pubPath, collectorKey.PublicBytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokPath, []byte("sensor-write-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(CollectorURLEnv, "http://127.0.0.1:8789")
	t.Setenv(CollectorWriteTokenFileEnv, tokPath)
	t.Setenv(CollectorPublicKeyFileEnv, pubPath)
	cfg, err := LoadCollectorClientConfig(dir)
	if err != nil || !strings.HasPrefix(cfg.URL, "http://127.0.0.1:8789") {
		t.Fatalf("config wrong: %+v err=%v", cfg, err)
	}
	t.Setenv(CollectorURLEnv, "http://collector.example")
	if _, err := LoadCollectorClientConfig(dir); err == nil {
		t.Fatal("non-loopback plaintext must be refused")
	}
	t.Setenv(CollectorAllowPlaintextEnv, "1")
	if _, err := LoadCollectorClientConfig(dir); err != nil {
		t.Fatalf("explicit plaintext dev flag should allow: %v", err)
	}
	t.Setenv(CollectorURLEnv, "https://user:pass@collector.example")
	if _, err := LoadCollectorClientConfig(dir); err == nil {
		t.Fatal("URL credentials must be refused")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tokPath, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv(CollectorURLEnv, "https://collector.example")
		if _, err := LoadCollectorClientConfig(dir); err == nil {
			t.Fatal("world-readable token must be refused")
		}
	}
}
