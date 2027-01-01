package chain

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

func b64(bytes []byte) string { return base64.StdEncoding.EncodeToString(bytes) }

func TestRotateKeyArchivesOldChainAndLinksNewChain(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	seedPath := filepath.Join(state, DefaultSeedName)
	pubPath := filepath.Join(state, DefaultPublicName)
	oldKey, err := WriteKeyPair(seedPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	oldChainID := ChainID(oldKey.PublicKey, "machine-rotation-test")
	if _, err := ledger.EnsureMeta(oldChainID, oldKey.Fingerprint); err != nil {
		t.Fatal(err)
	}
	entry, err := ledger.Append(EntryInput{
		ID: "before-rotation", Actor: "sensor:test", Action: "record.test", Target: "test",
		Detail: map[string]any{"n": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.EnsureCheckpoint(oldKey, time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	result, err := RotateKey(state, seedPath, pubPath, "machine-rotation-test", now)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if result.PreviousChainID != oldChainID || result.PreviousHeadHash != entry.EntryHash ||
		result.PreviousSignerFingerprint != oldKey.Fingerprint {
		t.Fatalf("rotation previous metadata wrong: %+v", result)
	}
	if result.NewChainID == oldChainID || result.NewSignerFingerprint == oldKey.Fingerprint {
		t.Fatalf("rotation did not change chain/key namespace: %+v", result)
	}
	if _, err := os.Stat(filepath.Join(result.ArchivedDir, "chain.db")); err != nil {
		t.Fatalf("archived chain db missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(result.ArchivedDir, DefaultSeedName)); err != nil {
		t.Fatalf("archived seed missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(result.ArchivedDir, DefaultPublicName)); err != nil {
		t.Fatalf("archived public key missing: %v", err)
	}

	newKey, err := LoadKeyFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if newKey.Fingerprint != result.NewSignerFingerprint {
		t.Fatalf("active seed was not replaced: %s vs %s", newKey.Fingerprint, result.NewSignerFingerprint)
	}
	active, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	activeMeta, err := active.Meta()
	if err != nil {
		t.Fatal(err)
	}
	if activeMeta.ChainID != result.NewChainID || activeMeta.SignerFingerprint != result.NewSignerFingerprint {
		t.Fatalf("active metadata wrong: %+v", activeMeta)
	}
	rec, err := RotationRecordFor(active)
	if err != nil || rec == nil {
		t.Fatalf("rotation record missing: %+v err=%v", rec, err)
	}
	if rec.PreviousChainID != oldChainID || rec.PreviousHeadHash != entry.EntryHash ||
		rec.PreviousSignerFingerprint != oldKey.Fingerprint ||
		rec.Format != "aperture-sensor-chain-rotation-v1" {
		t.Fatalf("rotation record wrong: %+v", rec)
	}
	if activeVerify, err := active.Verify(newKey.PublicKey); err != nil || !activeVerify.OK {
		t.Fatalf("active chain verify failed: %+v err=%v", activeVerify, err)
	}
	if wrongVerify, err := active.Verify(oldKey.PublicKey); err != nil || wrongVerify.OK {
		t.Fatalf("old key must not verify active chain: %+v err=%v", wrongVerify, err)
	}
	archives, err := ListArchivedChains(state)
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives: %+v err=%v", archives, err)
	}
	defer archives[0].Ledger.Close()
	if archives[0].ChainID != oldChainID || archives[0].Key.Fingerprint != oldKey.Fingerprint {
		t.Fatalf("archive identity wrong: %+v", archives[0])
	}
	archVerify, err := archives[0].Ledger.Verify(oldKey.PublicKey)
	if err != nil || !archVerify.OK {
		t.Fatalf("archived chain verify failed: %+v err=%v", archVerify, err)
	}
	if err := VerifyRotationContinuity(active, archives); err != nil {
		t.Fatalf("continuity: %v", err)
	}
	// Downgrade/rollback: restoring the archived old seed into the active slot
	// must be refused rather than silently forking the new chain.
	oldSeedRaw, err := os.ReadFile(filepath.Join(result.ArchivedDir, DefaultSeedName))
	if err != nil {
		t.Fatal(err)
	}
	newSeedRaw, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedPath, oldSeedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	rollbackKey, err := LoadKeyFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	rollbackLedger, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackLedger.EnsureMeta(ChainID(rollbackKey.PublicKey, "machine-rotation-test"), rollbackKey.Fingerprint); err == nil {
		t.Fatal("rollback to archived key must be refused")
	}
	_ = rollbackLedger.Close()
	if err := os.WriteFile(seedPath, newSeedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedCollectorKeySetVerification(t *testing.T) {
	oldKey, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	fs, ls := 1, 1
	makeReceipt := func(k *apcrypto.SignKeyPair) CollectorReceipt {
		receipt := signTestReceipt(t, k, CollectorReceipt{
			Format: CollectorReceiptFormat, CollectorID: "collector_test", ChainID: "sensor-0123456789abcdef-abcdef012345",
			Kind: "entries", FirstSeq: &fs, LastSeq: &ls, RowCount: 1,
			HeadHash: strings.Repeat("a", 64),
			Storage:  ReceiptStorage{Backend: "dir", URI: "/x"}, StoredAt: "2026-12-30T12:00:00.000Z",
		})
		return receipt
	}
	oldReceipt := makeReceipt(oldKey)
	newReceipt := makeReceipt(newKey)
	pinned := [][]byte{oldKey.PublicBytes(), newKey.PublicBytes()}
	if err := VerifyCollectorReceiptWithKeys(pinned, &oldReceipt); err != nil {
		t.Fatalf("historical old-key receipt must verify with pinned set: %v", err)
	}
	if err := VerifyCollectorReceiptWithKeys(pinned, &newReceipt); err != nil {
		t.Fatalf("new-key receipt must verify with pinned set: %v", err)
	}
	if err := VerifyCollectorReceiptWithKeys([][]byte{newKey.PublicBytes()}, &oldReceipt); err == nil {
		t.Fatal("old-key receipt must fail when old key is not pinned")
	}
	unknown, _ := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err := VerifyCollectorReceiptWithKeys(pinned, &CollectorReceipt{
		Format: CollectorReceiptFormat, CollectorID: "collector_unknown",
		ChainID: "sensor-0123456789abcdef-abcdef012345", Kind: "entries",
		FirstSeq: &fs, LastSeq: &ls, RowCount: 1, HeadHash: strings.Repeat("a", 64),
		Storage: ReceiptStorage{Backend: "dir", URI: "/x"}, StoredAt: "2026-12-30T12:00:00.000Z",
		CollectorKeyFingerprint: KeyFingerprint(unknown.PublicBytes()), Signature: "AAAA",
	}); err == nil {
		t.Fatal("unknown collector key must be rejected")
	}
	// Public-key set file accepts one or more base64 keys and raw concatenated keys.
	dir := t.TempDir()
	textPath := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(textPath, []byte("# rotation keys\n"+b64(oldKey.PublicBytes())+"\n"+b64(newKey.PublicBytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadPublicKeysFile(textPath)
	if err != nil || len(keys) != 2 || KeyFingerprint(keys[0]) != KeyFingerprint(oldKey.PublicBytes()) ||
		KeyFingerprint(keys[1]) != KeyFingerprint(newKey.PublicBytes()) {
		t.Fatalf("text key set wrong: %v %v", len(keys), err)
	}
	rawPath := filepath.Join(dir, "keys.bin")
	raw := append(append([]byte{}, oldKey.PublicBytes()...), newKey.PublicBytes()...)
	if err := os.WriteFile(rawPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rawKeys, err := LoadPublicKeysFile(rawPath)
	if err != nil || len(rawKeys) != 2 {
		t.Fatalf("raw key set wrong: %v %v", len(rawKeys), err)
	}
	if _, err := LoadPublicKeyFile(rawPath); err == nil {
		t.Fatal("single-key loader must refuse a multi-key file")
	}
}
