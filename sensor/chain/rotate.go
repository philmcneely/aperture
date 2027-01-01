package chain

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

// ArchiveDirName holds closed sensor chain namespaces after key rotation.
const ArchiveDirName = "chain-archive"

// RotationResult summarizes one sensor chain key rotation.
type RotationResult struct {
	PreviousChainID            string `json:"previousChainId"`
	PreviousSignerFingerprint  string `json:"previousSignerFingerprint"`
	PreviousHeadHash           string `json:"previousHeadHash"`
	PreviousLastSeq            int    `json:"previousLastSeq"`
	PreviousPendingEntries     int    `json:"previousPendingEntries"`
	PreviousPendingCheckpoints int    `json:"previousPendingCheckpoints"`
	ArchivedDir                string `json:"archivedDir"`
	NewChainID                 string `json:"newChainId"`
	NewSignerFingerprint       string `json:"newSignerFingerprint"`
	NewHeadHash                string `json:"newHeadHash"`
	NewLastSeq                 int    `json:"newLastSeq"`
	RotationEntryID            string `json:"rotationEntryId"`
	NewCheckpointID            string `json:"newCheckpointId,omitempty"`
	RotatedAt                  string `json:"rotatedAt"`
}

// RotationRecord is the canonical continuity record stored as the first entry
// of a rotated sensor chain.
type RotationRecord struct {
	Format                    string `json:"format"`
	PreviousChainID           string `json:"previousChainId"`
	PreviousSignerFingerprint string `json:"previousSignerFingerprint"`
	PreviousHeadHash          string `json:"previousHeadHash"`
	PreviousLastSeq           int    `json:"previousLastSeq"`
	RotatedAt                 string `json:"rotatedAt"`
}

// ArchivedChain is a closed sensor chain namespace with its pinned key and ledger.
type ArchivedChain struct {
	ChainID    string
	Dir        string
	SeedPath   string
	PublicPath string
	Key        *Key
	Ledger     *Ledger
	Meta       Meta
}

func writeFile0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func verifyPinnedPublicFile(path string, key *Key) error {
	if key == nil {
		return fmt.Errorf("chain: signing key required")
	}
	keys, err := LoadPublicKeysFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("chain: public key file missing: %s", path)
		}
		return err
	}
	for _, pub := range keys {
		if KeyFingerprint(pub) == key.Fingerprint {
			return nil
		}
	}
	return fmt.Errorf("chain: public key file does not match the signing seed")
}

// RotateKey archives the current local chain namespace (closing it with a
// final old-key checkpoint), creates a new sensor-<newfp>-<machinehash> chain
// with a fresh key, and records a continuity entry linking the old signed head.
// The archived chain keeps its own seed/public key so pending entries and
// checkpoints can still be shipped and historical checkpoints verified.
func RotateKey(stateDir, seedPath, pubPath, machineID string, now time.Time) (RotationResult, error) {
	if strings.TrimSpace(stateDir) == "" {
		return RotationResult{}, fmt.Errorf("chain rotate-key: state directory required")
	}
	if strings.TrimSpace(seedPath) == "" || strings.TrimSpace(pubPath) == "" {
		return RotationResult{}, fmt.Errorf("chain rotate-key: seed and public-key paths are required")
	}
	if strings.TrimSpace(machineID) == "" {
		return RotationResult{}, fmt.Errorf("chain rotate-key: machine id required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	oldKey, err := LoadKeyFile(seedPath)
	if err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: %w", err)
	}
	if _, err := os.Lstat(pubPath); err == nil {
		if err := verifyPinnedPublicFile(pubPath, oldKey); err != nil {
			return RotationResult{}, fmt.Errorf("chain rotate-key: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return RotationResult{}, err
	}
	oldLedger, err := Open(stateDir)
	if err != nil {
		return RotationResult{}, err
	}
	oldOpen := true
	defer func() {
		if oldOpen {
			_ = oldLedger.Close()
		}
	}()
	oldChainID := ChainID(oldKey.PublicKey, machineID)
	if _, err := oldLedger.EnsureMeta(oldChainID, oldKey.Fingerprint); err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: %w", err)
	}
	verify, err := oldLedger.Verify(oldKey.PublicKey)
	if err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: verify old chain: %w", err)
	}
	if !verify.OK {
		return RotationResult{}, fmt.Errorf("chain rotate-key: old chain verification failed: %s", strings.Join(verify.Errors, "; "))
	}
	if _, _, err := oldLedger.EnsureCheckpoint(oldKey, now); err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: final old-key checkpoint: %w", err)
	}
	oldMeta, err := oldLedger.Meta()
	if err != nil {
		return RotationResult{}, err
	}
	oldStatus, err := oldLedger.Status()
	if err != nil {
		return RotationResult{}, err
	}
	archiveRoot := filepath.Join(stateDir, ArchiveDirName)
	archiveDir := filepath.Join(archiveRoot, oldMeta.ChainID)
	if _, err := os.Lstat(archiveDir); err == nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: archive already exists for %s", oldMeta.ChainID)
	} else if !os.IsNotExist(err) {
		return RotationResult{}, err
	}
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return RotationResult{}, err
	}
	if err := oldLedger.SnapshotTo(filepath.Join(archiveDir, "chain.db")); err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: snapshot old chain: %w", err)
	}
	seedRaw := base64.StdEncoding.EncodeToString(oldKey.pair.PrivateSeed()) + "\n"
	if err := writeFile0600(filepath.Join(archiveDir, DefaultSeedName), []byte(seedRaw)); err != nil {
		return RotationResult{}, err
	}
	if err := writeFile0600(filepath.Join(archiveDir, DefaultPublicName), oldKey.PublicKey); err != nil {
		return RotationResult{}, err
	}
	archivedLedger, err := Open(archiveDir)
	if err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: open archive: %w", err)
	}
	archivedKey, err := LoadKeyFile(filepath.Join(archiveDir, DefaultSeedName))
	if err != nil {
		_ = archivedLedger.Close()
		return RotationResult{}, fmt.Errorf("chain rotate-key: archive key: %w", err)
	}
	archivedVerify, err := archivedLedger.Verify(archivedKey.PublicKey)
	if err != nil || !archivedVerify.OK {
		_ = archivedLedger.Close()
		if err != nil {
			return RotationResult{}, fmt.Errorf("chain rotate-key: verify archive: %w", err)
		}
		return RotationResult{}, fmt.Errorf("chain rotate-key: archive verification failed: %s", strings.Join(archivedVerify.Errors, "; "))
	}
	if err := archivedLedger.Close(); err != nil {
		return RotationResult{}, err
	}
	if err := oldLedger.Close(); err != nil {
		return RotationResult{}, err
	}
	oldOpen = false
	for _, p := range []string{
		seedPath, pubPath,
		filepath.Join(stateDir, "chain.db"),
		filepath.Join(stateDir, "chain.db-wal"),
		filepath.Join(stateDir, "chain.db-shm"),
	} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return RotationResult{}, err
		}
	}
	newKey, err := WriteKeyPair(seedPath, pubPath)
	if err != nil {
		return RotationResult{}, fmt.Errorf("chain rotate-key: create new key: %w", err)
	}
	newLedger, err := Open(stateDir)
	if err != nil {
		return RotationResult{}, err
	}
	newOpen := true
	defer func() {
		if newOpen {
			_ = newLedger.Close()
		}
	}()
	newChainID := ChainID(newKey.PublicKey, machineID)
	if _, err := newLedger.EnsureMeta(newChainID, newKey.Fingerprint); err != nil {
		return RotationResult{}, err
	}
	rotatedAt := now.UTC().Format(time.RFC3339Nano)
	detail := map[string]any{
		"format":                    "aperture-sensor-chain-rotation-v1",
		"previousChainId":           oldMeta.ChainID,
		"previousSignerFingerprint": oldKey.Fingerprint,
		"previousHeadHash":          oldMeta.HeadHash,
		"previousLastSeq":           oldMeta.LastSeq,
		"rotatedAt":                 rotatedAt,
	}
	canon, err := canonicalJSON(detail)
	if err != nil {
		return RotationResult{}, err
	}
	entryID := "rot_" + sha256Hex(canon)[:32]
	if _, err := newLedger.Append(EntryInput{
		ID: entryID, TS: rotatedAt, Actor: "sensor:chain", Action: "chain.rotate",
		Target: oldMeta.ChainID, Detail: detail,
	}); err != nil {
		return RotationResult{}, err
	}
	cp, _, err := newLedger.EnsureCheckpoint(newKey, now)
	if err != nil {
		return RotationResult{}, err
	}
	newMeta, err := newLedger.Meta()
	if err != nil {
		return RotationResult{}, err
	}
	if err := newLedger.Close(); err != nil {
		return RotationResult{}, err
	}
	newOpen = false
	result := RotationResult{
		PreviousChainID:            oldMeta.ChainID,
		PreviousSignerFingerprint:  oldKey.Fingerprint,
		PreviousHeadHash:           oldMeta.HeadHash,
		PreviousLastSeq:            oldMeta.LastSeq,
		PreviousPendingEntries:     oldStatus.PendingEntries,
		PreviousPendingCheckpoints: oldStatus.PendingCheckpoints,
		ArchivedDir:                archiveDir,
		NewChainID:                 newChainID,
		NewSignerFingerprint:       newKey.Fingerprint,
		NewHeadHash:                newMeta.HeadHash,
		NewLastSeq:                 newMeta.LastSeq,
		RotationEntryID:            entryID,
		RotatedAt:                  rotatedAt,
	}
	if cp != nil {
		result.NewCheckpointID = cp.CheckpointID
	}
	metaBytes, _ := json.MarshalIndent(map[string]any{
		"format":     "aperture-sensor-chain-rotation-v1",
		"archivedAt": rotatedAt,
		"previous": map[string]any{
			"chainId": oldMeta.ChainID, "signerFingerprint": oldKey.Fingerprint,
			"headHash": oldMeta.HeadHash, "lastSeq": oldMeta.LastSeq,
		},
		"next": map[string]any{
			"chainId": newChainID, "signerFingerprint": newKey.Fingerprint,
			"headHash": newMeta.HeadHash, "lastSeq": newMeta.LastSeq,
			"rotationEntryId": entryID,
		},
	}, "", "  ")
	if err := writeFile0600(filepath.Join(archiveDir, "rotation.json"), append(metaBytes, '\n')); err != nil {
		return RotationResult{}, err
	}
	return result, nil
}

// ListArchivedChains opens every archived sensor chain under stateDir. Callers
// must close each returned Ledger.
func ListArchivedChains(stateDir string) ([]*ArchivedChain, error) {
	root := filepath.Join(stateDir, ArchiveDirName)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "sensor-") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	out := make([]*ArchivedChain, 0, len(names))
	for _, chainID := range names {
		dir := filepath.Join(root, chainID)
		seedPath := filepath.Join(dir, DefaultSeedName)
		pubPath := filepath.Join(dir, DefaultPublicName)
		key, err := LoadKeyFile(seedPath)
		if err != nil {
			return nil, fmt.Errorf("archive %s: %w", chainID, err)
		}
		if err := verifyPinnedPublicFile(pubPath, key); err != nil {
			return nil, fmt.Errorf("archive %s: %w", chainID, err)
		}
		ledger, err := Open(dir)
		if err != nil {
			return nil, fmt.Errorf("archive %s: %w", chainID, err)
		}
		meta, err := ledger.Meta()
		if err != nil {
			_ = ledger.Close()
			return nil, fmt.Errorf("archive %s: %w", chainID, err)
		}
		if meta.ChainID != chainID || meta.SignerFingerprint != key.Fingerprint {
			_ = ledger.Close()
			return nil, fmt.Errorf("archive %s: metadata key/chain mismatch", chainID)
		}
		out = append(out, &ArchivedChain{
			ChainID: chainID, Dir: dir, SeedPath: seedPath, PublicPath: pubPath,
			Key: key, Ledger: ledger, Meta: meta,
		})
	}
	return out, nil
}

// RotationRecordFor reads the continuity record from the first entry of a
// rotated chain, returning nil when the chain did not start with a rotation.
func RotationRecordFor(l *Ledger) (*RotationRecord, error) {
	if l == nil {
		return nil, fmt.Errorf("chain: ledger required")
	}
	entry, err := l.EntryBySeq(1)
	if err != nil {
		return nil, err
	}
	if entry == nil || entry.Action != "chain.rotate" {
		return nil, nil
	}
	var rec RotationRecord
	if err := json.Unmarshal(entry.Detail, &rec); err != nil {
		return nil, fmt.Errorf("chain rotation record malformed: %w", err)
	}
	if rec.Format != "aperture-sensor-chain-rotation-v1" ||
		rec.PreviousChainID == "" || rec.PreviousSignerFingerprint == "" || rec.PreviousHeadHash == "" {
		return nil, fmt.Errorf("chain rotation record invalid")
	}
	return &rec, nil
}

// VerifyRotationContinuity checks that an active rotated chain's first entry
// links to a verified archived chain's signed head (no rollback/downgrade).
func VerifyRotationContinuity(active *Ledger, archived []*ArchivedChain) error {
	rec, err := RotationRecordFor(active)
	if err != nil {
		return err
	}
	if rec == nil {
		if len(archived) > 0 {
			return fmt.Errorf("active chain has no rotation record linking archived chain(s)")
		}
		return nil
	}
	var match *ArchivedChain
	for _, item := range archived {
		if item.ChainID == rec.PreviousChainID {
			match = item
			break
		}
	}
	if match == nil {
		return fmt.Errorf("chain rotation references missing archived chain %s", rec.PreviousChainID)
	}
	verify, err := match.Ledger.Verify(match.Key.PublicKey)
	if err != nil {
		return err
	}
	if !verify.OK {
		return fmt.Errorf("archived previous chain verification failed: %s", strings.Join(verify.Errors, "; "))
	}
	if match.Meta.SignerFingerprint != rec.PreviousSignerFingerprint ||
		match.Meta.HeadHash != rec.PreviousHeadHash ||
		match.Meta.LastSeq != rec.PreviousLastSeq {
		return fmt.Errorf("chain rotation continuity mismatch with archived head")
	}
	meta, err := active.Meta()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(meta.ChainID, "sensor-") {
		return fmt.Errorf("active chain id invalid")
	}
	// A rotation must move to a different signing key and chain namespace.
	if meta.ChainID == rec.PreviousChainID || meta.SignerFingerprint == rec.PreviousSignerFingerprint {
		return fmt.Errorf("chain rotation did not change chain/key namespace")
	}
	return nil
}

// KeyFromSeed derives a sensor chain key from a raw 32-byte ML-DSA-65 seed.
func KeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("seed must be 32 bytes")
	}
	pair, err := apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, seed)
	if err != nil {
		return nil, err
	}
	pub := append([]byte(nil), pair.PublicBytes()...)
	return &Key{pair: pair, PublicKey: pub, Fingerprint: KeyFingerprint(pub)}, nil
}
