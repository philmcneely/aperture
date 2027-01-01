package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

// Genesis is the prevHash for the first sensor chain entry.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

const (
	AuditBatchFormat       = "aperture-audit-batch-v1"
	AuditCheckpointFormat  = "aperture-audit-checkpoint-v2"
	CollectorReceiptFormat = "aperture-collector-receipt-v1"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func encodeJSONString(s string) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

func canonicalize(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case string:
		return encodeJSONString(x)
	case json.Number:
		return x.String(), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			s, err := canonicalize(item)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			ks, err := encodeJSONString(k)
			if err != nil {
				return "", err
			}
			vs, err := canonicalize(x[k])
			if err != nil {
				return "", err
			}
			parts = append(parts, ks+":"+vs)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var normalized any
		if err := dec.Decode(&normalized); err != nil {
			return "", err
		}
		return canonicalize(normalized)
	}
}

// canonicalJSON renders recursively sorted-key compact JSON matching the
// server's `canonical` helper (TS).
func canonicalJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return "", err
	}
	return canonicalize(normalized)
}

func parseDetail(raw json.RawMessage) (any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var detail any
	if err := dec.Decode(&detail); err != nil {
		return nil, err
	}
	return detail, nil
}

// Entry is one chained sensor ledger entry, wire-compatible with the
// server audit entry shape (seq/id/ts/actor/action/target/detail/prevHash/entryHash).
type Entry struct {
	Seq       int             `json:"seq"`
	ID        string          `json:"id"`
	TS        string          `json:"ts"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	PrevHash  string          `json:"prevHash"`
	EntryHash string          `json:"entryHash"`
}

// ComputeEntryHash recomputes SHA-256(prevHash + canonicalJSON(fields)),
// matching server audit chain semantics.
func ComputeEntryHash(prevHash, id, ts, actor, action, target string, detail json.RawMessage) (string, error) {
	d, err := parseDetail(detail)
	if err != nil {
		return "", err
	}
	msg, err := canonicalJSON(map[string]any{
		"id": id, "ts": ts, "actor": actor, "action": action, "target": target, "detail": d,
	})
	if err != nil {
		return "", err
	}
	return sha256Hex(prevHash + msg), nil
}

// BatchFields is the signed server/collector batch envelope fields.
type BatchFields struct {
	Format               string  `json:"format"`
	ChainID              string  `json:"chainId"`
	FirstSeq             int     `json:"firstSeq"`
	LastSeq              int     `json:"lastSeq"`
	FirstPrevHash        string  `json:"firstPrevHash"`
	LastEntryHash        string  `json:"lastEntryHash"`
	RowCount             int     `json:"rowCount"`
	Entries              []Entry `json:"entries"`
	ServerKeyFingerprint string  `json:"serverKeyFingerprint"`
}

// AuditBatch is a signed batch envelope.
type AuditBatch struct {
	Format               string  `json:"format"`
	ChainID              string  `json:"chainId"`
	FirstSeq             int     `json:"firstSeq"`
	LastSeq              int     `json:"lastSeq"`
	FirstPrevHash        string  `json:"firstPrevHash"`
	LastEntryHash        string  `json:"lastEntryHash"`
	RowCount             int     `json:"rowCount"`
	Entries              []Entry `json:"entries"`
	ServerKeyFingerprint string  `json:"serverKeyFingerprint"`
	Signature            string  `json:"signature"`
}

func (b BatchFields) message() ([]byte, error) {
	msg, err := canonicalJSON(b)
	if err != nil {
		return nil, err
	}
	return []byte(AuditBatchFormat + "|" + msg), nil
}

// BuildAuditBatch signs a batch of ledger entries (must be contiguous and
// link from firstPrevHash) with the sensor chain key.
func BuildAuditBatch(key *Key, chainID string, entries []Entry) (*AuditBatch, error) {
	if key == nil || len(entries) == 0 {
		return nil, fmt.Errorf("chain: signing key and non-empty entries required")
	}
	first := entries[0]
	last := entries[len(entries)-1]
	for i := range entries {
		if i > 0 && entries[i].PrevHash != entries[i-1].EntryHash {
			return nil, fmt.Errorf("chain: entries do not form a contiguous hash chain")
		}
	}
	fields := BatchFields{
		Format:               AuditBatchFormat,
		ChainID:              chainID,
		FirstSeq:             first.Seq,
		LastSeq:              last.Seq,
		FirstPrevHash:        first.PrevHash,
		LastEntryHash:        last.EntryHash,
		RowCount:             len(entries),
		Entries:              entries,
		ServerKeyFingerprint: key.Fingerprint,
	}
	msg, err := fields.message()
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(msg)
	if err != nil {
		return nil, err
	}
	return &AuditBatch{
		Format: fields.Format, ChainID: fields.ChainID,
		FirstSeq: fields.FirstSeq, LastSeq: fields.LastSeq,
		FirstPrevHash: fields.FirstPrevHash, LastEntryHash: fields.LastEntryHash,
		RowCount: fields.RowCount, Entries: fields.Entries,
		ServerKeyFingerprint: fields.ServerKeyFingerprint,
		Signature:            base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// CheckpointFields is the signed v2 checkpoint payload (excluding format/signature).
type CheckpointFields struct {
	Version              int     `json:"version"`
	ChainID              string  `json:"chainId"`
	CheckpointSeq        int     `json:"checkpointSeq"`
	CheckpointID         string  `json:"checkpointId"`
	HeadHash             string  `json:"headHash"`
	HeadSeq              int     `json:"headSeq"`
	RowCount             int     `json:"rowCount"`
	PreviousCheckpointID *string `json:"previousCheckpointId"`
	PreviousHeadHash     *string `json:"previousHeadHash"`
	PreviousRowCount     *int    `json:"previousRowCount"`
	CreatedAt            string  `json:"createdAt"`
	KeyFingerprint       string  `json:"keyFingerprint"`
	Algorithm            string  `json:"algorithm"`
}

// CheckpointArtifact is the signed checkpoint envelope sent to collector.
type CheckpointArtifact struct {
	Format string `json:"format"`
	CheckpointFields
	Signature string `json:"signature"`
}

// CheckpointIDFor derives the deterministic checkpoint id.
func CheckpointIDFor(chainID string, seq int, headHash string, rowCount int) string {
	return "ckpt_" + sha256Hex(fmt.Sprintf("%s|%d|%s|%d", chainID, seq, headHash, rowCount))[:32]
}

// CheckpointV2Message builds the exact signed checkpoint message.
func CheckpointV2Message(c CheckpointFields) ([]byte, error) {
	msg, err := canonicalJSON(map[string]any{
		"version":              c.Version,
		"chainId":              c.ChainID,
		"checkpointSeq":        c.CheckpointSeq,
		"checkpointId":         c.CheckpointID,
		"headHash":             c.HeadHash,
		"headSeq":              c.HeadSeq,
		"rowCount":             c.RowCount,
		"previousCheckpointId": ptrValue(c.PreviousCheckpointID),
		"previousHeadHash":     ptrValue(c.PreviousHeadHash),
		"previousRowCount":     ptrIntValue(c.PreviousRowCount),
		"createdAt":            c.CreatedAt,
		"keyFingerprint":       c.KeyFingerprint,
		"algorithm":            c.Algorithm,
	})
	if err != nil {
		return nil, err
	}
	return []byte(AuditCheckpointFormat + "|" + msg), nil
}

func ptrValue(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func ptrIntValue(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

// BuildCheckpoint signs a v2 checkpoint for the supplied snapshot.
func BuildCheckpoint(key *Key, chainID string, seq int, headHash string, headSeq, rowCount int, prev *CheckpointFields, createdAt time.Time) (*CheckpointArtifact, error) {
	if key == nil {
		return nil, fmt.Errorf("chain: signing key required")
	}
	id := CheckpointIDFor(chainID, seq, headHash, rowCount)
	fields := CheckpointFields{
		Version: 2, ChainID: chainID, CheckpointSeq: seq, CheckpointID: id,
		HeadHash: headHash, HeadSeq: headSeq, RowCount: rowCount,
		CreatedAt:      createdAt.UTC().Format(time.RFC3339Nano),
		KeyFingerprint: key.Fingerprint, Algorithm: "ML-DSA-65",
	}
	if prev != nil {
		pid := prev.CheckpointID
		ph := prev.HeadHash
		pr := prev.RowCount
		fields.PreviousCheckpointID = &pid
		fields.PreviousHeadHash = &ph
		fields.PreviousRowCount = &pr
	}
	msg, err := CheckpointV2Message(fields)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(msg)
	if err != nil {
		return nil, err
	}
	return &CheckpointArtifact{
		Format: AuditCheckpointFormat, CheckpointFields: fields,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyCheckpointArtifact verifies a v2 checkpoint signature/fingerprint/id.
func VerifyCheckpointArtifact(publicKey []byte, c *CheckpointArtifact) error {
	if c == nil {
		return fmt.Errorf("checkpoint missing")
	}
	if c.Format != AuditCheckpointFormat || c.Version != 2 || c.Algorithm != "ML-DSA-65" {
		return fmt.Errorf("checkpoint format invalid")
	}
	if c.KeyFingerprint != KeyFingerprint(publicKey) {
		return fmt.Errorf("checkpoint key fingerprint mismatch")
	}
	if c.CheckpointID != CheckpointIDFor(c.ChainID, c.CheckpointSeq, c.HeadHash, c.RowCount) {
		return fmt.Errorf("checkpoint id mismatch")
	}
	msg, err := CheckpointV2Message(c.CheckpointFields)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("checkpoint signature base64 invalid")
	}
	return apcrypto.VerifySign(apcrypto.MLDSA65, publicKey, msg, sig)
}

// ReceiptStorage mirrors collector receipt storage metadata.
type ReceiptStorage struct {
	Backend   string  `json:"backend"`
	URI       string  `json:"uri"`
	VersionID *string `json:"versionId,omitempty"`
	ETag      *string `json:"etag,omitempty"`
}

// CollectorReceipt mirrors aperture-collector-receipt-v1.
type CollectorReceipt struct {
	Format                  string         `json:"format"`
	ReceiptID               string         `json:"receiptId"`
	CollectorID             string         `json:"collectorId"`
	ChainID                 string         `json:"chainId"`
	Kind                    string         `json:"kind"`
	FirstSeq                *int           `json:"firstSeq"`
	LastSeq                 *int           `json:"lastSeq"`
	RowCount                int            `json:"rowCount"`
	HeadHash                string         `json:"headHash"`
	CheckpointID            *string        `json:"checkpointId"`
	Storage                 ReceiptStorage `json:"storage"`
	StoredAt                string         `json:"storedAt"`
	CollectorKeyFingerprint string         `json:"collectorKeyFingerprint"`
	Signature               string         `json:"signature"`
}

func receiptFieldsMap(r *CollectorReceipt, includeID bool) map[string]any {
	storage := map[string]any{"backend": r.Storage.Backend, "uri": r.Storage.URI}
	if r.Storage.VersionID != nil {
		storage["versionId"] = *r.Storage.VersionID
	}
	if r.Storage.ETag != nil {
		storage["etag"] = *r.Storage.ETag
	}
	m := map[string]any{
		"collectorId":             r.CollectorID,
		"chainId":                 r.ChainID,
		"kind":                    r.Kind,
		"firstSeq":                ptrIntValue(r.FirstSeq),
		"lastSeq":                 ptrIntValue(r.LastSeq),
		"rowCount":                r.RowCount,
		"headHash":                r.HeadHash,
		"checkpointId":            ptrValue(r.CheckpointID),
		"storage":                 storage,
		"storedAt":                r.StoredAt,
		"collectorKeyFingerprint": r.CollectorKeyFingerprint,
	}
	if includeID {
		m["format"] = r.Format
		m["receiptId"] = r.ReceiptID
	}
	return m
}

// VerifyCollectorReceipt selects the pinned collector key by the receipt's
// collectorKeyFingerprint (rotation window: old and new keys may be pinned).
func VerifyCollectorReceiptWithKeys(collectorPublicKeys [][]byte, r *CollectorReceipt) error {
	if r == nil {
		return fmt.Errorf("receipt missing")
	}
	if r.Format != CollectorReceiptFormat {
		return fmt.Errorf("receipt format invalid")
	}
	for _, key := range collectorPublicKeys {
		if len(key) == 1952 && r.CollectorKeyFingerprint == KeyFingerprint(key) {
			return VerifyCollectorReceipt(key, r)
		}
	}
	return fmt.Errorf("receipt collector key fingerprint not pinned")
}

// VerifyCollectorReceipt validates receipt id, shape, collector fingerprint
// and ML-DSA-65 signature with the pinned collector public key.
func VerifyCollectorReceipt(collectorPublicKey []byte, r *CollectorReceipt) error {
	if r == nil {
		return fmt.Errorf("receipt missing")
	}
	if r.Format != CollectorReceiptFormat {
		return fmt.Errorf("receipt format invalid")
	}
	if r.CollectorKeyFingerprint != KeyFingerprint(collectorPublicKey) {
		return fmt.Errorf("receipt collector key fingerprint mismatch")
	}
	if r.ReceiptID == "" {
		return fmt.Errorf("receipt id missing")
	}
	idMap := receiptFieldsMap(r, false)
	idMsg, err := canonicalJSON(idMap)
	if err != nil {
		return err
	}
	expectedID := "rcpt_" + sha256Hex(idMsg)[:32]
	if r.ReceiptID != expectedID {
		return fmt.Errorf("receipt id mismatch")
	}
	if r.Kind == "entries" {
		if r.FirstSeq == nil || r.LastSeq == nil || r.CheckpointID != nil || *r.FirstSeq > *r.LastSeq {
			return fmt.Errorf("entries receipt fields invalid")
		}
	} else if r.Kind == "checkpoint" {
		if r.CheckpointID == nil || *r.CheckpointID == "" || r.FirstSeq != nil || r.LastSeq != nil {
			return fmt.Errorf("checkpoint receipt fields invalid")
		}
	} else {
		return fmt.Errorf("receipt kind invalid")
	}
	msg, err := canonicalJSON(receiptFieldsMap(r, true))
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return fmt.Errorf("receipt signature base64 invalid")
	}
	return apcrypto.VerifySign(apcrypto.MLDSA65, collectorPublicKey, []byte(CollectorReceiptFormat+"|"+msg), sig)
}
