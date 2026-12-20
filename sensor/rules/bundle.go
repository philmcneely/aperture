package rules

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

const (
	// BundleFormat identifies signed rule-catalog distribution bundles.
	BundleFormat = "aperture-rule-bundle-v1"
	// MaxBundleBytes bounds local/remote rule bundle payloads.
	MaxBundleBytes = 4 * 1024 * 1024
	maxBundleRules = 500
)

// Bundle is a verified signed rule catalog. Generation is strictly monotonic
// per sensor; sensors persist the applied generation/digest to reject rollback.
type Bundle struct {
	Format     string `json:"format"`
	Generation int64  `json:"generation"`
	CreatedAt  string `json:"createdAt"`
	Rules      []Rule `json:"rules"`
	Digest     string `json:"digest"`
	Signature  string `json:"signature"`
}

// CanonicalJSON renders sorted-key compact JSON matching server/src/rules/bundle.ts.
// Undefined values do not exist in JSON; arrays preserve order; map keys sort.
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeJSONString(buf, x)
	case json.Number:
		buf.WriteString(x.String())
	case int:
		buf.WriteString(strconv.Itoa(x))
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
	case float64:
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(raw)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(raw)
	}
	return nil
}

// writeJSONString matches JavaScript JSON.stringify string escaping: escape
// quotes/backslashes/control chars; emit non-ASCII characters literally.
func writeJSONString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// BundleSigningBytes returns the canonical payload bytes covered by the
// bundle digest and ML-DSA-65 signature.
func BundleSigningBytes(format string, generation int64, createdAt string, rules []any) ([]byte, error) {
	payload := map[string]any{
		"format":     format,
		"generation": generation,
		"createdAt":  createdAt,
		"rules":      rules,
	}
	return CanonicalJSON(payload)
}

// SignBundle builds a signed bundle from validated rules using a 32-byte
// ML-DSA-65 seed. Primarily used by tests/tools; production signing happens
// on the server.
func SignBundle(seed []byte, generation int64, createdAt string, rules []Rule) (*Bundle, []byte, error) {
	if len(seed) != 32 {
		return nil, nil, fmt.Errorf("rule bundle signing seed must be 32 bytes")
	}
	sorted := append([]Rule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	if _, err := NewEngine(sorted); err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(sorted)
	if err != nil {
		return nil, nil, err
	}
	var anyRules []any
	if err := json.Unmarshal(raw, &anyRules); err != nil {
		return nil, nil, err
	}
	canonical, err := BundleSigningBytes(BundleFormat, generation, createdAt, anyRules)
	if err != nil {
		return nil, nil, err
	}
	sum := sha512.Sum512(canonical)
	digest := hex.EncodeToString(sum[:])
	kp, err := apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, seed)
	if err != nil {
		return nil, nil, err
	}
	sig, err := kp.Sign(canonical)
	if err != nil {
		return nil, nil, err
	}
	b := &Bundle{
		Format: BundleFormat, Generation: generation, CreatedAt: createdAt,
		Rules: sorted, Digest: digest,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	encoded, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return b, append(encoded, '\n'), nil
}

// ParseBundle strictly validates a signed rule bundle and verifies its
// SHA-512 digest and ML-DSA-65 signature against trustedPub. Fail-closed:
// missing trust key, unknown fields, invalid rules, digest mismatch, and
// bad signatures are all errors.
func ParseBundle(data []byte, trustedPub []byte) (*Bundle, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("rule bundle: empty payload")
	}
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("rule bundle: exceeds %d-byte limit", MaxBundleBytes)
	}
	if len(trustedPub) == 0 {
		return nil, fmt.Errorf("rule bundle: trusted ML-DSA-65 public key required")
	}
	var wire struct {
		Format     string            `json:"format"`
		Generation int64             `json:"generation"`
		CreatedAt  string            `json:"createdAt"`
		Rules      []json.RawMessage `json:"rules"`
		Digest     string            `json:"digest"`
		Signature  string            `json:"signature"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return nil, fmt.Errorf("rule bundle: invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("rule bundle: trailing data")
	}
	if wire.Format != BundleFormat {
		return nil, fmt.Errorf("rule bundle: unsupported format %q", wire.Format)
	}
	if wire.Generation < 1 || wire.Generation > 2_147_483_647 {
		return nil, fmt.Errorf("rule bundle: generation must be a positive integer")
	}
	if _, err := time.Parse(time.RFC3339Nano, wire.CreatedAt); err != nil {
		return nil, fmt.Errorf("rule bundle: invalid createdAt: %w", err)
	}
	if len(wire.Rules) == 0 || len(wire.Rules) > maxBundleRules {
		return nil, fmt.Errorf("rule bundle: rules must contain 1..%d entries", maxBundleRules)
	}
	if len(wire.Digest) != 128 || strings.ToLower(wire.Digest) != wire.Digest {
		return nil, fmt.Errorf("rule bundle: digest must be 128 lowercase hex characters")
	}
	if wire.Signature == "" || len(wire.Signature) > 8192 {
		return nil, fmt.Errorf("rule bundle: signature required")
	}
	rawAny := make([]any, 0, len(wire.Rules))
	rules := make([]Rule, 0, len(wire.Rules))
	seen := map[string]bool{}
	for i, raw := range wire.Rules {
		var anyRule any
		if err := json.Unmarshal(raw, &anyRule); err != nil {
			return nil, fmt.Errorf("rule bundle: rules[%d]: %w", i, err)
		}
		rawAny = append(rawAny, anyRule)
		r, err := CompileRuleJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("rule bundle: rules[%d]: %w", i, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule bundle: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		rules = append(rules, r)
	}
	canonical, err := BundleSigningBytes(wire.Format, wire.Generation, wire.CreatedAt, rawAny)
	if err != nil {
		return nil, fmt.Errorf("rule bundle: canonical payload: %w", err)
	}
	sum := sha512.Sum512(canonical)
	gotDigest := hex.EncodeToString(sum[:])
	if gotDigest != wire.Digest {
		return nil, fmt.Errorf("rule bundle: digest does not match payload")
	}
	sig, err := base64.StdEncoding.DecodeString(wire.Signature)
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("rule bundle: signature is not valid base64")
	}
	if err := apcrypto.VerifySign(apcrypto.MLDSA65, trustedPub, canonical, sig); err != nil {
		return nil, fmt.Errorf("rule bundle: signature invalid: %w", err)
	}
	if _, err := NewEngine(rules); err != nil {
		return nil, fmt.Errorf("rule bundle: invalid rule set: %w", err)
	}
	return &Bundle{
		Format: wire.Format, Generation: wire.Generation, CreatedAt: wire.CreatedAt,
		Rules: rules, Digest: wire.Digest, Signature: wire.Signature,
	}, nil
}

// LoadBundleFile reads a bounded regular file (never a symlink) and verifies it.
func LoadBundleFile(path string, trustedPub []byte) (*Bundle, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("rule bundle path must be a regular file")
	}
	if info.Size() > MaxBundleBytes {
		return nil, nil, fmt.Errorf("rule bundle exceeds %d-byte limit", MaxBundleBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	b, err := ParseBundle(data, trustedPub)
	if err != nil {
		return nil, nil, err
	}
	return b, data, nil
}

// WriteBundleFile atomically writes a verified bundle with mode 0600.
func WriteBundleFile(path string, data []byte) error {
	if len(data) > MaxBundleBytes {
		return fmt.Errorf("rule bundle exceeds %d-byte limit", MaxBundleBytes)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite non-regular rule bundle path")
		}
	}
	tmp, err := os.CreateTemp(dir, ".aperture-rules-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// CheckBundleMonotonic enforces monotonic generation/rollback protection.
// Same generation + same digest is an idempotent no-op; lower generation or a
// same-generation digest change is rejected.
func CheckBundleMonotonic(generation int64, digest string, prevGeneration int64, prevDigest string) (apply bool, err error) {
	if generation < 1 {
		return false, fmt.Errorf("rule bundle generation must be positive")
	}
	if prevGeneration == 0 {
		return true, nil
	}
	if generation > prevGeneration {
		return true, nil
	}
	if generation == prevGeneration && digest == prevDigest {
		return false, nil
	}
	if generation < prevGeneration {
		return false, fmt.Errorf("rule bundle rollback rejected: generation %d is older than applied generation %d", generation, prevGeneration)
	}
	return false, fmt.Errorf("rule bundle generation %d conflicts with applied digest", generation)
}
