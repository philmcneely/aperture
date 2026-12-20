package rules

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

func testBundleRules(t *testing.T) []Rule {
	t.Helper()
	cat, err := LoadCatalog(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Rules) < 3 {
		t.Fatal("expected builtin rules")
	}
	return append([]Rule(nil), cat.Rules[:3]...)
}

func testSeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return seed
}

func testPublicKey(t *testing.T, seed []byte) []byte {
	t.Helper()
	kp, err := apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return kp.PublicBytes()
}

func TestSignedBundleVerifyAndFailClosed(t *testing.T) {
	seed := testSeed()
	pub := testPublicKey(t, seed)
	rules := testBundleRules(t)
	b, raw, err := SignBundle(seed, 3, "2026-12-20T10:00:00Z", rules)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBundle(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Generation != 3 || len(parsed.Rules) != len(rules) || parsed.Digest != b.Digest {
		t.Fatalf("parsed bundle mismatch: %+v", parsed)
	}
	for i := range rules {
		if parsed.Rules[i].ID != rules[i].ID {
			t.Fatalf("rule order not canonical: %v", parsed.Rules)
		}
	}
	// Wrong trust key, missing key, and tampered payload all fail closed.
	otherSeed := append([]byte(nil), seed...)
	otherSeed[0] ^= 0xff
	otherPub := testPublicKey(t, otherSeed)
	if _, err := ParseBundle(raw, otherPub); err == nil {
		t.Fatal("wrong public key must reject bundle")
	}
	if _, err := ParseBundle(raw, nil); err == nil {
		t.Fatal("missing public key must reject bundle")
	}
	var tampered map[string]any
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered["generation"] = float64(4)
	tamperedRaw, _ := json.Marshal(tampered)
	if _, err := ParseBundle(tamperedRaw, pub); err == nil {
		t.Fatal("tampered generation must reject bundle")
	}
	if _, err := ParseBundle(append(raw, []byte("{}")...), pub); err == nil {
		t.Fatal("trailing data must reject bundle")
	}
	// Signature tamper fails.
	var sigTampered map[string]any
	_ = json.Unmarshal(raw, &sigTampered)
	sigTampered["signature"] = base64.StdEncoding.EncodeToString(make([]byte, 3309))
	sigRaw, _ := json.Marshal(sigTampered)
	if _, err := ParseBundle(sigRaw, pub); err == nil {
		t.Fatal("bad signature must reject bundle")
	}
}

func TestBundleMonotonicRollbackProtection(t *testing.T) {
	apply, err := CheckBundleMonotonic(1, "d1", 0, "")
	if err != nil || !apply {
		t.Fatalf("first bundle should apply: %v %v", apply, err)
	}
	apply, err = CheckBundleMonotonic(1, "d1", 1, "d1")
	if err != nil || apply {
		t.Fatalf("same generation+digest should be idempotent no-op: %v %v", apply, err)
	}
	apply, err = CheckBundleMonotonic(2, "d2", 1, "d1")
	if err != nil || !apply {
		t.Fatalf("higher generation should apply: %v %v", apply, err)
	}
	if _, err := CheckBundleMonotonic(1, "d1", 2, "d2"); err == nil {
		t.Fatal("older generation rollback must fail")
	}
	if _, err := CheckBundleMonotonic(2, "different", 2, "d2"); err == nil {
		t.Fatal("same-generation digest conflict must fail")
	}
}

func TestLoadCatalogFromBundleAndOperatorOverlay(t *testing.T) {
	seed := testSeed()
	rules := testBundleRules(t)
	_, raw, err := SignBundle(seed, 2, "2026-12-20T10:00:00Z", rules)
	if err != nil {
		t.Fatal(err)
	}
	pub := testPublicKey(t, seed)
	b, err := ParseBundle(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := LoadCatalogFromBundle(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cat.Signed || cat.Source != "signed" || cat.Generation != 2 || cat.Digest != b.Digest {
		t.Fatalf("catalog diagnostics wrong: %+v", cat)
	}
	if len(cat.Rules) != len(rules) {
		t.Fatalf("signed catalog rules = %d want %d", len(cat.Rules), len(rules))
	}
	// Operator rule overlays are recorded as operator rules while the base
	// bundle remains signed.
	dir := t.TempDir()
	override := `
id: operator.local_rule
version: "1.0"
title: Local operator rule
severity: low
match:
  field: toolClass
  op: eq
  value: read
`
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	overlaid, err := LoadCatalogFromBundle(b, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if !overlaid.Signed || overlaid.Generation != 2 || overlaid.OperatorRuleCount != 1 || len(overlaid.Rules) != len(rules)+1 {
		t.Fatalf("overlay diagnostics wrong: %+v", overlaid)
	}
}

func TestLoadBundleFileRejectsSymlinkAndAcceptRegular(t *testing.T) {
	seed := testSeed()
	rules := testBundleRules(t)
	_, raw, err := SignBundle(seed, 1, "2026-12-20T10:00:00Z", rules)
	if err != nil {
		t.Fatal(err)
	}
	pub := testPublicKey(t, seed)
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	if err := WriteBundleFile(path, raw); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("bundle file permissions not private: %v", info.Mode().Perm())
	}
	if _, _, err := LoadBundleFile(path, pub); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Skip("symlink unavailable:", err)
	}
	if _, _, err := LoadBundleFile(link, pub); err == nil {
		t.Fatal("symlink bundle path must be rejected")
	}
}

// TestBundleVectorFixture regenerates the cross-language canonical/signing
// vector when APERTURE_WRITE_BUNDLE_VECTOR is set.
func TestBundleVectorFixture(t *testing.T) {
	out := os.Getenv("APERTURE_WRITE_BUNDLE_VECTOR")
	if out == "" {
		t.Skip("set APERTURE_WRITE_BUNDLE_VECTOR=<path> to regenerate")
	}
	seed := testSeed()
	rules := testBundleRules(t)
	b, _, err := SignBundle(seed, 7, "2026-12-20T10:00:00Z", rules)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b.Rules)
	var anyRules []any
	if err := json.Unmarshal(raw, &anyRules); err != nil {
		t.Fatal(err)
	}
	canonical, err := BundleSigningBytes(b.Format, b.Generation, b.CreatedAt, anyRules)
	if err != nil {
		t.Fatal(err)
	}
	pub := testPublicKey(t, seed)
	fixture := map[string]any{
		"seedB64":      base64.StdEncoding.EncodeToString(seed),
		"bundle":       b,
		"canonicalB64": base64.StdEncoding.EncodeToString(canonical),
		"publicKeyB64": base64.StdEncoding.EncodeToString(pub),
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCommittedBundleVectorVerifies(t *testing.T) {
	path := filepath.Join("..", "..", "contract", "rules", "bundle-vector.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skip("bundle vector fixture not present")
	}
	var fixture struct {
		Bundle       json.RawMessage `json:"bundle"`
		PublicKeyB64 string          `json:"publicKeyB64"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(fixture.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(fixture.Bundle, &decoded); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if b.Generation != 7 {
		t.Fatalf("vector generation = %d", b.Generation)
	}
}
