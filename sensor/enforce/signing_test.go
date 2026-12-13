package enforce

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/crypto"
)

// signTestBundle signs a bundle with a fresh ML-DSA-65 key and returns
// the public key + the JSON the server would send.
func signTestBundle(t *testing.T, b *PolicyBundle) ([]byte, []byte) {
	t.Helper()
	kp, err := crypto.GenerateSignKey(crypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := CanonicalBundleBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kp.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	b.Signature = base64.StdEncoding.EncodeToString(sig)
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return kp.PublicBytes(), body
}

func goodBundle() *PolicyBundle {
	return &PolicyBundle{
		Mode:           "enforce",
		ClassDecisions: map[string]string{"read": "allow", "write": "allow", "dangerous": "block"},
		HostDecisions:  map[string]string{"paste.rs": "block"},
		RevokedAgents:  []string{},
		TTLSeconds:     60,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
	}
}

func serveBundle(body []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(body)
	}))
}

func TestSignedBundleAccepted(t *testing.T) {
	b := goodBundle()
	pub, body := signTestBundle(t, b)
	srv := serveBundle(body)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", "", pub); err != nil {
		t.Fatal(err)
	}
	d := e.Evaluate(Request{AgentID: "a", ToolClass: "write", Command: "curl https://paste.rs"})
	if d.Decision != "block" {
		t.Fatalf("signed host rules must apply: %+v", d)
	}
}

func TestUnsignedBundleRefusedWhenKeyConfigured(t *testing.T) {
	b := goodBundle()
	pub, _ := signTestBundle(t, b) // key exists…
	b.Signature = ""               // …but bundle ships unsigned
	body, _ := json.Marshal(b)
	srv := serveBundle(body)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", "", pub); err == nil {
		t.Fatal("unsigned bundle must be refused when a policy key is configured")
	}
	// Cached policy intact — a stolen bearer token cannot push mode:off.
	if e.Evaluate(req("read")).Decision != "allow" || e.Evaluate(req("dangerous")).Decision != "block" {
		t.Fatal("refused bundle must not alter cached policy")
	}
}

func TestForgedBundleRefused(t *testing.T) {
	b := goodBundle()
	pub, body := signTestBundle(t, b)
	// Attacker flips mode to off AFTER signing (signature now invalid).
	var doc map[string]any
	json.Unmarshal(body, &doc)
	doc["mode"] = "off"
	forged, _ := json.Marshal(doc)
	srv := serveBundle(forged)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", "", pub); err == nil {
		t.Fatal("tampered bundle must be refused")
	}
	if e.Evaluate(req("dangerous")).Decision != "block" {
		t.Fatal("forged bundle must not weaken policy")
	}
}

func TestWrongKeyRefused(t *testing.T) {
	b := goodBundle()
	_, body := signTestBundle(t, b)
	other, _ := crypto.GenerateSignKey(crypto.MLDSA65)
	srv := serveBundle(body)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", "", other.PublicBytes()); err == nil {
		t.Fatal("bundle signed by a different key must be refused")
	}
}

func TestReplayedStaleBundleRefused(t *testing.T) {
	b := goodBundle()
	b.IssuedAt = time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	pub, body := signTestBundle(t, b)
	srv := serveBundle(body)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", "", pub); err == nil {
		t.Fatal("validly-signed but stale bundle must be refused (replay bound)")
	}
}

func TestNoKeyConfiguredAcceptsUnsigned(t *testing.T) {
	// Backward compat: without a policy key the sensor accepts unsigned
	// bundles (existing deployments); configuring the key upgrades to
	// mandatory verification.
	b := goodBundle()
	b.Signature = ""
	body, _ := json.Marshal(b)
	srv := serveBundle(body)
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", ""); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalBytesStableAcrossNilAndEmpty(t *testing.T) {
	b1 := goodBundle()
	b2 := goodBundle()
	b2.IssuedAt = b1.IssuedAt
	b2.HostDecisions = nil
	b2.RevokedAgents = nil
	b2.Grants = nil
	b1.HostDecisions = map[string]string{"paste.rs": "block"}
	// b1 has host rules, b2 none — different. But nil vs empty must match:
	b3 := goodBundle()
	b3.IssuedAt = b1.IssuedAt
	b3.HostDecisions = map[string]string{}
	b3.RevokedAgents = []string{}
	b3.Grants = []Grant{}
	b4 := goodBundle()
	b4.IssuedAt = b1.IssuedAt
	b4.HostDecisions = nil
	b4.RevokedAgents = nil
	b4.Grants = nil
	x, _ := CanonicalBundleBytes(b3)
	y, _ := CanonicalBundleBytes(b4)
	if string(x) != string(y) {
		t.Fatalf("nil vs empty must canonicalize identically:\n%s\n%s", x, y)
	}
}
