package enforce

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/crypto"
)

// TestCanonicalVectorFixture regenerates the cross-language canonical
// fixture when APERTURE_WRITE_CANONICAL_VECTOR is set (CI interop gate
// runs the TS mirror against the committed file).
func TestCanonicalVectorFixture(t *testing.T) {
	out := os.Getenv("APERTURE_WRITE_CANONICAL_VECTOR")
	if out == "" {
		t.Skip("set APERTURE_WRITE_CANONICAL_VECTOR=<path> to regenerate")
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	kp, err := crypto.GenerateSignKeyFromSeed(crypto.MLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	b := &PolicyBundle{
		Mode:             "enforce",
		ClassDecisions:   map[string]string{"read": "allow", "write": "allow", "destructive": "hold", "sensitive": "hold", "dangerous": "block"},
		HostDecisions:    map[string]string{"paste.rs": "block", "*.corp.example.com": "allow", "partner.example.com": "hold"},
		TrifectaEscalate: true,
		RevokedAgents:    []string{"opencode:build", "claude-code:rogue"},
		GlobalHalt:       false,
		Grants: []Grant{
			{AgentID: "claude-code:default", ToolClass: "destructive", ExpiresAt: time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)},
			{AgentID: "opencode:build", ToolClass: "network.egress", ExpiresAt: time.Date(2026, 12, 13, 20, 30, 0, 0, time.UTC)},
		},
		Capabilities: []Capability{
			{
				AgentID: "claude-code:default", SessionID: "sess-fixed-1",
				Classes: []string{"write", "read"}, Hosts: []string{"*.corp.example.com", "api.github.com"},
				IssuedAt: "2026-12-13T12:00:00Z", ExpiresAt: "2026-12-13T13:00:00Z",
				Signature: "Zml4dHVyZS1zaWduYXR1cmU",
			},
		},
		RevokedCapabilities: []string{"cap_deadbeef", "cap_01234567"},
		TTLSeconds:          60,
		IssuedAt:            "2026-12-13T12:00:00Z",
	}
	msg, err := CanonicalBundleBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kp.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]any{
		"bundle":       b,
		"canonicalB64": base64.StdEncoding.EncodeToString(msg),
		"publicKeyB64": base64.StdEncoding.EncodeToString(kp.PublicBytes()),
		"signatureB64": base64.StdEncoding.EncodeToString(sig),
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
