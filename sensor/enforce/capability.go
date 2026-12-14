// Session capabilities (plan E4) — PQC-native scoped authority.
//
// A capability is a short-lived ML-DSA-65-signed scope for ONE session
// of ONE agent: allowed classes + allowed egress host patterns. It can
// only NARROW authority — class rules and kill switches still apply on
// top, and a scope violation is a BLOCK (approval cannot widen a signed
// scope). Mirrors server/src/policy/capability.ts byte-for-byte.
package enforce

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/aperture-security/aperture/sensor/crypto"
)

// Capability is the signed scope carried in the policy bundle.
type Capability struct {
	AgentID   string   `json:"agentId"`
	SessionID string   `json:"sessionId"`
	Classes   []string `json:"classes"`
	Hosts     []string `json:"hosts"`
	IssuedAt  string   `json:"issuedAt"`
	ExpiresAt string   `json:"expiresAt"`
	Signature string   `json:"signature"`
}

// canonCapFields is the signed claim set in canonical field order.
type canonCapFields struct {
	AgentID   string   `json:"agentId"`
	SessionID string   `json:"sessionId"`
	Classes   []string `json:"classes"`
	Hosts     []string `json:"hosts"`
	IssuedAt  string   `json:"issuedAt"`
	ExpiresAt string   `json:"expiresAt"`
}

// CanonicalCapabilityBytes renders the deterministic signed message.
func CanonicalCapabilityBytes(c *Capability) ([]byte, error) {
	classes := append([]string{}, c.Classes...)
	sort.Strings(classes)
	hosts := append([]string{}, c.Hosts...)
	sort.Strings(hosts)
	if classes == nil {
		classes = []string{}
	}
	if hosts == nil {
		hosts = []string{}
	}
	return json.Marshal(canonCapFields{
		AgentID: c.AgentID, SessionID: c.SessionID,
		Classes: classes, Hosts: hosts,
		IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt,
	})
}

// capabilityID matches the server's row id:
// cap_<sha256(agentId|sessionId|issuedAt)[:32]>.
func capabilityID(agentID, sessionID, issuedAt string) string {
	h := sha256.Sum256([]byte(agentID + "|" + sessionID + "|" + issuedAt))
	return "cap_" + hex.EncodeToString(h[:])[:32]
}

// id is the capability's stable row id (revocation matching).
func (c *Capability) id() string {
	return capabilityID(c.AgentID, c.SessionID, c.IssuedAt)
}

// VerifyCapability checks signature + expiry. Fail-closed.
func VerifyCapability(c *Capability, policyPub []byte, now time.Time) error {
	if c.Signature == "" {
		return fmt.Errorf("capability unsigned")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("capability signature: bad base64: %w", err)
	}
	msg, err := CanonicalCapabilityBytes(c)
	if err != nil {
		return err
	}
	if err := crypto.VerifySign(crypto.MLDSA65, policyPub, msg, sig); err != nil {
		return fmt.Errorf("capability signature INVALID: %w", err)
	}
	exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil {
		return fmt.Errorf("capability expiresAt: %w", err)
	}
	if now.After(exp) {
		return fmt.Errorf("capability expired")
	}
	return nil
}

// capAllowsClass reports whether the class is inside the signed scope.
func capAllowsClass(c *Capability, class string) bool {
	for _, cl := range c.Classes {
		if cl == class || cl == "*" {
			return true
		}
	}
	return false
}

// capAllowsHosts reports whether every host matches a signed pattern.
// No hosts in the request = vacuously allowed (the capability bounds
// egress, not local effects).
func capAllowsHosts(c *Capability, hosts []string) bool {
	for _, h := range hosts {
		ok := false
		for _, pattern := range c.Hosts {
			if hostMatch(pattern, h) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
