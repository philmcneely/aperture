// Policy-bundle signing (ML-DSA-65) — canonical message construction.
//
// The server signs the EXACT canonical JSON of the bundle's policy
// fields; the sensor reconstructs the same bytes from the parsed bundle
// and verifies before applying. Unsigned or bad-signature bundles are
// refused when a policy key is configured — the cache then expires into
// fail-closed holds, never silent allowance.
//
// Canonical form: compact JSON, fixed field order, no whitespace.
// Nil slices/maps encode as []/{} (never null) so both languages agree.
// Timestamps are RFC3339 with SECOND precision, UTC ("Z") — Go and JS
// render those identically. This file is the Go reference;
// server/src/policy/signing.ts mirrors it and tests pin byte equality.
package enforce

import (
	"encoding/json"
	"sort"
	"time"
)

// canonGrant is the signed grant shape: expiry as a canonical string so
// time.Time formatting differences can never break byte equality.
type canonGrant struct {
	AgentID   string `json:"agentId"`
	ToolClass string `json:"toolClass"`
	ExpiresAt string `json:"expiresAt"`
}

// canonCapability is the signed capability shape inside the bundle.
type canonCapability struct {
	AgentID   string   `json:"agentId"`
	SessionID string   `json:"sessionId"`
	Classes   []string `json:"classes"`
	Hosts     []string `json:"hosts"`
	IssuedAt  string   `json:"issuedAt"`
	ExpiresAt string   `json:"expiresAt"`
	Signature string   `json:"signature"`
}

// bundleSignFields is the signed subset of PolicyBundle, in canonical
// field order. issuedAt binds the signature to a point in time so a
// captured bundle cannot be replayed indefinitely.
type bundleSignFields struct {
	Mode                string            `json:"mode"`
	ClassDecisions      map[string]string `json:"classDecisions"`
	HostDecisions       map[string]string `json:"hostDecisions"`
	TrifectaEscalate    bool              `json:"trifectaEscalation"`
	RevokedAgents       []string          `json:"revokedAgents"`
	GlobalHalt          bool              `json:"globalHalt"`
	Grants              []canonGrant      `json:"grants"`
	Capabilities        []canonCapability `json:"capabilities"`
	RevokedCapabilities []string          `json:"revokedCapabilities"`
	TTLSeconds          int               `json:"ttlSeconds"`
	IssuedAt            string            `json:"issuedAt"`
}

// canonicalTime renders t as RFC3339 UTC with second precision.
func canonicalTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// CanonicalBundleBytes renders the deterministic signed message for a
// bundle. Map keys are sorted by encoding/json (Go) / the TS mirror;
// slices keep the bundle's own order on both sides.
func CanonicalBundleBytes(b *PolicyBundle) ([]byte, error) {
	f := bundleSignFields{
		Mode:             b.Mode,
		ClassDecisions:   b.ClassDecisions,
		HostDecisions:    b.HostDecisions,
		TrifectaEscalate: b.TrifectaEscalate,
		RevokedAgents:    b.RevokedAgents,
		GlobalHalt:       b.GlobalHalt,
		TTLSeconds:       b.TTLSeconds,
		IssuedAt:         b.IssuedAt,
	}
	if f.ClassDecisions == nil {
		f.ClassDecisions = map[string]string{}
	}
	if f.HostDecisions == nil {
		f.HostDecisions = map[string]string{}
	}
	if f.RevokedAgents == nil {
		f.RevokedAgents = []string{}
	}
	f.Grants = make([]canonGrant, 0, len(b.Grants))
	for _, g := range b.Grants {
		f.Grants = append(f.Grants, canonGrant{
			AgentID: g.AgentID, ToolClass: g.ToolClass, ExpiresAt: canonicalTime(g.ExpiresAt),
		})
	}
	f.Capabilities = make([]canonCapability, 0, len(b.Capabilities))
	for _, c := range b.Capabilities {
		classes := append([]string{}, c.Classes...)
		sort.Strings(classes)
		hosts := append([]string{}, c.Hosts...)
		sort.Strings(hosts)
		f.Capabilities = append(f.Capabilities, canonCapability{
			AgentID: c.AgentID, SessionID: c.SessionID,
			Classes: classes, Hosts: hosts,
			IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, Signature: c.Signature,
		})
	}
	if b.RevokedCapabilities == nil {
		f.RevokedCapabilities = []string{}
	} else {
		f.RevokedCapabilities = append([]string{}, b.RevokedCapabilities...)
		sort.Strings(f.RevokedCapabilities)
	}
	return json.Marshal(f)
}
