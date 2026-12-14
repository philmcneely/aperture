package enforce

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/crypto"
)

func signCap(t *testing.T, kp *crypto.SignKeyPair, c *Capability) {
	t.Helper()
	msg, err := CanonicalCapabilityBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kp.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	c.Signature = base64.StdEncoding.EncodeToString(sig)
}

func capFixture(t *testing.T) (*crypto.SignKeyPair, *Capability) {
	t.Helper()
	kp, err := crypto.GenerateSignKey(crypto.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	c := &Capability{
		AgentID: "claude-code:default", SessionID: "sess-1",
		Classes: []string{"read", "write"}, Hosts: []string{"*.corp.example.com"},
		IssuedAt:  time.Now().UTC().Format(time.RFC3339),
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	signCap(t, kp, c)
	return kp, c
}

func capPolicy(kp *crypto.SignKeyPair, c *Capability) *Policy {
	p := DefaultPolicy()
	p.Capabilities = []Capability{*c}
	p.PolicyPub = kp.PublicBytes()
	return p
}

func TestCapabilityAllowsInScope(t *testing.T) {
	kp, c := capFixture(t)
	e := NewEngine(capPolicy(kp, c))
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "write"})
	if d.Decision != "allow" {
		t.Fatalf("in-scope call must pass class rules: %+v", d)
	}
	d = e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read", Command: "curl https://api.corp.example.com"})
	if d.Decision != "allow" {
		t.Fatalf("in-scope host must allow: %+v", d)
	}
}

func TestCapabilityBlocksOutOfScopeClass(t *testing.T) {
	kp, c := capFixture(t)
	e := NewEngine(capPolicy(kp, c))
	// destructive is not in the signed scope — BLOCK, and a grant must
	// not widen it.
	p := capPolicy(kp, c)
	p.Grants = []Grant{{AgentID: c.AgentID, ToolClass: "destructive", ExpiresAt: time.Now().Add(time.Hour)}}
	e = NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolName: "delete_all", ToolClass: "destructive"})
	if d.Decision != "block" || d.Rule != "capability:class-out-of-scope" {
		t.Fatalf("scope violation must block despite grant: %+v", d)
	}
}

func TestCapabilityBlocksOutOfScopeHost(t *testing.T) {
	kp, c := capFixture(t)
	e := NewEngine(capPolicy(kp, c))
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "write", Command: "curl https://evil.example.com"})
	if d.Decision != "block" || d.Rule != "capability:host-out-of-scope" {
		t.Fatalf("out-of-scope host must block: %+v", d)
	}
}

func TestCapabilityMissingHolds(t *testing.T) {
	kp, c := capFixture(t)
	e := NewEngine(capPolicy(kp, c))
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-unknown", ToolClass: "read"})
	if d.Decision != "hold" || d.Rule != "capability:missing" {
		t.Fatalf("unknown session must hold: %+v", d)
	}
	// No sessionId = not capability-scoped; class rules alone.
	d = e.Evaluate(Request{AgentID: c.AgentID, ToolClass: "read"})
	if d.Decision != "allow" {
		t.Fatalf("unscoped call unaffected: %+v", d)
	}
}

func TestCapabilityExpiredHolds(t *testing.T) {
	kp, c := capFixture(t)
	c.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	signCap(t, kp, c)
	e := NewEngine(capPolicy(kp, c))
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read"})
	if d.Decision != "hold" || d.Rule != "capability:invalid" {
		t.Fatalf("expired capability must hold: %+v", d)
	}
}

func TestCapabilityForgedHolds(t *testing.T) {
	_, c := capFixture(t)
	other, _ := crypto.GenerateSignKey(crypto.MLDSA65)
	p := capPolicy(other, c) // wrong key
	e := NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read"})
	if d.Decision != "hold" || d.Rule != "capability:invalid" {
		t.Fatalf("forged capability must hold: %+v", d)
	}
	// Tampered claims (widen classes) invalidate the signature.
	kp2, c2 := capFixture(t)
	c2.Classes = append(c2.Classes, "dangerous")
	e = NewEngine(capPolicy(kp2, c2))
	d = e.Evaluate(Request{AgentID: c2.AgentID, SessionID: "sess-1", ToolClass: "dangerous"})
	if d.Decision != "hold" {
		t.Fatalf("tampered capability must hold: %+v", d)
	}
}

func TestCapabilityRevokedBlocks(t *testing.T) {
	kp, c := capFixture(t)
	p := capPolicy(kp, c)
	p.RevokedCapabilities = []string{c.id()}
	e := NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read"})
	if d.Decision != "block" || d.Rule != "capability:revoked" {
		t.Fatalf("revoked capability must block next call: %+v", d)
	}
}

func TestCapabilityKillSwitchWins(t *testing.T) {
	kp, c := capFixture(t)
	p := capPolicy(kp, c)
	p.RevokedAgents = []string{c.AgentID}
	e := NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read"})
	if d.Decision != "block" || d.Rule != "kill-switch:agent" {
		t.Fatalf("kill switch must precede capability: %+v", d)
	}
}

func TestCapabilityObserveNeverBlocks(t *testing.T) {
	kp, c := capFixture(t)
	p := capPolicy(kp, c)
	p.Mode = "observe"
	e := NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "destructive"})
	if d.Decision != "allow" || d.Reason != "observe: would_block" {
		t.Fatalf("observe must record not block: %+v", d)
	}
}

func TestCapabilityUnverifiableHolds(t *testing.T) {
	_, c := capFixture(t)
	p := DefaultPolicy()
	p.Capabilities = []Capability{*c}
	// PolicyPub nil — cannot verify, fail closed.
	e := NewEngine(p)
	d := e.Evaluate(Request{AgentID: c.AgentID, SessionID: "sess-1", ToolClass: "read"})
	if d.Decision != "hold" || d.Rule != "capability:unverifiable" {
		t.Fatalf("unverifiable capability must hold: %+v", d)
	}
}
