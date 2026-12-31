// Package enforce is the opt-in local decision point (plan U10/U11).
//
// A loopback HTTP endpoint evaluates tool calls against the cached
// policy and returns allow / hold / block. Agent hooks (Claude Code
// PreToolUse, Cursor beforeShellExecution) and the MCP proxy shim call
// it before executing. FAIL-CLOSED: any evaluation problem ⇒ hold.
//
// The kill switch is authoritative: a revoked agent (or global halt)
// denies the NEXT call, not the next restart. Policy + revocations are
// fetched from the server and cached locally; a stale cache past its
// TTL fails closed (hold), never open.
package enforce

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aperture-security/aperture/sensor/redact"
)

// Decision is the response to a tool-call evaluation.
type Decision struct {
	Decision string `json:"decision"` // allow | hold | block
	Rule     string `json:"rule"`
	Reason   string `json:"reason,omitempty"`
}

// DecisionRecord is one evaluated call, queued for server reporting
// (STEP_UP loop). Metadata only — never command text or prompt content.
type DecisionRecord struct {
	AgentID    string    `json:"agentId"`
	ToolName   string    `json:"toolName"`
	ToolClass  string    `json:"toolClass"`
	Decision   string    `json:"decision"`
	Rule       string    `json:"rule"`
	TargetHost string    `json:"targetHost,omitempty"`
	Ts         time.Time `json:"ts"`
}

// Grant is a time-boxed per-agent class override from an approved hold.
type Grant struct {
	AgentID   string    `json:"agentId"`
	ToolClass string    `json:"toolClass"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Policy mirrors the server's class rules (observe-mode config shape).
type Policy struct {
	Mode             string            `json:"mode"`           // off | observe | enforce
	ClassDecisions   map[string]string `json:"classDecisions"` // class → allow|hold|block
	HostDecisions    map[string]string `json:"hostDecisions"`  // host pattern → allow|hold|block (egress)
	TrifectaEscalate bool              `json:"trifectaEscalation"`
	RevokedAgents    []string          `json:"revokedAgents"`
	GlobalHalt       bool              `json:"globalHalt"`
	Grants           []Grant           `json:"grants"`
	// Capabilities: signed per-session scopes (plan E4). When non-empty,
	// requests carrying a sessionId MUST present a valid capability.
	Capabilities        []Capability  `json:"capabilities"`
	RevokedCapabilities []string      `json:"revokedCapabilities"`
	FetchedAt           time.Time     `json:"-"`
	TTL                 time.Duration `json:"-"`
	// PolicyPub verifies capability signatures (set by sync when a
	// policy key is configured). Nil = capabilities cannot be verified
	// and session-scoped requests hold (fail-closed).
	PolicyPub []byte `json:"-"`
}

// DefaultPolicy: reads/writes allow, destructive/sensitive hold,
// dangerous block — the same defaults as the server's observe config.
func DefaultPolicy() *Policy {
	return &Policy{
		Mode: "enforce",
		ClassDecisions: map[string]string{
			"read": "allow", "write": "allow",
			"destructive": "hold", "sensitive": "hold", "dangerous": "block",
		},
		TrifectaEscalate: true,
		TTL:              5 * time.Minute,
		FetchedAt:        time.Now(),
	}
}

// Engine holds the cached policy + revocation state.
type Engine struct {
	mu     sync.RWMutex
	policy *Policy
	// records queues evaluated decisions for server reporting (STEP_UP).
	// Bounded; overflow drops OLDEST (detection plane still has events).
	recMu       sync.Mutex
	records     []DecisionRecord
	recorder    func(DecisionRecord) error
	recordError func(error)
}

func NewEngine(p *Policy) *Engine {
	if p == nil {
		p = DefaultPolicy()
	}
	return &Engine{policy: p}
}

// Update replaces the cached policy (server fetch / kill-switch push).
func (e *Engine) Update(p *Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p.FetchedAt = time.Now()
	if p.TTL == 0 {
		p.TTL = 5 * time.Minute
	}
	e.policy = p
}

// Revoke adds an agent to the kill list immediately (mid-flight).
func (e *Engine) Revoke(agentID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.policy.RevokedAgents {
		if a == agentID {
			return
		}
	}
	e.policy.RevokedAgents = append(e.policy.RevokedAgents, agentID)
}

// Halt engages the global kill switch.
func (e *Engine) Halt() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policy.GlobalHalt = true
}

// Request is one tool-call evaluation request.
type Request struct {
	AgentID     string   `json:"agentId"`
	ToolName    string   `json:"toolName"`
	ToolClass   string   `json:"toolClass"`
	RiskSignals []string `json:"riskSignals"`
	// SessionID opts the call into capability scoping (plan E4): when
	// the policy carries capabilities, a session-scoped call must match
	// a valid signed scope or it is held/blocked.
	SessionID string `json:"sessionId,omitempty"`
	// Command is the shell command text for shell/exec tools (optional).
	// When present, network commands are classified as network.egress
	// with the destination host extracted — the exfil path is gated at
	// the tool-call layer, no proxy required.
	Command string `json:"command,omitempty"`
	// TargetHost is an explicit destination (fetch/web tools, MCP args).
	TargetHost string `json:"targetHost,omitempty"`
}

// ClassifyByName maps a harness tool name to a consequence class when
// the caller doesn't supply one (hooks know names, not classes).
// Conservative defaults: unknown ⇒ write (routed through policy).
func ClassifyByName(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "delete") || strings.Contains(l, "drop") || strings.Contains(l, "destroy"):
		return "destructive"
	case l == "bash" || strings.Contains(l, "shell") || strings.Contains(l, "exec"):
		return "write"
	case l == "read" || l == "grep" || l == "glob" || strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "list_"):
		return "read"
	case l == "edit" || l == "write" || strings.Contains(l, "patch"):
		return "write"
	case strings.Contains(l, "fetch") || strings.Contains(l, "web") || strings.Contains(l, "send"):
		return "sensitive"
	default:
		return "write"
	}
}

var trifecta = []string{"private_data_reach", "untrusted_content", "egress_path"}

// Evaluate is pure and fail-closed.
func (e *Engine) Evaluate(req Request) Decision {
	d := e.evaluate(req)
	e.record(req, d)
	return d
}

// record queues the decision for server reporting. Observe-mode
// allowances are recorded too (projection evidence); the command text
// itself is NEVER recorded — only class/host metadata.
func (e *Engine) record(req Request, d Decision) {
	rec := DecisionRecord{
		AgentID: req.AgentID, ToolName: req.ToolName, ToolClass: req.ToolClass,
		Decision: d.Decision, Rule: d.Rule, Ts: time.Now().UTC(),
	}
	// Egress holds are granted against network.egress (the grant class
	// applyDecision uses) — record that class so STEP_UP approval
	// softens the RIGHT hold.
	if strings.HasPrefix(d.Rule, "egress:") {
		rec.ToolClass = "network.egress"
	}
	if hosts := egressHosts(req); len(hosts) > 0 {
		rec.TargetHost = hosts[0]
	}
	e.recMu.Lock()
	e.records = append(e.records, rec)
	if len(e.records) > 500 {
		e.records = e.records[len(e.records)-500:]
	}
	recorder := e.recorder
	onErr := e.recordError
	e.recMu.Unlock()
	if recorder != nil {
		if err := recorder(rec); err != nil && onErr != nil {
			onErr(err)
		}
	}
}

// SetRecordRecorder registers an optional durable local sink (for example
// the sensor hash-chain ledger). The callback runs synchronously after a
// decision is evaluated, outside the queue lock; errors are ignored so a
// local storage failure can never change or block the fail-closed decision.
func (e *Engine) SetRecordRecorder(fn func(DecisionRecord) error) {
	e.recMu.Lock()
	e.recorder = fn
	e.recMu.Unlock()
}

// SetRecordErrorHandler registers an optional callback for durable recorder
// errors (for example local ledger disk exhaustion) so they are surfaced to
// the operator without changing the fail-closed decision.
func (e *Engine) SetRecordErrorHandler(fn func(error)) {
	e.recMu.Lock()
	e.recordError = fn
	e.recMu.Unlock()
}

// DrainRecords returns and clears the queued decision records.
func (e *Engine) DrainRecords() []DecisionRecord {
	e.recMu.Lock()
	defer e.recMu.Unlock()
	out := e.records
	e.records = nil
	return out
}

func (e *Engine) evaluate(req Request) Decision {
	// Hold the read lock for the whole evaluation: Revoke/Halt mutate the
	// policy in place under the write lock, so releasing RLock before the
	// fields are read would race live kill-switch updates with decisions.
	e.mu.RLock()
	defer e.mu.RUnlock()
	p := e.policy

	if p.GlobalHalt {
		return Decision{Decision: "block", Rule: "kill-switch:global", Reason: "global halt engaged"}
	}
	for _, a := range p.RevokedAgents {
		if a == req.AgentID {
			return Decision{Decision: "block", Rule: "kill-switch:agent", Reason: "agent scope revoked"}
		}
	}
	// Stale policy fails closed — a guardrail that fails open protects
	// you only while nothing is wrong.
	if p.TTL > 0 && time.Since(p.FetchedAt) > p.TTL {
		return Decision{Decision: "hold", Rule: "policy-stale", Reason: "policy cache expired; cannot verify current scope"}
	}
	if p.Mode == "off" {
		return Decision{Decision: "allow", Rule: "policy-off"}
	}
	if req.ToolClass == "" {
		return Decision{Decision: "hold", Rule: "unclassified", Reason: "tool class missing — fail closed"}
	}
	// Capability scoping (plan E4): when the policy carries capabilities,
	// a session-scoped request must match a valid signed scope. Scope
	// violations BLOCK (a grant cannot widen a signed scope); missing/
	// invalid/expired/revoked capabilities HOLD (fail-closed, approvable).
	if len(p.Capabilities) > 0 && req.SessionID != "" {
		if d, done := e.checkCapability(p, req); done {
			return d
		}
	}
	if p.TrifectaEscalate {
		has := map[string]bool{}
		for _, s := range req.RiskSignals {
			has[s] = true
		}
		all := true
		for _, s := range trifecta {
			if !has[s] {
				all = false
			}
		}
		if all {
			return e.modeDecision(p, "hold", "trifecta-escalation")
		}
	}
	// Egress destination policy (plan E3): shell network commands and
	// explicit target hosts are checked against host rules BEFORE the
	// class rule — a blocked destination is blocked whatever class the
	// tool claims. Host holds use class "network.egress" so approved
	// grants (STEP_UP) can soften them like any other hold.
	// Nil/empty map = gating not configured (backward compat); a
	// non-empty map opts in: unmatched hosts then hold, fail-closed.
	if len(p.HostDecisions) > 0 {
		if hosts := egressHosts(req); len(hosts) > 0 {
			d, matched := hostDecision(p.HostDecisions, hosts)
			if !matched {
				return e.applyDecision(p, req, "hold", "egress:no-rule", "network.egress")
			}
			if d != "allow" {
				return e.applyDecision(p, req, d, "egress:host", "network.egress")
			}
			// Explicitly allowed destination: still subject to class
			// rules below (allowing a host never waives the tool class).
		}
	}
	d, ok := p.ClassDecisions[req.ToolClass]
	if !ok {
		d, ok = p.ClassDecisions["*"]
	}
	if !ok {
		return Decision{Decision: "hold", Rule: "no-match", Reason: "no policy rule for class — fail closed"}
	}
	return e.applyDecision(p, req, d, "class:"+req.ToolClass, req.ToolClass)
}

// checkCapability enforces the signed session scope. Returns done=true
// when the decision is final (violation or invalid scope); done=false
// means a valid capability matched and class/host rules still apply.
func (e *Engine) checkCapability(p *Policy, req Request) (Decision, bool) {
	var matched *Capability
	for i := range p.Capabilities {
		c := &p.Capabilities[i]
		if c.AgentID == req.AgentID && c.SessionID == req.SessionID {
			matched = c
			break
		}
	}
	if matched == nil {
		return e.modeDecision(p, "hold", "capability:missing"), true
	}
	for _, id := range p.RevokedCapabilities {
		if id == matched.id() {
			return Decision{Decision: "block", Rule: "capability:revoked", Reason: "session scope revoked"}, true
		}
	}
	if len(p.PolicyPub) == 0 {
		return e.modeDecision(p, "hold", "capability:unverifiable"), true
	}
	if err := VerifyCapability(matched, p.PolicyPub, time.Now()); err != nil {
		return e.modeDecision(p, "hold", "capability:invalid"), true
	}
	if !capAllowsClass(matched, req.ToolClass) {
		return e.modeDecision(p, "block", "capability:class-out-of-scope"), true
	}
	if hosts := egressHosts(req); len(hosts) > 0 && !capAllowsHosts(matched, hosts) {
		return e.modeDecision(p, "block", "capability:host-out-of-scope"), true
	}
	return Decision{}, false
}

// egressHosts collects destinations from the request: explicit target
// host plus any network commands parsed out of the shell command text.
func egressHosts(req Request) []string {
	var hosts []string
	if req.TargetHost != "" {
		hosts = append(hosts, strings.ToLower(req.TargetHost))
	}
	if req.Command != "" {
		hosts = append(hosts, ParseShellEgress(req.Command).Hosts...)
	}
	return hosts
}

// hostDecision returns the strictest decision among matching patterns
// (block > hold > allow), and whether any pattern matched at all.
func hostDecision(rules map[string]string, hosts []string) (string, bool) {
	best := ""
	matched := false
	rank := map[string]int{"allow": 0, "hold": 1, "block": 2}
	for pattern, d := range rules {
		for _, h := range hosts {
			if hostMatch(pattern, h) {
				matched = true
				if best == "" || rank[d] > rank[best] {
					best = d
				}
			}
		}
	}
	if best == "" {
		best = "hold" // unknown decision value — fail closed
	}
	return best, matched
}

// applyDecision runs a decision through grants (hold→allow only) and
// the mode mapping. grantClass is the class a STEP_UP grant must match.
func (e *Engine) applyDecision(p *Policy, req Request, d, rule, grantClass string) Decision {
	// Approved-hold grant: a live, agent+class-scoped override softens
	// hold→allow. It NEVER overrides block, revocation, or the halt.
	if d == "hold" {
		for _, g := range p.Grants {
			if g.AgentID == req.AgentID && g.ToolClass == grantClass && time.Now().Before(g.ExpiresAt) {
				return Decision{Decision: "allow", Rule: "grant:" + grantClass, Reason: "approved hold grant (time-boxed)"}
			}
		}
	}
	return e.modeDecision(p, d, rule)
}

// modeDecision maps a policy decision through the mode: observe records
// would_* but allows execution; enforce applies it.
func (e *Engine) modeDecision(p *Policy, d, rule string) Decision {
	if p.Mode == "observe" {
		switch d {
		case "hold":
			return Decision{Decision: "allow", Rule: rule, Reason: "observe: would_hold"}
		case "block":
			return Decision{Decision: "allow", Rule: rule, Reason: "observe: would_block"}
		}
		return Decision{Decision: "allow", Rule: rule}
	}
	switch d {
	case "allow", "hold", "block":
		return Decision{Decision: d, Rule: rule}
	default:
		return Decision{Decision: "hold", Rule: rule, Reason: "unknown decision — fail closed"}
	}
}

// Serve starts the loopback decision endpoint. Token-gated; binds
// 127.0.0.1 only. Returns the listener address and a shutdown func.
func (e *Engine) Serve(token string, port int) (string, func(), error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/decide", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req Request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			// Malformed request: fail closed.
			writeJSON(w, Decision{Decision: "hold", Rule: "bad-request"})
			return
		}
		if req.ToolClass == "" && req.ToolName != "" {
			req.ToolClass = ClassifyByName(req.ToolName)
		}
		writeJSON(w, e.Evaluate(req))
	})
	// Prompt prevention (plan Layer 2): scan a prompt for credential
	// shapes BEFORE submission. The prompt text stays on this machine —
	// the endpoint is loopback; only the decision leaves. hold ⇒ the
	// UserPromptSubmit hook blocks submission pending human review.
	mux.HandleFunc("/scan-prompt", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Prompt string `json:"prompt"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"decision": "hold", "reason": "bad-request"})
			return
		}
		hits := redact.Scan(req.Prompt, 5)
		if len(hits) > 0 {
			patterns := make([]string, 0, len(hits))
			for _, h := range hits {
				patterns = append(patterns, h.Pattern)
			}
			writeJSON(w, map[string]any{
				"decision": "hold",
				"rule":     "secret_shaped_prompt",
				"patterns": patterns,
				"reason":   "credential-shaped content in prompt — review before sending to the model",
			})
			return
		}
		writeJSON(w, map[string]any{"decision": "allow"})
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"ok": "true"})
	})
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	addr := ln.Addr().String()
	return addr, func() { _ = srv.Close() }, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// HookResponse renders the decision in Claude Code PreToolUse hook
// format (permissionDecision deny/block semantics).
func HookResponse(d Decision) map[string]any {
	switch d.Decision {
	case "block":
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": fmt.Sprintf("Aperture policy %s: %s", d.Rule, d.Reason),
			},
		}
	case "hold":
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "ask",
				"permissionDecisionReason": fmt.Sprintf("Aperture hold (%s): awaiting owner approval", d.Rule),
			},
		}
	default:
		return map[string]any{}
	}
}
