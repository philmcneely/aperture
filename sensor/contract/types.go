// Package contract mirrors server/src/schema/events.ts (Zod is the single
// source of truth). Shared fixtures in contract/events/ are validated by
// BOTH pipelines — schema drift is a build failure, not a runtime surprise.
package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// SourceRef identifies the originating source artifact without storing its
// content. Native paths are retained for offline investigation.
type SourceRef struct {
	SourcePath   string `json:"sourcePath,omitempty"`
	RecordIndex  *int   `json:"recordIndex,omitempty"`
	RecordSHA256 string `json:"recordSha256,omitempty"`
}

// ActionEvent is one redacted, bounded agent event. Schema v2 adds the
// normalized eventType, correlation/outcome fields, and evidence metadata;
// v1 records leave them empty.
type ActionEvent struct {
	EventID        string     `json:"eventId"`
	SessionID      string     `json:"sessionId"`
	TurnID         string     `json:"turnId,omitempty"`
	Seq            int        `json:"seq"`
	TS             string     `json:"ts"`
	ToolName       string     `json:"toolName"`
	Kind           string     `json:"kind"`
	ToolClass      string     `json:"toolClass"`
	Input          string     `json:"input,omitempty"`
	TargetHost     string     `json:"targetHost,omitempty"`
	TargetPath     string     `json:"targetPath,omitempty"`
	RiskSignals    []string   `json:"riskSignals,omitempty"`
	EventType      string     `json:"eventType,omitempty"`
	ToolCallID     string     `json:"toolCallId,omitempty"`
	SubAgentID     string     `json:"subAgentId,omitempty"`
	SourceType     string     `json:"sourceType,omitempty"`
	SourceRef      *SourceRef `json:"sourceRef,omitempty"`
	Confidence     string     `json:"confidence,omitempty"`
	CommandDialect string     `json:"commandDialect,omitempty"`
	Decision       string     `json:"decision,omitempty"`
	ExitCode       *int       `json:"exitCode,omitempty"`
	DurationMS     *int64     `json:"durationMs,omitempty"`
	DiffSHA256     string     `json:"diffSha256,omitempty"`
	DiffBytes      *int64     `json:"diffBytes,omitempty"`
}

// CurrentSchemaVersion is emitted by the sensor. Validate also accepts v1
// for rolling upgrades.
const CurrentSchemaVersion = 2

// Attribution is stamped by the sensor at push time.
type Attribution struct {
	UserEmail string `json:"userEmail"`
	MachineID string `json:"machineId"`
	Hostname  string `json:"hostname"`
	AgentID   string `json:"agentId"`
	ToolSlug  string `json:"toolSlug"`
}

// Turn is per-turn model usage (no prompt text — privacy invariant).
type Turn struct {
	TurnID           string `json:"turnId"`
	TS               string `json:"ts"`
	ModelProvider    string `json:"modelProvider,omitempty"`
	ModelSlug        string `json:"modelSlug,omitempty"`
	InputTokens      int64  `json:"inputTokens"`
	OutputTokens     int64  `json:"outputTokens"`
	CacheReadTokens  int64  `json:"cacheReadTokens"`
	CacheWriteTokens int64  `json:"cacheWriteTokens"`
	ToolCallCount    *int   `json:"toolCallCount,omitempty"`
}

// PromptSecretHit is redacted evidence of a secret in a user prompt.
type PromptSecretHit struct {
	Pattern  string `json:"pattern"`
	Redacted string `json:"redacted"`
}

// Session is a device-observed session with its action-grain audit trail.
type Session struct {
	SessionID         string            `json:"sessionId"`
	ExternalSessionID string            `json:"externalSessionId"`
	Attribution       Attribution       `json:"attribution"`
	StartedAt         string            `json:"startedAt"`
	EndedAt           string            `json:"endedAt,omitempty"`
	RepoRemote        string            `json:"repoRemote,omitempty"`
	GitBranch         string            `json:"gitBranch,omitempty"`
	ParentSessionID   string            `json:"parentSessionId,omitempty"`
	SessionTreeID     string            `json:"sessionTreeId,omitempty"`
	SubAgentID        string            `json:"subAgentId,omitempty"`
	Turns             []Turn            `json:"turns"`
	Actions           []ActionEvent     `json:"actions"`
	Tags              []string          `json:"tags,omitempty"`
	PromptSecrets     []PromptSecretHit `json:"promptSecrets,omitempty"`
}

// McpServerObservation carries names/hosts/env KEYS — never values.
type McpServerObservation struct {
	Tool            string   `json:"tool"`
	Name            string   `json:"name"`
	Transport       string   `json:"transport"`
	Command         string   `json:"command,omitempty"`
	URLHost         string   `json:"urlHost,omitempty"`
	EnvKeys         []string `json:"envKeys,omitempty"`
	HasInlineSecret bool     `json:"hasInlineSecret"`
	Source          string   `json:"source"`
	// BinaryPath/BinaryHash fingerprint the resolved server executable
	// (supply-chain provenance — metadata only). Empty when unresolvable.
	BinaryPath string `json:"binaryPath,omitempty"`
	BinaryHash string `json:"binaryHash,omitempty"`
}

// SecretExposure is redacted evidence only — never the raw secret.
type SecretExposure struct {
	Source        string `json:"source"`
	Pattern       string `json:"pattern"`
	Redacted      string `json:"redacted"`
	WorldReadable bool   `json:"worldReadable"`
}

// InventoryItem is presence metadata for an installed AI tool.
type InventoryItem struct {
	ToolSlug       string `json:"toolSlug"`
	DetectedVia    string `json:"detectedVia"`
	Detail         string `json:"detail"`
	Version        string `json:"version,omitempty"`
	LastActivityAt string `json:"lastActivityAt,omitempty"`
}

// HookObservation is config-level agent automation (redacted command).
type HookObservation struct {
	Tool          string `json:"tool"`
	Event         string `json:"event"`
	Matcher       string `json:"matcher,omitempty"`
	Command       string `json:"command"`
	RemoteScript  bool   `json:"remoteScript"`
	WorldReadable bool   `json:"worldReadable"`
	Source        string `json:"source"`
	// ContentHash is sha256 of the hook's script file when locally
	// readable (supply-chain drift detection — hash only, never content).
	ContentHash string `json:"contentHash,omitempty"`
}

// SkillObservation is an installed agent skill (names/paths only).
type SkillObservation struct {
	Tool        string `json:"tool"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	HasSkillMd  bool   `json:"hasSkillMd"`
	Kind        string `json:"kind"`
	Description string `json:"description,omitempty"`
	// ContentHash is sha256 of SKILL.md / the command file (drift
	// detection — hash only, never content).
	ContentHash string `json:"contentHash,omitempty"`
}

// BrowserDomainUse is AI-chat usage metadata for one allowlisted domain:
// visit count + first/last visit DAY. Never URLs, paths, or titles.
type BrowserDomainUse struct {
	Domain   string `json:"domain"`
	Visits   int    `json:"visits"`
	FirstDay string `json:"firstDay"`
	LastDay  string `json:"lastDay"`
}

// BrowserUseObservation is per-browser AI-web-chat usage metadata.
type BrowserUseObservation struct {
	Browser string             `json:"browser"`
	Source  string             `json:"source"`
	Domains []BrowserDomainUse `json:"domains"`
}

// AssistantBundleUse is OS-assistant usage metadata for one allowlisted
// bundle id: event count + first/last use DAY. Never content.
type AssistantBundleUse struct {
	BundleID string `json:"bundleId"`
	Uses     int    `json:"uses"`
	FirstDay string `json:"firstDay"`
	LastDay  string `json:"lastDay"`
}

// AssistantUseObservation is macOS assistant/Apple Intelligence usage
// metadata from knowledgeC.db (TCC Full Disk Access gated).
type AssistantUseObservation struct {
	Source  string               `json:"source"`
	Bundles []AssistantBundleUse `json:"bundles"`
}

// AppAccount is identity metadata for an app's signed-in account.
type AppAccount struct {
	App          string `json:"app"`
	AccountEmail string `json:"accountEmail"`
	Plan         string `json:"plan,omitempty"`
	OrgID        string `json:"orgId,omitempty"`
	Source       string `json:"source"`
}

// IngestBatch is one sensor push. Transport is additionally ML-KEM sealed.
type IngestBatch struct {
	BatchID         string                    `json:"batchId"`
	SchemaVersion   int                       `json:"schemaVersion"`
	Attribution     Attribution               `json:"attribution"`
	PushedAt        string                    `json:"pushedAt"`
	Sessions        []Session                 `json:"sessions"`
	McpServers      []McpServerObservation    `json:"mcpServers,omitempty"`
	SecretExposures []SecretExposure          `json:"secretExposures,omitempty"`
	Inventory       []InventoryItem           `json:"inventory,omitempty"`
	Hooks           []HookObservation         `json:"hooks,omitempty"`
	Skills          []SkillObservation        `json:"skills,omitempty"`
	AppAccounts     []AppAccount              `json:"appAccounts,omitempty"`
	BrowserUse      []BrowserUseObservation   `json:"browserUse,omitempty"`
	AssistantUse    []AssistantUseObservation `json:"assistantUse,omitempty"`
}

var (
	evtIDRe  = regexp.MustCompile(`^evt_[0-9a-f]{16,64}$`)
	sessIDRe = regexp.MustCompile(`^sess_[0-9a-f]{16,64}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

	actionKinds = setOf("bash", "edit", "write", "read", "search", "fetch", "mcp", "agent", "other")
	toolClasses = setOf("read", "write", "destructive", "sensitive", "dangerous")
	riskSignals = setOf("private_data_reach", "untrusted_content", "egress_path",
		"secret_shaped_input", "sensitive_path", "remote_script_pipe")
	transports  = setOf("stdio", "http", "sse", "unknown")
	detectedVia = setOf("binary", "app_bundle", "vscode_extension", "ide_extension",
		"browser_extension", "data_path", "config_path")
	eventTypes = setOf("session.start", "session.end", "prompt.user",
		"command.exec", "command.result", "file.read", "file.write", "file.delete",
		"network.indicator", "tool.call", "tool.result",
		"permission.requested", "permission.approved", "permission.denied", "config.mcp")
	sourceTypes = setOf("artifact", "hook", "otel")
	confidence  = setOf("high", "medium", "low")
	dialects    = setOf("posix", "powershell", "cmd")
	decisions   = setOf("allow", "deny", "ask", "hold", "block")
)

// DefaultEventType maps the legacy coarse kind to the normalized v2 event
// vocabulary. Explicit source-specific types always win.
func DefaultEventType(kind string) string {
	switch kind {
	case "bash":
		return "command.exec"
	case "edit", "write":
		return "file.write"
	case "read":
		return "file.read"
	case "fetch":
		return "network.indicator"
	case "mcp", "search", "agent", "other":
		return "tool.call"
	default:
		return "tool.call"
	}
}

// ApplyActionDefaults fills v2 metadata when an adapter has not supplied
// more specific classification or provenance.
func ApplyActionDefaults(a *ActionEvent, sourceType string) {
	if a.EventType == "" {
		a.EventType = DefaultEventType(a.Kind)
	}
	if a.SourceType == "" {
		a.SourceType = sourceType
	}
	if a.Confidence == "" {
		a.Confidence = "high"
	}
}

func setOf(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// Validate checks an ingest batch against schema v1 — the Go mirror of the
// server's Zod validation. Bounds match server/src/schema/events.ts exactly.
func Validate(b *IngestBatch) error {
	if b.BatchID == "" || len(b.BatchID) > 128 {
		return fmt.Errorf("batchId: required, ≤128 chars")
	}
	if b.SchemaVersion != 1 && b.SchemaVersion != 2 {
		return fmt.Errorf("schemaVersion: must be 1 or 2, got %d", b.SchemaVersion)
	}
	if err := validateAttribution(&b.Attribution); err != nil {
		return fmt.Errorf("attribution: %w", err)
	}
	if err := validateTS(b.PushedAt); err != nil {
		return fmt.Errorf("pushedAt: %w", err)
	}
	if len(b.Sessions) > 500 {
		return fmt.Errorf("sessions: max 500, got %d", len(b.Sessions))
	}
	for i := range b.Sessions {
		if err := validateSession(&b.Sessions[i], b.SchemaVersion); err != nil {
			return fmt.Errorf("sessions[%d]: %w", i, err)
		}
	}
	if len(b.McpServers) > 200 {
		return fmt.Errorf("mcpServers: max 200")
	}
	for i, m := range b.McpServers {
		if m.Tool == "" || m.Name == "" || !transports[m.Transport] || m.Source == "" {
			return fmt.Errorf("mcpServers[%d]: tool/name/transport/source invalid", i)
		}
		if len(m.EnvKeys) > 50 {
			return fmt.Errorf("mcpServers[%d]: envKeys max 50", i)
		}
	}
	if len(b.SecretExposures) > 200 {
		return fmt.Errorf("secretExposures: max 200")
	}
	for i, s := range b.SecretExposures {
		if s.Source == "" || s.Pattern == "" || len(s.Redacted) > 64 {
			return fmt.Errorf("secretExposures[%d]: source/pattern required, redacted ≤64", i)
		}
		// Privacy canary: masked excerpt must carry the ellipsis marker;
		// a "redacted" field without it is presumed raw and rejected.
		if !strings.Contains(s.Redacted, "…") {
			return fmt.Errorf("secretExposures[%d]: redacted evidence must be masked (contain …)", i)
		}
	}
	if len(b.Inventory) > 500 {
		return fmt.Errorf("inventory: max 500")
	}
	for i, it := range b.Inventory {
		if it.ToolSlug == "" || !detectedVia[it.DetectedVia] || it.Detail == "" {
			return fmt.Errorf("inventory[%d]: toolSlug/detectedVia/detail invalid", i)
		}
	}
	if len(b.Hooks) > 100 {
		return fmt.Errorf("hooks: max 100")
	}
	for i, h := range b.Hooks {
		if h.Tool == "" || h.Event == "" || h.Command == "" || len(h.Command) > 300 || h.Source == "" {
			return fmt.Errorf("hooks[%d]: tool/event/command(≤300)/source required", i)
		}
	}
	if len(b.Skills) > 200 {
		return fmt.Errorf("skills: max 200")
	}
	for i, s := range b.Skills {
		if s.Tool == "" || s.Name == "" || s.Path == "" {
			return fmt.Errorf("skills[%d]: tool/name/path required", i)
		}
		if s.Kind != "skill" && s.Kind != "command" {
			return fmt.Errorf("skills[%d]: kind must be skill|command", i)
		}
	}
	if len(b.AppAccounts) > 50 {
		return fmt.Errorf("appAccounts: max 50")
	}
	for i, a := range b.AppAccounts {
		if a.App == "" || !strings.Contains(a.AccountEmail, "@") || a.Source == "" {
			return fmt.Errorf("appAccounts[%d]: app/email/source required", i)
		}
	}
	if len(b.BrowserUse) > 20 {
		return fmt.Errorf("browserUse: max 20")
	}
	for i, bu := range b.BrowserUse {
		if bu.Browser == "" || bu.Source == "" {
			return fmt.Errorf("browserUse[%d]: browser/source required", i)
		}
		if len(bu.Domains) > 20 {
			return fmt.Errorf("browserUse[%d]: max 20 domains", i)
		}
		for j, d := range bu.Domains {
			if d.Domain == "" || d.Visits < 0 || d.FirstDay == "" || d.LastDay == "" {
				return fmt.Errorf("browserUse[%d].domains[%d]: domain/visits/days required", i, j)
			}
		}
	}
	if len(b.AssistantUse) > 5 {
		return fmt.Errorf("assistantUse: max 5")
	}
	for i, au := range b.AssistantUse {
		if au.Source == "" {
			return fmt.Errorf("assistantUse[%d]: source required", i)
		}
		if len(au.Bundles) > 20 {
			return fmt.Errorf("assistantUse[%d]: max 20 bundles", i)
		}
		for j, bu := range au.Bundles {
			if bu.BundleID == "" || bu.Uses < 0 || bu.FirstDay == "" || bu.LastDay == "" {
				return fmt.Errorf("assistantUse[%d].bundles[%d]: bundleId/uses/days required", i, j)
			}
		}
	}
	return nil
}

func validateAttribution(a *Attribution) error {
	if a.UserEmail == "" || a.MachineID == "" || a.Hostname == "" || a.AgentID == "" || a.ToolSlug == "" {
		return fmt.Errorf("userEmail/machineId/hostname/agentId/toolSlug all required")
	}
	return nil
}

func validateTS(s string) error {
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		return fmt.Errorf("invalid RFC3339 timestamp %q", s)
	}
	return nil
}

func validateSession(s *Session, schemaVersion int) error {
	if !sessIDRe.MatchString(s.SessionID) {
		return fmt.Errorf("sessionId %q must match sess_<hex16-64>", s.SessionID)
	}
	if s.ExternalSessionID == "" || len(s.ExternalSessionID) > 200 {
		return fmt.Errorf("externalSessionId: required, ≤200")
	}
	if err := validateAttribution(&s.Attribution); err != nil {
		return err
	}
	if err := validateTS(s.StartedAt); err != nil {
		return fmt.Errorf("startedAt: %w", err)
	}
	if s.EndedAt != "" {
		if err := validateTS(s.EndedAt); err != nil {
			return fmt.Errorf("endedAt: %w", err)
		}
	}
	if len(s.ParentSessionID) > 200 || len(s.SessionTreeID) > 200 || len(s.SubAgentID) > 200 {
		return fmt.Errorf("session lineage ids: max 200 chars")
	}
	if len(s.Turns) > 2000 {
		return fmt.Errorf("turns: max 2000")
	}
	for i, t := range s.Turns {
		if t.TurnID == "" {
			return fmt.Errorf("turns[%d]: turnId required", i)
		}
		if err := validateTS(t.TS); err != nil {
			return fmt.Errorf("turns[%d].ts: %w", i, err)
		}
		if t.InputTokens < 0 || t.OutputTokens < 0 || t.CacheReadTokens < 0 || t.CacheWriteTokens < 0 {
			return fmt.Errorf("turns[%d]: token counts must be nonnegative", i)
		}
	}
	if len(s.Actions) > 5000 {
		return fmt.Errorf("actions: max 5000")
	}
	for i := range s.Actions {
		if err := validateAction(&s.Actions[i]); err != nil {
			return fmt.Errorf("actions[%d]: %w", i, err)
		}
		if schemaVersion >= 2 && s.Actions[i].EventType == "" {
			return fmt.Errorf("actions[%d]: schema v2 requires eventType", i)
		}
	}
	if len(s.Tags) > 50 {
		return fmt.Errorf("tags: max 50")
	}
	if len(s.PromptSecrets) > 10 {
		return fmt.Errorf("promptSecrets: max 10")
	}
	for i, ps := range s.PromptSecrets {
		if ps.Pattern == "" || len(ps.Redacted) > 64 || !strings.Contains(ps.Redacted, "…") {
			return fmt.Errorf("promptSecrets[%d]: pattern required, redacted ≤64 and masked", i)
		}
	}
	return nil
}

func validateAction(a *ActionEvent) error {
	if !evtIDRe.MatchString(a.EventID) {
		return fmt.Errorf("eventId %q must match evt_<hex16-64>", a.EventID)
	}
	if a.SessionID == "" || a.ToolName == "" || len(a.ToolName) > 200 {
		return fmt.Errorf("sessionId/toolName required, toolName ≤200")
	}
	if a.Seq < 0 {
		return fmt.Errorf("seq must be nonnegative")
	}
	if err := validateTS(a.TS); err != nil {
		return fmt.Errorf("ts: %w", err)
	}
	if !actionKinds[a.Kind] {
		return fmt.Errorf("kind %q not in taxonomy", a.Kind)
	}
	if !toolClasses[a.ToolClass] {
		return fmt.Errorf("toolClass %q not in taxonomy", a.ToolClass)
	}
	if len(a.Input) > 500 {
		return fmt.Errorf("input: max 500 chars (on-device redaction bound)")
	}
	if len(a.TargetHost) > 253 || len(a.TargetPath) > 1024 {
		return fmt.Errorf("targetHost ≤253 / targetPath ≤1024")
	}
	if len(a.RiskSignals) > 8 {
		return fmt.Errorf("riskSignals: max 8")
	}
	for _, rs := range a.RiskSignals {
		if !riskSignals[rs] {
			return fmt.Errorf("riskSignal %q not in taxonomy", rs)
		}
	}
	if a.EventType != "" && !eventTypes[a.EventType] {
		return fmt.Errorf("eventType %q not in taxonomy", a.EventType)
	}
	if len(a.ToolCallID) > 200 || len(a.SubAgentID) > 200 {
		return fmt.Errorf("toolCallId/subAgentId: max 200 chars")
	}
	if a.SourceType != "" && !sourceTypes[a.SourceType] {
		return fmt.Errorf("sourceType %q not in taxonomy", a.SourceType)
	}
	if a.Confidence != "" && !confidence[a.Confidence] {
		return fmt.Errorf("confidence %q not in taxonomy", a.Confidence)
	}
	if a.CommandDialect != "" && !dialects[a.CommandDialect] {
		return fmt.Errorf("commandDialect %q not in taxonomy", a.CommandDialect)
	}
	if a.Decision != "" && !decisions[a.Decision] {
		return fmt.Errorf("decision %q not in taxonomy", a.Decision)
	}
	if a.SourceRef != nil {
		if len(a.SourceRef.SourcePath) > 1024 {
			return fmt.Errorf("sourceRef.sourcePath: max 1024 chars")
		}
		if a.SourceRef.RecordIndex != nil && (*a.SourceRef.RecordIndex < 0 || *a.SourceRef.RecordIndex > 10_000_000) {
			return fmt.Errorf("sourceRef.recordIndex: must be 0..10000000")
		}
		if a.SourceRef.RecordSHA256 != "" && !sha256Re.MatchString(a.SourceRef.RecordSHA256) {
			return fmt.Errorf("sourceRef.recordSha256: must be lowercase sha256 hex")
		}
	}
	if a.ExitCode != nil && (*a.ExitCode < -2147483648 || *a.ExitCode > 2147483647) {
		return fmt.Errorf("exitCode: must fit signed 32-bit integer")
	}
	if a.DurationMS != nil && (*a.DurationMS < 0 || *a.DurationMS > 31_536_000_000) {
		return fmt.Errorf("durationMs: must be 0..31536000000")
	}
	if a.DiffSHA256 != "" && !sha256Re.MatchString(a.DiffSHA256) {
		return fmt.Errorf("diffSha256: must be lowercase sha256 hex")
	}
	if a.DiffBytes != nil && *a.DiffBytes < 0 {
		return fmt.Errorf("diffBytes: must be nonnegative")
	}
	return nil
}

// LoadBatch reads and validates a fixture file.
func LoadBatch(path string) (*IngestBatch, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b IngestBatch
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := Validate(&b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &b, nil
}
