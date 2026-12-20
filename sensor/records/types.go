// Package records defines Aperture's versioned local NDJSON record stream,
// redaction-safe envelope constructors, and bounded local sinks.
package records

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/indicators"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/rules"
)

const SchemaVersion = 1

// Record types emitted in the local stream. Session records carry the
// attribution/turn/lineage header that event and shipping consumers need;
// findings remain local metadata (the server recomputes its own detections).
const (
	RecordScanSummary = "scan_summary"
	RecordSession     = "session"
	RecordEvent       = "event"
	RecordFinding     = "finding"
	RecordIndicator   = "indicator"
	RecordEnforcement = "enforcement"
)

const (
	DefaultMaxFileBytes   int64 = 16 * 1024 * 1024
	DefaultMaxFileBackups       = 5
)

// Endpoint identifies the producing machine/user. It carries attribution
// metadata only — never tokens, prompts, or file contents.
type Endpoint struct {
	MachineID string `json:"machineId"`
	Hostname  string `json:"hostname"`
	UserEmail string `json:"userEmail"`
	OS        string `json:"os,omitempty"`
	Arch      string `json:"arch,omitempty"`
}

// Redaction documents the privacy state of every emitted record. Local
// records are always redacted; raw content inclusion is rejected.
type Redaction struct {
	Status             string `json:"status"` // redacted
	RawContentIncluded bool   `json:"rawContentIncluded"`
}

// Envelope is one NDJSON record. Data is the type-specific JSON payload.
type Envelope struct {
	RecordType    string              `json:"recordType"`
	SchemaVersion int                 `json:"schemaVersion"`
	RunID         string              `json:"runId"`
	RecordID      string              `json:"recordId"`
	ObservedAt    string              `json:"observedAt"`
	Endpoint      Endpoint            `json:"endpoint"`
	Redaction     Redaction           `json:"redaction"`
	SourceRef     *contract.SourceRef `json:"sourceRef,omitempty"`
	Data          json.RawMessage     `json:"data"`
}

// SessionData is the session-record payload (actions travel as separate
// event records so streams remain append-friendly and composable).
type SessionData struct {
	SessionID         string                     `json:"sessionId"`
	ExternalSessionID string                     `json:"externalSessionId"`
	Attribution       contract.Attribution       `json:"attribution"`
	StartedAt         string                     `json:"startedAt"`
	EndedAt           string                     `json:"endedAt,omitempty"`
	RepoRemote        string                     `json:"repoRemote,omitempty"`
	GitBranch         string                     `json:"gitBranch,omitempty"`
	ParentSessionID   string                     `json:"parentSessionId,omitempty"`
	SessionTreeID     string                     `json:"sessionTreeId,omitempty"`
	SubAgentID        string                     `json:"subAgentId,omitempty"`
	Turns             []contract.Turn            `json:"turns"`
	Tags              []string                   `json:"tags,omitempty"`
	PromptSecrets     []contract.PromptSecretHit `json:"promptSecrets,omitempty"`
}

// SummaryData is the scan_summary payload: bounded counts and warnings.
type SummaryData struct {
	BatchID         string   `json:"batchId,omitempty"`
	Sessions        int      `json:"sessions"`
	Actions         int      `json:"actions"`
	Findings        int      `json:"findings"`
	Indicators      int      `json:"indicators"`
	McpServers      int      `json:"mcpServers"`
	SecretExposures int      `json:"secretExposures"`
	Inventory       int      `json:"inventory"`
	Hooks           int      `json:"hooks"`
	Skills          int      `json:"skills"`
	AppAccounts     int      `json:"appAccounts"`
	BrowserUse      int      `json:"browserUse"`
	AssistantUse    int      `json:"assistantUse"`
	Warnings        []string `json:"warnings,omitempty"`
}

// EnforcementData is the metadata-only enforcement decision payload.
type EnforcementData struct {
	AgentID    string `json:"agentId"`
	ToolName   string `json:"toolName"`
	ToolClass  string `json:"toolClass"`
	Decision   string `json:"decision"`
	Rule       string `json:"rule"`
	TargetHost string `json:"targetHost,omitempty"`
	TS         string `json:"ts"`
}

var (
	runIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	recordIDRe = regexp.MustCompile(`^rec_[0-9a-f]{16,64}$`)
)

// NewRunID returns a unique, sortable-ish run identifier.
func NewRunID(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("run_%d", now.UnixNano())
	}
	return fmt.Sprintf("run_%d_%s", now.UnixNano(), hex.EncodeToString(b[:]))
}

func (s SessionData) Contract(actions []contract.ActionEvent) contract.Session {
	turns := append([]contract.Turn{}, s.Turns...)
	if turns == nil {
		turns = []contract.Turn{}
	}
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return contract.Session{
		SessionID: s.SessionID, ExternalSessionID: s.ExternalSessionID,
		Attribution: s.Attribution, StartedAt: s.StartedAt, EndedAt: s.EndedAt,
		RepoRemote: s.RepoRemote, GitBranch: s.GitBranch,
		ParentSessionID: s.ParentSessionID, SessionTreeID: s.SessionTreeID,
		SubAgentID: s.SubAgentID, Turns: turns, Actions: actions,
		Tags:          append([]string(nil), s.Tags...),
		PromptSecrets: append([]contract.PromptSecretHit(nil), s.PromptSecrets...),
	}
}

func sessionData(s contract.Session) SessionData {
	turns := append([]contract.Turn{}, s.Turns...)
	if turns == nil {
		turns = []contract.Turn{}
	}
	return SessionData{
		SessionID: s.SessionID, ExternalSessionID: s.ExternalSessionID,
		Attribution: s.Attribution, StartedAt: s.StartedAt, EndedAt: s.EndedAt,
		RepoRemote: s.RepoRemote, GitBranch: s.GitBranch,
		ParentSessionID: s.ParentSessionID, SessionTreeID: s.SessionTreeID,
		SubAgentID: s.SubAgentID, Turns: turns,
		Tags:          append([]string(nil), s.Tags...),
		PromptSecrets: append([]contract.PromptSecretHit(nil), s.PromptSecrets...),
	}
}

func endpointFor(a contract.Attribution) Endpoint {
	return Endpoint{
		MachineID: a.MachineID, Hostname: a.Hostname, UserEmail: a.UserEmail,
		OS: runtime.GOOS, Arch: runtime.GOARCH,
	}
}

func recordID(kind, runID string, parts ...string) string {
	sum := sha256.Sum256([]byte(kind + "|" + runID + "|" + joinParts(parts)))
	return "rec_" + hex.EncodeToString(sum[:16])
}

func joinParts(parts []string) string {
	var out bytes.Buffer
	for i, p := range parts {
		if i > 0 {
			out.WriteByte('|')
		}
		out.WriteString(p)
	}
	return out.String()
}

func makeEnvelope(kind, runID, id string, observed time.Time, endpoint Endpoint, ref *contract.SourceRef, payload any) (Envelope, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, err
	}
	var source *contract.SourceRef
	if ref != nil {
		cp := *ref
		if ref.RecordIndex != nil {
			idx := *ref.RecordIndex
			cp.RecordIndex = &idx
		}
		source = &cp
	}
	return Envelope{
		RecordType: kind, SchemaVersion: SchemaVersion, RunID: runID, RecordID: id,
		ObservedAt: observed.UTC().Format(time.RFC3339Nano),
		Endpoint:   endpoint,
		Redaction:  Redaction{Status: "redacted", RawContentIncluded: false},
		SourceRef:  source, Data: data,
	}, nil
}

// BatchOptions configures deterministic record conversion.
type BatchOptions struct {
	RunID      string
	ObservedAt time.Time
	Warnings   []string
	Indicators []indicators.Indicator
}

// FromBatch converts a validated ingest batch + optional local findings into
// the full record stream (summary, session/event groups, findings). All
// content is redacted before emission; raw prompts/secrets are never added.
func FromBatch(batch *contract.IngestBatch, findings []rules.LocalFinding, opts BatchOptions) ([]Envelope, error) {
	if batch == nil {
		return nil, fmt.Errorf("records: batch required")
	}
	if err := contract.Validate(batch); err != nil {
		return nil, fmt.Errorf("records: batch invalid: %w", err)
	}
	now := opts.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	runID := opts.RunID
	if runID == "" {
		runID = NewRunID(now)
	}
	if !runIDRe.MatchString(runID) {
		return nil, fmt.Errorf("records: invalid run id %q", runID)
	}

	sessions := append([]contract.Session(nil), batch.Sessions...)
	sort.SliceStable(sessions, func(i, j int) bool { return sessions[i].SessionID < sessions[j].SessionID })
	sortedFindings := append([]rules.LocalFinding(nil), findings...)
	sort.SliceStable(sortedFindings, func(i, j int) bool {
		if sortedFindings[i].SessionID != sortedFindings[j].SessionID {
			return sortedFindings[i].SessionID < sortedFindings[j].SessionID
		}
		if sortedFindings[i].RuleID != sortedFindings[j].RuleID {
			return sortedFindings[i].RuleID < sortedFindings[j].RuleID
		}
		return sortedFindings[i].EventID < sortedFindings[j].EventID
	})

	actionCount := 0
	for i := range sessions {
		actionCount += len(sessions[i].Actions)
	}
	warnings := make([]string, 0, len(opts.Warnings))
	for _, w := range opts.Warnings {
		warnings = append(warnings, redact.Cap(redact.Text(w), 300))
	}
	summary := SummaryData{
		BatchID: batch.BatchID, Sessions: len(sessions), Actions: actionCount,
		Findings: len(sortedFindings), Indicators: len(opts.Indicators), McpServers: len(batch.McpServers),
		SecretExposures: len(batch.SecretExposures), Inventory: len(batch.Inventory),
		Hooks: len(batch.Hooks), Skills: len(batch.Skills),
		AppAccounts: len(batch.AppAccounts), BrowserUse: len(batch.BrowserUse),
		AssistantUse: len(batch.AssistantUse), Warnings: warnings,
	}
	out := make([]Envelope, 0, 1+len(sessions)+actionCount+len(sortedFindings)+len(opts.Indicators))
	summaryEnv, err := makeEnvelope(
		RecordScanSummary, runID, recordID(RecordScanSummary, runID),
		now, endpointFor(batch.Attribution), nil, summary,
	)
	if err != nil {
		return nil, err
	}
	out = append(out, summaryEnv)

	for _, s := range sessions {
		sessionEnv, err := makeEnvelope(
			RecordSession, runID, recordID(RecordSession, runID, s.SessionID),
			now, endpointFor(s.Attribution), nil, sessionData(s),
		)
		if err != nil {
			return nil, err
		}
		out = append(out, sessionEnv)
		actions := append([]contract.ActionEvent(nil), s.Actions...)
		sort.SliceStable(actions, func(i, j int) bool {
			if actions[i].TS != actions[j].TS {
				return actions[i].TS < actions[j].TS
			}
			if actions[i].Seq != actions[j].Seq {
				return actions[i].Seq < actions[j].Seq
			}
			return actions[i].EventID < actions[j].EventID
		})
		for _, a := range actions {
			ev := a
			ev.Input = redact.Cap(redact.Text(ev.Input), 500)
			eventEnv, err := makeEnvelope(
				RecordEvent, runID, recordID(RecordEvent, runID, s.SessionID, ev.EventID),
				now, endpointFor(s.Attribution), ev.SourceRef, ev,
			)
			if err != nil {
				return nil, err
			}
			out = append(out, eventEnv)
		}
	}

	for _, f := range sortedFindings {
		keyParts := append([]string{f.RuleID, f.RuleVersion, f.SessionID, f.EventID}, f.EventIDs...)
		findingEnv, err := makeEnvelope(
			RecordFinding, runID, recordID(RecordFinding, runID, keyParts...),
			now, endpointFor(batch.Attribution), nil, f,
		)
		if err != nil {
			return nil, err
		}
		out = append(out, findingEnv)
	}

	inds := append([]indicators.Indicator(nil), opts.Indicators...)
	sort.SliceStable(inds, func(i, j int) bool {
		if inds[i].Type != inds[j].Type {
			return inds[i].Type < inds[j].Type
		}
		return inds[i].Value < inds[j].Value
	})
	for _, ind := range inds {
		indEnv, err := makeEnvelope(
			RecordIndicator, runID, recordID(RecordIndicator, runID, ind.Type, ind.Value),
			now, endpointFor(batch.Attribution), nil, ind,
		)
		if err != nil {
			return nil, err
		}
		out = append(out, indEnv)
	}
	return out, nil
}

// FromEnforcement converts metadata-only enforcement decisions to records.
func FromEnforcement(decisions []EnforcementData, endpoint Endpoint, runID string, observed time.Time) ([]Envelope, error) {
	if observed.IsZero() {
		observed = time.Now().UTC()
	}
	if runID == "" {
		runID = NewRunID(observed)
	}
	if !runIDRe.MatchString(runID) {
		return nil, fmt.Errorf("records: invalid run id %q", runID)
	}
	if endpoint.MachineID == "" || endpoint.Hostname == "" || endpoint.UserEmail == "" {
		return nil, fmt.Errorf("records: enforcement endpoint requires machineId/hostname/userEmail")
	}
	out := make([]Envelope, 0, len(decisions))
	for i, d := range decisions {
		if d.AgentID == "" || d.ToolName == "" || d.Decision == "" || d.Rule == "" || d.TS == "" {
			return nil, fmt.Errorf("records: enforcement[%d] missing required metadata", i)
		}
		env, err := makeEnvelope(
			RecordEnforcement, runID,
			recordID(RecordEnforcement, runID, d.AgentID, d.ToolName, d.Decision, d.Rule, d.TS),
			observed, endpoint, nil, d,
		)
		if err != nil {
			return nil, err
		}
		out = append(out, env)
	}
	return out, nil
}

// EmitMask selects record kinds for sinks.
type EmitMask uint8

const (
	EmitEvents EmitMask = 1 << iota
	EmitFindings
	EmitIndicators
	EmitSummary
	EmitEnforcement
	EmitAll = EmitEvents | EmitFindings | EmitIndicators | EmitSummary | EmitEnforcement
)

// ParseEmit parses the --emit value.
func ParseEmit(s string) (EmitMask, error) {
	switch s {
	case "events":
		return EmitEvents, nil
	case "findings":
		return EmitFindings, nil
	case "indicators":
		return EmitIndicators, nil
	case "summary":
		return EmitSummary, nil
	case "enforcement":
		return EmitEnforcement, nil
	case "all":
		return EmitAll, nil
	default:
		return 0, fmt.Errorf("emit must be events|findings|indicators|summary|enforcement|all")
	}
}

// Select filters a record stream by emit mask while preserving order.
func Select(envelopes []Envelope, mask EmitMask) []Envelope {
	out := make([]Envelope, 0, len(envelopes))
	for _, env := range envelopes {
		var include bool
		switch env.RecordType {
		case RecordSession, RecordEvent:
			include = mask&EmitEvents != 0
		case RecordFinding:
			include = mask&EmitFindings != 0
		case RecordIndicator:
			include = mask&EmitIndicators != 0
		case RecordScanSummary:
			include = mask&EmitSummary != 0
		case RecordEnforcement:
			include = mask&EmitEnforcement != 0
		}
		if include {
			out = append(out, env)
		}
	}
	return out
}

// ValidateEnvelope enforces the closed record envelope schema and privacy
// invariants. Raw-content inclusion is always rejected.
func ValidateEnvelope(env *Envelope) error {
	if env.RecordType == "" {
		return fmt.Errorf("recordType: required")
	}
	switch env.RecordType {
	case RecordScanSummary, RecordSession, RecordEvent, RecordFinding, RecordIndicator, RecordEnforcement:
	default:
		return fmt.Errorf("recordType: unknown %q", env.RecordType)
	}
	if env.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schemaVersion: must be %d", SchemaVersion)
	}
	if env.RunID == "" || !runIDRe.MatchString(env.RunID) {
		return fmt.Errorf("runId: invalid or missing")
	}
	if env.RecordID == "" || !recordIDRe.MatchString(env.RecordID) {
		return fmt.Errorf("recordId: must match %s", recordIDRe.String())
	}
	if _, err := time.Parse(time.RFC3339Nano, env.ObservedAt); err != nil {
		return fmt.Errorf("observedAt: must be RFC3339")
	}
	if env.Endpoint.MachineID == "" || env.Endpoint.Hostname == "" || env.Endpoint.UserEmail == "" {
		return fmt.Errorf("endpoint: machineId/hostname/userEmail required")
	}
	if env.Redaction.Status != "redacted" {
		return fmt.Errorf("redaction.status: must be redacted")
	}
	if env.Redaction.RawContentIncluded {
		return fmt.Errorf("redaction.rawContentIncluded: must be false")
	}
	if env.SourceRef != nil {
		if len(env.SourceRef.SourcePath) > 1024 {
			return fmt.Errorf("sourceRef.sourcePath: max 1024 chars")
		}
		if env.SourceRef.RecordIndex != nil && (*env.SourceRef.RecordIndex < 0 || *env.SourceRef.RecordIndex > 10_000_000) {
			return fmt.Errorf("sourceRef.recordIndex: out of range")
		}
		if env.SourceRef.RecordSHA256 != "" && !sha256Re.MatchString(env.SourceRef.RecordSHA256) {
			return fmt.Errorf("sourceRef.recordSha256: invalid sha256 hex")
		}
	}
	if len(env.Data) == 0 || !json.Valid(env.Data) {
		return fmt.Errorf("data: valid JSON required")
	}
	trimmed := bytes.TrimSpace(env.Data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("data: object required")
	}
	return nil
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DecodeEnvelope parses and validates one NDJSON record line.
func DecodeEnvelope(line []byte) (Envelope, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return Envelope{}, fmt.Errorf("empty record")
	}
	if len(line) > 64*1024*1024 {
		return Envelope{}, fmt.Errorf("record exceeds 64 MiB")
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Envelope{}, fmt.Errorf("trailing data after record")
	}
	if err := ValidateEnvelope(&env); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// MarshalLine validates and serializes one record line (newline included).
func MarshalLine(env *Envelope) ([]byte, error) {
	if err := ValidateEnvelope(env); err != nil {
		return nil, err
	}
	line, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if int64(len(line))+1 > 64*1024*1024 {
		return nil, fmt.Errorf("record exceeds 64 MiB")
	}
	return append(line, '\n'), nil
}

// WriteNDJSON writes a stream of validated record lines to w.
func WriteNDJSON(w io.Writer, envelopes []Envelope) error {
	for i := range envelopes {
		line, err := MarshalLine(&envelopes[i])
		if err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
	}
	return nil
}

// FileSink appends records to a private 0600 file with size-based rotation.
type FileSink struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
}

type FileSinkOptions struct {
	MaxBytes   int64
	MaxBackups int
}

func NewFileSink(path string, opts FileSinkOptions) (*FileSink, error) {
	if path == "" || path == "-" {
		return nil, fmt.Errorf("file sink requires a path")
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = DefaultMaxFileBytes
	}
	if opts.MaxBytes < 1 {
		return nil, fmt.Errorf("file sink max bytes must be positive")
	}
	if opts.MaxBackups == 0 {
		opts.MaxBackups = DefaultMaxFileBackups
	}
	if opts.MaxBackups < 0 {
		return nil, fmt.Errorf("file sink max backups must be nonnegative")
	}
	path = filepath.Clean(path)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("file sink path must be a regular non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return &FileSink{path: path, maxBytes: opts.MaxBytes, maxBackups: opts.MaxBackups}, nil
}

func (s *FileSink) rotateLocked() error {
	if s.maxBackups == 0 {
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	backup := func(i int) string { return fmt.Sprintf("%s.%d", s.path, i) }
	if err := os.Remove(backup(s.maxBackups)); err != nil && !os.IsNotExist(err) {
		return err
	}
	for i := s.maxBackups - 1; i >= 1; i-- {
		src, dst := backup(i), backup(i+1)
		if _, err := os.Lstat(src); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		_ = os.Remove(dst)
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	_ = os.Remove(backup(1))
	if err := os.Rename(s.path, backup(1)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Write validates and appends envelopes, rotating before a line would
// exceed MaxBytes. The active file and rotated backups are mode 0600.
func (s *FileSink) Write(envelopes []Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	var size int64
	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("file sink path must be a regular non-symlink file")
		}
		size = info.Size()
	} else if !os.IsNotExist(err) {
		return err
	}
	for i := range envelopes {
		line, err := MarshalLine(&envelopes[i])
		if err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		lineLen := int64(len(line))
		if lineLen > s.maxBytes {
			return fmt.Errorf("record %d exceeds max file bytes (%d > %d)", i, lineLen, s.maxBytes)
		}
		if size > 0 && size+lineLen > s.maxBytes {
			if err := s.rotateLocked(); err != nil {
				return err
			}
			size = 0
		}
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			if err := f.Chmod(0o600); err != nil {
				_ = f.Close()
				return err
			}
		}
		if _, err := f.Write(line); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		size += lineLen
	}
	return nil
}

// Path returns the active output path.
func (s *FileSink) Path() string { return s.path }
