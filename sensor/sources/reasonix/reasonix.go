// Package reasonix reads Reasonix (DeepSeek-Reasonix) local session transcripts.
//
// Reasonix resolves its home from REASONIX_HOME (expanded/absolute), else
// ~/.reasonix on Unix or %APPDATA%/reasonix on Windows (with a
// %USERPROFILE%/AppData/Roaming/reasonix fallback). State lives under
// REASONIX_STATE_HOME when set, otherwise the home root, with sessions under
// <state>/sessions/, per-project sessions under
// <state>/projects/<slug>/sessions/, and persisted subagent transcripts under
// <sessions>/subagents/<ref>.jsonl plus <ref>.meta.json sidecars.
//
// The authoritative transcript is <session>.jsonl: <session>.events.jsonl is
// replayed when present, using native replace/append records (schemas 1, 3,
// 4, 5) or the legacy schema 2 message DAG (selected-head materialization with
// patch/redact/system/fork/rewind/select/retire markers). When the event log
// is absent or unsupported, <session>.jsonl is read as one provider.Message
// JSON per line. Duplicate snapshot rows are not expected in the native log;
// legacy fallback rows are read as recorded.
//
// Prompt-secret scanning is limited to genuine human user text in root
// sessions: it prefers raw_content (the user-authored text before host
// injections), skips host_authored/origin=host rows, leading transient blocks,
// executor handoffs, trailing delivery-runtime/execution-policy/memory-recall
// blocks, plan-mode markers, synthetic host turns, mid-turn host notices, and
// subagent/compaction prompts. Assistant text/reasoning, images, tool
// arguments' file contents, tool results/outputs, and raw JSONL payloads are
// never prompt-scanned or emitted as prompt text.
//
// Per-session token usage comes only from <session>.jsonl.telemetry.json
// (usage report version 1): fresh input = promptTokens - cacheHitTokens,
// cache read = cacheHitTokens, cache write = 0, output = completionTokens.
// Daily global stats JSONL files carry no session IDs and are not used. Every
// emitted session carries one aggregate session_rollup turn (zero-token when no
// telemetry exists); the message format has no per-turn usage.
//
// Tool calls become classified actions with native tool_call_id pairing.
// Shell aliases normalize to bash and web tools to an egress fetch; tool
// arguments (raw JSON strings) provide command/path inputs; tool results carry
// structured tool_execution exit codes/durations and tool_failure error state,
// with bash exit-code text fallback, foreground-success exit 0, error exit 1,
// and derived call-to-result durations when explicit metadata is absent.
//
// Reasonix upstream is archived/discontinued (final release v2.61.0); this
// adapter decodes the final local format. Symlinked/non-regular artifacts and
// roots are refused and malformed artifacts emit content-free diagnostics.
package reasonix

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "reasonix"

const (
	maxSessions            = 2000
	maxMessagesPerSession  = 50_000
	maxEventRecords        = 100_000
	maxActions             = 5000
	maxMetaBytes           = 1 * 1024 * 1024
	maxTranscriptLineBytes = 32 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
)

var exitCodeRe = regexp.MustCompile(`(?i)(?:(?:Command|Process) exited with code|Exit code|exited with code)\s*:?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	return len(sessionRoots(nil)) > 0
}

func expandReasonixDir(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = os.ExpandEnv(raw)
	home, _ := os.UserHomeDir()
	if raw == "~" {
		if home != "" {
			raw = home
		}
	} else if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if home != "" {
			raw = filepath.Join(home, raw[2:])
		}
	}
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	return filepath.Clean(raw)
}

// reasonixHomeDir mirrors the host's home resolution: REASONIX_HOME wins after
// expansion/absolutization, then ~/.reasonix on Unix or %APPDATA%/reasonix on
// Windows with a %USERPROFILE%/AppData/Roaming/reasonix fallback.
func reasonixHomeDir() string {
	if override := expandReasonixDir(os.Getenv("REASONIX_HOME")); override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		if dir := strings.TrimSpace(os.Getenv("APPDATA")); dir != "" {
			return filepath.Clean(filepath.Join(dir, "reasonix"))
		}
		home := strings.TrimSpace(os.Getenv("USERPROFILE"))
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		if home != "" {
			return filepath.Clean(filepath.Join(home, "AppData", "Roaming", "reasonix"))
		}
		if dir, err := os.UserConfigDir(); err == nil && dir != "" {
			return filepath.Clean(filepath.Join(dir, "reasonix"))
		}
		return ""
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		return filepath.Clean(filepath.Join(home, ".reasonix"))
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Clean(filepath.Join(dir, "reasonix"))
	}
	return ""
}

// reasonixStateRoot mirrors Roots.Dir(RootState): REASONIX_STATE_HOME moves
// sessions/archives/memory only, defaulting to the Reasonix home root.
func reasonixStateRoot() string {
	if override := expandReasonixDir(os.Getenv("REASONIX_STATE_HOME")); override != "" {
		return override
	}
	return reasonixHomeDir()
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func sessionRoots(diag *sources.Diagnostics) []string {
	state := reasonixStateRoot()
	if state == "" {
		return nil
	}
	var roots []string
	addRoot := func(path string) {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return
		}
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "Reasonix session directory could not be read")
			return
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix session directory refused")
			return
		}
		roots = append(roots, path)
	}
	addRoot(filepath.Join(state, "sessions"))
	projects := filepath.Join(state, "projects")
	info, err := os.Lstat(projects)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix projects directory refused")
		} else if entries, readErr := os.ReadDir(projects); readErr != nil {
			diag.AddCount("unreadable-directory", 1, "Reasonix projects directory could not be read")
		} else {
			for _, entry := range entries {
				projectDir := filepath.Join(projects, entry.Name())
				st, statErr := os.Lstat(projectDir)
				if statErr != nil {
					if !os.IsNotExist(statErr) {
						diag.AddCount("unreadable-directory", 1, "Reasonix project directory could not be inspected")
					}
					continue
				}
				if st.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-session-artifact", 1, "symlinked Reasonix project directory refused")
					continue
				}
				if !st.IsDir() {
					continue
				}
				addRoot(filepath.Join(projectDir, "sessions"))
			}
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-directory", 1, "Reasonix projects directory could not be read")
	}
	return roots
}

var jsonlSidecarSuffixes = []string{
	".events.jsonl",
	".conflicts.jsonl",
	".guardian.jsonl",
	".wire.jsonl",
	".adjudication.jsonl",
	".execution.jsonl",
	".turns.jsonl",
}

func isPrimaryTranscriptName(name string) bool {
	name = strings.TrimSpace(name)
	if !strings.HasSuffix(name, ".jsonl") {
		return false
	}
	for _, suffix := range jsonlSidecarSuffixes {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	// Legacy flat subagent transcripts are meaningful only through their
	// parent session, and the current layout stores them under subagents/.
	if strings.HasPrefix(name, "subagent-") {
		return false
	}
	return true
}

func validSubagentRef(ref string) bool {
	if !strings.HasPrefix(ref, "sa_") || len(ref) <= 3 {
		return false
	}
	for _, r := range ref {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	roots := sessionRoots(diag)
	if len(roots) == 0 {
		return nil, nil
	}
	var out []contract.Session
	seen := map[string]bool{}
	limitHit := false
	add := func(sess *contract.Session) {
		if sess == nil {
			return
		}
		if seen[sess.ExternalSessionID] {
			return
		}
		seen[sess.ExternalSessionID] = true
		out = append(out, *sess)
	}
	for _, root := range roots {
		if len(out) >= maxSessions {
			limitHit = true
			break
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "Reasonix sessions directory could not be read")
			continue
		}
		for _, entry := range entries {
			if len(out) >= maxSessions {
				limitHit = true
				break
			}
			name := entry.Name()
			if !isPrimaryTranscriptName(name) {
				continue
			}
			transcriptPath := filepath.Join(root, name)
			info, err := os.Lstat(transcriptPath)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-session", 1, "Reasonix transcript could not be inspected")
				}
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix transcript refused")
				continue
			}
			if opts.SinceMillis > 0 && latestSessionMtimeMS(transcriptPath) < opts.SinceMillis {
				continue
			}
			add(parseRootSession(transcriptPath, opts))
		}
		scanSubagents(root, opts, &limitHit, add, func() int { return len(out) })
		if limitHit {
			break
		}
	}
	if limitHit {
		diag.AddCount("session-limit-reached", 1, "additional Reasonix sessions skipped")
	}
	return out, nil
}

func scanSubagents(root string, opts sources.ScanOpts, limitHit *bool, add func(*contract.Session), count func() int) {
	diag := opts.Diagnostics
	subDir := filepath.Join(root, "subagents")
	info, err := os.Lstat(subDir)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "Reasonix subagents directory could not be read")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix subagents directory refused")
		return
	}
	entries, err := os.ReadDir(subDir)
	if err != nil {
		diag.AddCount("unreadable-directory", 1, "Reasonix subagents directory could not be read")
		return
	}
	for _, entry := range entries {
		if count() >= maxSessions {
			*limitHit = true
			return
		}
		name := entry.Name()
		if !isPrimaryTranscriptName(name) {
			continue
		}
		ref := strings.TrimSuffix(name, ".jsonl")
		if !validSubagentRef(ref) {
			continue
		}
		transcriptPath := filepath.Join(subDir, name)
		st, err := os.Lstat(transcriptPath)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-session", 1, "Reasonix subagent transcript could not be inspected")
			}
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix subagent transcript refused")
			continue
		}
		if opts.SinceMillis > 0 && latestSessionMtimeMS(transcriptPath) < opts.SinceMillis {
			continue
		}
		meta := readSubagentMeta(filepath.Join(subDir, ref+".meta.json"), diag)
		sess := parseSubagent(ref, transcriptPath, meta, opts)
		if sess == nil {
			continue
		}
		// Count deduped output sessions conservatively; the caller also checks
		// maxSessions between roots. Duplicate external ids are skipped.
		add(sess)
	}
}

type branchMeta struct {
	ID            string `json:"id"`
	ParentID      string `json:"parent_id"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	Model         string `json:"model"`
	WorkspaceRoot string `json:"workspace_root"`
	Superseded    bool   `json:"superseded"`
}

type subagentMeta struct {
	Ref              string `json:"ref"`
	CreatedAt        string `json:"createdAt"`
	UpdatedAt        string `json:"updatedAt"`
	Status           string `json:"status"`
	Kind             string `json:"kind"`
	Name             string `json:"name"`
	ExecutionID      string `json:"executionId"`
	WorkspaceRoot    string `json:"workspaceRoot"`
	ParentSession    string `json:"parentSession"`
	ParentToolCallID string `json:"parentToolCallId"`
	ParentTurn       string `json:"parentTurn"`
	ForkedFrom       string `json:"forkedFrom"`
	Model            string `json:"model"`
	Effort           string `json:"effort"`
}

type telemetryReport struct {
	Version int `json:"version"`
	Usage   struct {
		PromptTokens     int64 `json:"promptTokens"`
		CompletionTokens int64 `json:"completionTokens"`
		ReasoningTokens  int64 `json:"reasoningTokens"`
		CacheHitTokens   int64 `json:"cacheHitTokens"`
		CacheMissTokens  int64 `json:"cacheMissTokens"`
		RequestCount     int64 `json:"requestCount"`
	} `json:"usage"`
}

type telemetryUsage struct {
	valid            bool
	promptTokens     int64
	completionTokens int64
	cacheHitTokens   int64
}

type rawToolCall struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Arguments    json.RawMessage `json:"arguments"`
	ResolvedName string          `json:"resolved_name"`
}

type rawToolExecution struct {
	Kind       string `json:"kind"`
	Shell      string `json:"shell"`
	State      string `json:"state"`
	ExitCode   *int   `json:"exitCode"`
	DurationMs int64  `json:"durationMs"`
}

type rawToolFailure struct {
	RefusalCode string `json:"refusalCode"`
	Blocked     bool   `json:"blocked"`
}

type rawMessage struct {
	ID               string            `json:"id"`
	Role             string            `json:"role"`
	Content          string            `json:"content"`
	RawContent       string            `json:"raw_content"`
	HostAuthored     bool              `json:"host_authored"`
	Origin           json.RawMessage   `json:"origin"`
	ModelRef         string            `json:"modelRef"`
	ReasoningContent string            `json:"reasoning_content"`
	Images           []json.RawMessage `json:"images"`
	ToolCalls        []rawToolCall     `json:"tool_calls"`
	ToolCallID       string            `json:"tool_call_id"`
	Name             string            `json:"name"`
	CreatedAt        int64             `json:"createdAt"`
	ToolExecution    *rawToolExecution `json:"tool_execution"`
	ToolFailure      *rawToolFailure   `json:"tool_failure"`
}

type transcriptMessage struct {
	msg  rawMessage
	tsMS int64
}

type transcriptResult struct {
	messages    []transcriptMessage
	recordTimes []int64
	sourcePath  string
	damaged     bool
}

func parseISOMs(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func fileMtimeMS(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0
	}
	return info.ModTime().UnixMilli()
}

func latestSessionMtimeMS(transcriptPath string) int64 {
	stem := strings.TrimSuffix(transcriptPath, ".jsonl")
	paths := []string{
		transcriptPath,
		stem + ".events.jsonl",
		transcriptPath + ".meta",
		transcriptPath + ".telemetry.json",
	}
	var latest int64
	for _, path := range paths {
		if ms := fileMtimeMS(path); ms > latest {
			latest = ms
		}
	}
	return latest
}

func validRole(role string) bool {
	switch strings.TrimSpace(role) {
	case "system", "user", "assistant", "tool":
		return true
	default:
		return false
	}
}

func readBranchMeta(transcriptPath string, diag *sources.Diagnostics) (branchMeta, bool) {
	path := transcriptPath + ".meta"
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "Reasonix branch metadata could not be inspected")
		}
		return branchMeta{}, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix branch metadata refused")
		return branchMeta{}, false
	}
	data, err := sources.ReadFileBounded(path, maxMetaBytes)
	if err != nil {
		diag.AddCount("malformed-session-meta", 1, "Reasonix branch metadata unreadable")
		return branchMeta{}, false
	}
	var meta branchMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		diag.AddCount("malformed-session-meta", 1, "Reasonix branch metadata malformed")
		return branchMeta{}, false
	}
	return meta, true
}

func readSubagentMeta(path string, diag *sources.Diagnostics) subagentMeta {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "Reasonix subagent metadata could not be inspected")
		}
		return subagentMeta{}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix subagent metadata refused")
		return subagentMeta{}
	}
	data, err := sources.ReadFileBounded(path, maxMetaBytes)
	if err != nil {
		diag.AddCount("malformed-session-meta", 1, "Reasonix subagent metadata unreadable")
		return subagentMeta{}
	}
	var meta subagentMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		diag.AddCount("malformed-session-meta", 1, "Reasonix subagent metadata malformed")
		return subagentMeta{}
	}
	return meta
}

func readTelemetry(transcriptPath string, diag *sources.Diagnostics) telemetryUsage {
	path := transcriptPath + ".telemetry.json"
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "Reasonix telemetry could not be inspected")
		}
		return telemetryUsage{}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix telemetry refused")
		return telemetryUsage{}
	}
	data, err := sources.ReadFileBounded(path, maxMetaBytes)
	if err != nil {
		diag.AddCount("malformed-session-telemetry", 1, "Reasonix telemetry unreadable")
		return telemetryUsage{}
	}
	var rec telemetryReport
	if err := json.Unmarshal(data, &rec); err != nil {
		diag.AddCount("malformed-session-telemetry", 1, "Reasonix telemetry malformed")
		return telemetryUsage{}
	}
	if rec.Version != 0 && rec.Version != 1 {
		diag.AddCount("malformed-session-telemetry", 1, "Reasonix telemetry version unsupported")
		return telemetryUsage{}
	}
	return telemetryUsage{
		valid:            true,
		promptTokens:     rec.Usage.PromptTokens,
		completionTokens: rec.Usage.CompletionTokens,
		cacheHitTokens:   rec.Usage.CacheHitTokens,
	}
}

func decodeRawMessages(raws []json.RawMessage, fallbackMS int64) ([]transcriptMessage, int) {
	out := make([]transcriptMessage, 0, len(raws))
	malformed := 0
	for _, raw := range raws {
		var msg rawMessage
		if err := json.Unmarshal(raw, &msg); err != nil || !validRole(msg.Role) {
			malformed++
			continue
		}
		ts := msg.CreatedAt
		if ts <= 0 {
			ts = fallbackMS
		}
		out = append(out, transcriptMessage{msg: msg, tsMS: ts})
	}
	return out, malformed
}

func nativeEventSchema(v int) bool {
	return v == 1 || v == 3 || v == 4 || v == 5
}

func firstNonEmptyLine(path string) (string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			return line, true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return "", false, nil
}

func readTranscript(transcriptPath string, diag *sources.Diagnostics) (transcriptResult, bool) {
	stem := strings.TrimSuffix(transcriptPath, ".jsonl")
	eventsPath := stem + ".events.jsonl"
	info, err := os.Lstat(eventsPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix event log refused")
		} else if res, ok := readEventLog(eventsPath, diag); ok {
			res.sourcePath = eventsPath
			return res, true
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-session", 1, "Reasonix event log could not be inspected")
	}
	return readPrimaryJSONL(transcriptPath, diag)
}

func readEventLog(path string, diag *sources.Diagnostics) (transcriptResult, bool) {
	first, found, err := firstNonEmptyLine(path)
	if err != nil {
		diag.AddCount("malformed-event-log", 1, "Reasonix event log could not be read")
		return transcriptResult{}, false
	}
	if !found {
		return transcriptResult{}, false
	}
	var probe struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal([]byte(first), &probe); err != nil {
		diag.AddCount("malformed-jsonl-line", 1, "malformed Reasonix event log line skipped")
		return transcriptResult{}, false
	}
	switch {
	case probe.SchemaVersion == 2:
		return readDAGEventLog(path, diag)
	case nativeEventSchema(probe.SchemaVersion):
		return readNativeEventLog(path, diag)
	default:
		diag.AddCount("unsupported-event-log", 1, "unsupported Reasonix event log schema")
		return transcriptResult{}, false
	}
}

type eventLogRecord struct {
	SchemaVersion int               `json:"schema_version"`
	Type          string            `json:"type"`
	Revision      int64             `json:"revision"`
	BaseRevision  int64             `json:"base_revision"`
	MessageIndex  int               `json:"message_index"`
	Messages      []json.RawMessage `json:"messages"`
	CreatedAt     string            `json:"created_at"`
	Reason        string            `json:"reason"`
}

func readNativeEventLog(path string, diag *sources.Diagnostics) (transcriptResult, bool) {
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("malformed-event-log", 1, "Reasonix event log could not be opened")
		return transcriptResult{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	res := transcriptResult{sourcePath: path}
	records := 0
	applied := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		records++
		if records > maxEventRecords {
			diag.AddCount("event-limit-reached", 1, "additional Reasonix event records skipped")
			res.damaged = true
			break
		}
		var rec eventLogRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			diag.AddCount("malformed-jsonl-line", 1, "malformed Reasonix event log line skipped")
			res.damaged = true
			break
		}
		if !nativeEventSchema(rec.SchemaVersion) {
			diag.AddCount("unsupported-event-log", 1, "unsupported Reasonix event log schema")
			return transcriptResult{}, false
		}
		recTime := parseISOMs(rec.CreatedAt)
		if recTime > 0 {
			res.recordTimes = append(res.recordTimes, recTime)
		}
		switch rec.Type {
		case "replace":
			msgs, malformed := decodeRawMessages(rec.Messages, recTime)
			if malformed > 0 {
				diag.AddCount("malformed-message-row", malformed, "malformed Reasonix event messages skipped")
				res.damaged = true
				if !applied {
					return transcriptResult{}, false
				}
				return res, true
			}
			if len(msgs) > maxMessagesPerSession {
				msgs = msgs[:maxMessagesPerSession]
				diag.AddCount("message-limit-reached", 1, "additional Reasonix transcript entries skipped")
				res.damaged = true
			}
			res.messages = msgs
			applied = true
		case "append":
			if rec.MessageIndex != len(res.messages) {
				diag.AddCount("malformed-event-log", 1, "Reasonix event log append chain broken")
				res.damaged = true
				if !applied {
					return transcriptResult{}, false
				}
				return res, true
			}
			msgs, malformed := decodeRawMessages(rec.Messages, recTime)
			if malformed > 0 {
				diag.AddCount("malformed-message-row", malformed, "malformed Reasonix event messages skipped")
				res.damaged = true
				if !applied {
					return transcriptResult{}, false
				}
				return res, true
			}
			if len(res.messages)+len(msgs) > maxMessagesPerSession {
				remaining := maxMessagesPerSession - len(res.messages)
				if remaining > 0 {
					res.messages = append(res.messages, msgs[:remaining]...)
				}
				diag.AddCount("message-limit-reached", 1, "additional Reasonix transcript entries skipped")
				res.damaged = true
				return res, true
			}
			res.messages = append(res.messages, msgs...)
			applied = true
		default:
			diag.AddCount("unsupported-event-log", 1, "unsupported Reasonix event record type")
			return transcriptResult{}, false
		}
		if len(res.messages) > maxMessagesPerSession {
			res.messages = res.messages[:maxMessagesPerSession]
			diag.AddCount("message-limit-reached", 1, "additional Reasonix transcript entries skipped")
			res.damaged = true
			break
		}
	}
	if err := sc.Err(); err != nil {
		if err == bufio.ErrTooLong {
			diag.AddCount("malformed-jsonl-line", 1, "oversized Reasonix event log line skipped")
		} else {
			diag.AddCount("read-error", 1, "Reasonix event log stream ended early")
		}
		res.damaged = true
	}
	if !applied {
		return transcriptResult{}, false
	}
	return res, true
}

type sessionDAGEntry struct {
	SchemaVersion int                        `json:"schema_version"`
	Type          string                     `json:"type"`
	ID            string                     `json:"id,omitempty"`
	Head          string                     `json:"head,omitempty"`
	At            string                     `json:"at"`
	Parent        string                     `json:"parent,omitempty"`
	Msgs          json.RawMessage            `json:"msgs,omitempty"`
	Target        string                     `json:"target,omitempty"`
	NewHead       string                     `json:"new_head,omitempty"`
	From          string                     `json:"from,omitempty"`
	To            string                     `json:"to,omitempty"`
	Targets       map[string]json.RawMessage `json:"targets,omitempty"`
}

type dagNode struct {
	parent string
	msg    transcriptMessage
}

type dagHead struct {
	leaf           string
	system         *transcriptMessage
	lastActivityMS int64
	lastOffset     int64
	retired        bool
}

type dagState struct {
	nodes      map[string]*dagNode
	heads      map[string]*dagHead
	headOrder  []string
	patches    map[string]transcriptMessage
	redactions map[string]transcriptMessage
	selected   string
}

func newDAGState() *dagState {
	return &dagState{
		nodes:      map[string]*dagNode{},
		heads:      map[string]*dagHead{"main": {}},
		headOrder:  []string{"main"},
		patches:    map[string]transcriptMessage{},
		redactions: map[string]transcriptMessage{},
	}
}

func (st *dagState) head(id string) *dagHead {
	if id == "" {
		id = "main"
	}
	h := st.heads[id]
	if h == nil {
		h = &dagHead{}
		st.heads[id] = h
		st.headOrder = append(st.headOrder, id)
	}
	return h
}

func decodeDAGMessage(raw json.RawMessage, atMS int64) (transcriptMessage, bool) {
	var raws []json.RawMessage
	if err := json.Unmarshal(raw, &raws); err != nil || len(raws) != 1 {
		return transcriptMessage{}, false
	}
	var msg rawMessage
	if err := json.Unmarshal(raws[0], &msg); err != nil || !validRole(msg.Role) {
		return transcriptMessage{}, false
	}
	ts := msg.CreatedAt
	if ts <= 0 {
		ts = atMS
	}
	return transcriptMessage{msg: msg, tsMS: ts}, true
}

func readDAGEventLog(path string, diag *sources.Diagnostics) (transcriptResult, bool) {
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("malformed-event-log", 1, "Reasonix event log could not be opened")
		return transcriptResult{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	st := newDAGState()
	res := transcriptResult{sourcePath: path}
	records := int64(0)
	parsed := 0
scanLoop:
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		records++
		if records > maxEventRecords {
			diag.AddCount("event-limit-reached", 1, "additional Reasonix event records skipped")
			res.damaged = true
			break
		}
		var e sessionDAGEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			diag.AddCount("malformed-jsonl-line", 1, "malformed Reasonix event log line skipped")
			res.damaged = true
			break
		}
		if e.SchemaVersion != 2 {
			diag.AddCount("malformed-event-log", 1, "Reasonix DAG event schema mismatch")
			res.damaged = true
			if parsed == 0 {
				return transcriptResult{}, false
			}
			break
		}
		atMS := parseISOMs(e.At)
		if atMS > 0 {
			res.recordTimes = append(res.recordTimes, atMS)
		}
		parsed++
		offset := records
		switch e.Type {
		case "message":
			if e.ID == "" {
				diag.AddCount("malformed-event-log", 1, "Reasonix DAG message id missing")
				res.damaged = true
				break
			}
			msg, ok := decodeDAGMessage(e.Msgs, atMS)
			if !ok {
				diag.AddCount("malformed-message-row", 1, "malformed Reasonix DAG message skipped")
				res.damaged = true
				break
			}
			if _, dup := st.nodes[e.ID]; !dup {
				st.nodes[e.ID] = &dagNode{parent: e.Parent, msg: msg}
				h := st.head(e.Head)
				h.leaf, h.lastActivityMS, h.lastOffset = e.ID, atMS, offset
			}
		case "patch":
			if _, known := st.nodes[e.Target]; !known {
				continue
			}
			msg, ok := decodeDAGMessage(e.Msgs, atMS)
			if !ok {
				diag.AddCount("malformed-message-row", 1, "malformed Reasonix DAG patch skipped")
				res.damaged = true
				break
			}
			st.patches[e.Target] = msg
		case "system":
			msg, ok := decodeDAGMessage(e.Msgs, atMS)
			if !ok {
				diag.AddCount("malformed-message-row", 1, "malformed Reasonix DAG system message skipped")
				res.damaged = true
				break
			}
			st.head(e.Head).system = &msg
		case "redact":
			for id, raw := range e.Targets {
				msg, ok := decodeDAGMessage(raw, atMS)
				if !ok {
					diag.AddCount("malformed-message-row", 1, "malformed Reasonix DAG redaction skipped")
					res.damaged = true
					continue
				}
				st.redactions[id] = msg
			}
		case "fork":
			if e.NewHead == "" {
				diag.AddCount("malformed-event-log", 1, "Reasonix DAG fork head missing")
				res.damaged = true
				break
			}
			if _, exists := st.heads[e.NewHead]; !exists {
				parent := st.head(e.Head)
				var sys *transcriptMessage
				if parent.system != nil {
					v := *parent.system
					sys = &v
				}
				st.heads[e.NewHead] = &dagHead{leaf: e.From, system: sys, lastActivityMS: atMS, lastOffset: offset}
				st.headOrder = append(st.headOrder, e.NewHead)
			}
		case "rewind":
			h := st.head(e.Head)
			h.leaf, h.lastActivityMS, h.lastOffset = e.To, atMS, offset
		case "select":
			st.selected = e.Head
		case "retire":
			st.head(e.Head).retired = true
		case "log", "writer", "rename", "turn_begin", "turn_end", "compaction", "checkpoint":
		default:
			diag.AddCount("unsupported-event-log", 1, "unsupported Reasonix DAG entry type")
			return transcriptResult{}, false
		}
		if res.damaged {
			break scanLoop
		}
	}
	if err := sc.Err(); err != nil {
		if err == bufio.ErrTooLong {
			diag.AddCount("malformed-jsonl-line", 1, "oversized Reasonix event log line skipped")
		} else {
			diag.AddCount("read-error", 1, "Reasonix event log stream ended early")
		}
		res.damaged = true
	}
	if parsed == 0 {
		return transcriptResult{}, false
	}
	msgs := st.materialize()
	if len(msgs) > maxMessagesPerSession {
		msgs = msgs[:maxMessagesPerSession]
		diag.AddCount("message-limit-reached", 1, "additional Reasonix transcript entries skipped")
		res.damaged = true
	}
	res.messages = msgs
	return res, true
}

func (st *dagState) selectedHead() string {
	if h := st.heads[st.selected]; h != nil && !h.retired {
		return st.selected
	}
	for _, includeRetired := range []bool{false, true} {
		best := ""
		for _, id := range st.headOrder {
			h := st.heads[id]
			if h == nil || (h.retired && !includeRetired) {
				continue
			}
			b := st.heads[best]
			if best == "" || h.lastActivityMS > b.lastActivityMS ||
				(h.lastActivityMS == b.lastActivityMS && h.lastOffset > b.lastOffset) {
				best = id
			}
		}
		if best != "" {
			return best
		}
	}
	return "main"
}

func (st *dagState) materialize() []transcriptMessage {
	headID := st.selectedHead()
	h := st.heads[headID]
	if h == nil {
		return nil
	}
	var ids []string
	seen := map[string]bool{}
	for id := h.leaf; id != "" && !seen[id]; {
		n := st.nodes[id]
		if n == nil {
			break
		}
		seen[id] = true
		ids = append(ids, id)
		id = n.parent
	}
	for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
		ids[i], ids[j] = ids[j], ids[i]
	}
	out := make([]transcriptMessage, 0, len(ids)+1)
	for _, id := range ids {
		n := st.nodes[id]
		if n == nil {
			continue
		}
		msg := n.msg
		if patch, ok := st.patches[id]; ok {
			msg = patch
		}
		if redactMsg, ok := st.redactions[id]; ok {
			msg = redactMsg
		}
		out = append(out, msg)
	}
	if h.system != nil {
		if len(out) > 0 && out[0].msg.Role == "system" {
			out[0] = *h.system
		} else {
			out = append([]transcriptMessage{*h.system}, out...)
		}
	}
	return out
}

func readPrimaryJSONL(path string, diag *sources.Diagnostics) (transcriptResult, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "Reasonix transcript could not be inspected")
		}
		return transcriptResult{}, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Reasonix transcript refused")
		return transcriptResult{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Reasonix transcript could not be opened")
		return transcriptResult{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	res := transcriptResult{sourcePath: path}
	malformed := 0
	limitHit := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(res.messages) >= maxMessagesPerSession {
			limitHit = true
			break
		}
		var msg rawMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil || !validRole(msg.Role) {
			malformed++
			continue
		}
		ts := msg.CreatedAt
		res.messages = append(res.messages, transcriptMessage{msg: msg, tsMS: ts})
	}
	if err := sc.Err(); err != nil {
		if err == bufio.ErrTooLong {
			diag.AddCount("malformed-jsonl-line", 1, "oversized Reasonix transcript line skipped")
		} else {
			diag.AddCount("read-error", 1, "Reasonix transcript stream ended early")
		}
	}
	if malformed > 0 {
		diag.AddCount("malformed-message-row", malformed, "malformed Reasonix transcript rows skipped")
	}
	if limitHit {
		diag.AddCount("message-limit-reached", 1, "additional Reasonix transcript entries skipped")
	}
	if res.messages == nil {
		return res, true
	}
	return res, true
}

func parseRootSession(transcriptPath string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	meta, hasMeta := readBranchMeta(transcriptPath, diag)
	if hasMeta && meta.Superseded {
		return nil
	}
	tr, ok := readTranscript(transcriptPath, diag)
	if !ok {
		return nil
	}
	extID := strings.TrimSpace(meta.ID)
	if extID == "" {
		extID = strings.TrimSuffix(filepath.Base(transcriptPath), ".jsonl")
	}
	extID = redact.Cap(redact.Text(extID), 200)
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "Reasonix session id missing")
		return nil
	}
	started := parseISOMs(meta.CreatedAt)
	updated := parseISOMs(meta.UpdatedAt)
	telemetry := readTelemetry(transcriptPath, diag)
	modelFallback := strings.TrimSpace(meta.Model)
	sessionID := sources.SessionID(slug, extID)
	return buildSession(sessionID, extID, transcriptPath, tr, started, updated, modelFallback, telemetry, true, "", "", opts)
}

func parseSubagent(ref, transcriptPath string, meta subagentMeta, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	tr, ok := readTranscript(transcriptPath, diag)
	if !ok {
		return nil
	}
	extID := redact.Cap(redact.Text(ref), 200)
	if extID == "" {
		return nil
	}
	started := parseISOMs(meta.CreatedAt)
	updated := parseISOMs(meta.UpdatedAt)
	telemetry := readTelemetry(transcriptPath, diag)
	parentSessionID := ""
	if parent := strings.TrimSpace(meta.ParentSession); parent != "" {
		parent = strings.TrimSuffix(filepath.Base(strings.ReplaceAll(parent, `\`, "/")), ".jsonl")
		if parent != "" && parent != "." && parent != "/" {
			parentSessionID = sources.SessionID(slug, parent)
		}
	}
	sessionID := sources.SessionID(slug, extID)
	return buildSession(sessionID, extID, transcriptPath, tr, started, updated, strings.TrimSpace(meta.Model), telemetry, false, extID, parentSessionID, opts)
}

func buildSession(sessionID, extID, transcriptPath string, tr transcriptResult, metaStartedMS, metaUpdatedMS int64, modelFallback string, telemetry telemetryUsage, promptEligible bool, subAgentID, parentSessionID string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	fallbackMS := minPositive(metaStartedMS, minMessageMS(tr.messages), minSlicePositive(tr.recordTimes))
	if fallbackMS <= 0 {
		fallbackMS = fileMtimeMS(transcriptPath)
	}
	if fallbackMS <= 0 {
		fallbackMS = metaUpdatedMS
	}
	if fallbackMS <= 0 {
		diag.AddCount("malformed-session-header", 1, "Reasonix session timestamp missing")
		return nil
	}
	for i := range tr.messages {
		if tr.messages[i].tsMS <= 0 {
			tr.messages[i].tsMS = fallbackMS
		}
	}
	startMS := minPositive(metaStartedMS, minMessageMS(tr.messages), minSlicePositive(tr.recordTimes), fallbackMS)
	endMS := maxPositive(metaUpdatedMS, maxMessageMS(tr.messages), maxSlicePositive(tr.recordTimes), startMS)
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	if opts.SinceMillis > 0 && endMS < opts.SinceMillis {
		return nil
	}
	startedAt, endedAt := msToTS(startMS), msToTS(endMS)

	provider, model := splitModelHandle(modelFallback)
	scanner := sources.NewPromptScanner()
	b := &actionBuilder{
		sessionID:  sessionID,
		sourcePath: tr.sourcePath,
		subAgentID: subAgentID,
	}
	sawContent := false
	for _, tm := range tr.messages {
		msg := tm.msg
		ts := msToTS(tm.tsMS)
		switch msg.Role {
		case "user":
			if messagePresent(msg) {
				sawContent = true
			}
			if promptEligible {
				if text := humanPromptText(msg); text != "" {
					scanner.ScanText(text)
				}
			}
		case "assistant":
			if messagePresent(msg) {
				sawContent = true
			}
			if mref := strings.TrimSpace(msg.ModelRef); mref != "" {
				p, m := splitModelHandle(mref)
				if p != "" {
					provider = p
				}
				if m != "" {
					model = m
				}
			}
			for _, call := range msg.ToolCalls {
				name := strings.TrimSpace(call.Name)
				if name == "" {
					name = strings.TrimSpace(call.ResolvedName)
				}
				if name == "" {
					continue
				}
				b.addCall(name, call.ID, toolCallArgsString(call.Arguments), tm.tsMS, ts)
			}
		case "tool":
			if messagePresent(msg) {
				sawContent = true
			}
			if strings.TrimSpace(msg.ToolCallID) == "" {
				continue
			}
			isError := msg.ToolFailure != nil
			hasExit := false
			exit := 0
			var explicitDuration int64
			if msg.ToolExecution != nil {
				if stateIsFailure(msg.ToolExecution.State) {
					isError = true
				}
				if msg.ToolExecution.ExitCode != nil {
					hasExit = true
					exit = *msg.ToolExecution.ExitCode
				}
				if msg.ToolExecution.DurationMs > 0 && msg.ToolExecution.DurationMs <= maxDurationMS {
					explicitDuration = msg.ToolExecution.DurationMs
				}
			}
			background := isBackgroundResultText(msg.Content)
			if !hasExit && !isError {
				if code, ok := lastExitCode(msg.Content); ok {
					hasExit = true
					exit = code
				}
			}
			b.addResult(msg.ToolCallID, isError, hasExit, exit, background, explicitDuration, tm.tsMS, ts)
		}
	}
	if !sawContent && len(b.actions) == 0 && scanner.Hits() == nil {
		return nil
	}

	finalProvider := redact.Cap(redact.Text(providerOrDefault(provider)), 200)
	finalModel := redact.Cap(redact.Text(model), 200)
	var inputTokens, cacheReadTokens, outputTokens int64
	if telemetry.valid {
		prompt := telemetry.promptTokens
		if prompt < 0 {
			prompt = 0
		}
		cacheHit := telemetry.cacheHitTokens
		if cacheHit < 0 {
			cacheHit = 0
		}
		output := telemetry.completionTokens
		if output < 0 {
			output = 0
		}
		fresh := prompt - cacheHit
		if fresh < 0 {
			fresh = 0
		}
		inputTokens = fresh
		cacheReadTokens = cacheHit
		outputTokens = output
	}
	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               endedAt,
		ModelProvider:    finalProvider,
		ModelSlug:        finalModel,
		InputTokens:      inputTokens,
		OutputTokens:     outputTokens,
		CacheReadTokens:  cacheReadTokens,
		CacheWriteTokens: 0,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: extID,
		Attribution:       opts.Attribution,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     scanner.Hits(),
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	if parentSessionID != "" {
		sess.ParentSessionID = redact.Cap(parentSessionID, 200)
	}
	return sess
}

func messagePresent(msg rawMessage) bool {
	switch msg.Role {
	case "user":
		return msg.Content != "" || msg.RawContent != "" || len(msg.Images) > 0
	case "assistant":
		return msg.Content != "" || msg.ReasoningContent != "" || len(msg.ToolCalls) > 0 || len(msg.Images) > 0
	case "tool":
		return msg.Content != "" || msg.Name != "" || msg.ToolExecution != nil || msg.ToolFailure != nil
	default:
		return false
	}
}

func originIsHost(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return strings.EqualFold(strings.TrimSpace(str), "host")
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, key := range []string{"source", "kind", "origin"} {
			if v, ok := obj[key].(string); ok && strings.EqualFold(strings.TrimSpace(v), "host") {
				return true
			}
		}
	}
	return false
}

// TransientUserBlockTags mirrors the host's leading runtime-context blocks.
var transientUserBlockTags = []string{
	"response-language",
	"reasoning-language",
	"turn-narration",
	"memory-update",
	"background-jobs",
	"active-goal",
	"autoresearch-runtime",
	"hook-context",
	"available-skills",
	"current-date",
	"session-scratch",
	"project-instructions",
	"project-rules",
	"scoped-rules",
	"capability-route",
	"interrupted-turn-recovery",
	"execution-policy",
	"workspace",
	"scheduled-run",
	"mcp-prompt-failure",
	"refused-calls",
}

var transientUserBlockRe = func() *regexp.Regexp {
	alt := strings.Join(transientUserBlockTags, "|")
	return regexp.MustCompile(`(?s)^\s*<(?:` + alt + `)(?:\s+[^>]*)?>.*?</(?:` + alt + `)>\s*\n?`)
}()

var syntheticUserPrefixes = []string{
	"<reasoning-language>",
	"Plan approved — plan mode is off",
	"Host final-answer readiness check failed",
	"Host: this turn ended with work still outstanding",
	"This turn ended with work still outstanding",
	"You are already in the executor phase",
	"The previous assistant response was interrupted while a tool call",
	"The previous assistant response was interrupted during streaming",
	"The previous assistant response was interrupted before visible",
	"The previous assistant response finished without any visible answer",
	"<compaction-summary>",
	"Summary of the later conversation (compacted from here on):",
	"Summary of earlier conversation (compacted up to here):",
	"Continue pursuing the active goal",
	"The agent signaled goal completion and all tasks are marked done.",
	"Goal signaled complete but issues remain:",
	"No tool calls in recent turns.",
}

const (
	executorHandoffMarker = "Reasonix executor handoff"
	deliveryRuntimeMarker = `<delivery-runtime>
This session is in delivery-first mode. Before any state-changing tool call,
establish concrete, verifiable acceptance criteria with todo_write. After the
change, inspect the result, run relevant verification, and sign off each step
with complete_step citing the successful verification command. The host enforces
these gates and will reject mutation or finalization when evidence is missing.
</delivery-runtime>`
	midTurnSteerPrefix = "[Mid-turn steer queued by the user. Do not treat this as a new task; use it only as additional guidance for the current task after completing the current step.]"
	hostNoticePrefix   = "[Mid-turn notice from the host runtime; the user did not send this. Do not treat this as a new task or as a message to answer; use it only as additional guidance for the current task after completing the current step.]"
	planModeMarker     = "[Plan mode"
)

func dropLeadingTransientBlocks(s string) string {
	for {
		loc := transientUserBlockRe.FindStringIndex(s)
		if loc == nil || loc[0] != 0 {
			return s
		}
		s = s[loc[1]:]
	}
}

func stripTrailingDeliveryRuntime(s string) string {
	trimmed := strings.TrimRight(s, " \t\r\n")
	if cut, ok := strings.CutSuffix(trimmed, deliveryRuntimeMarker); ok {
		return strings.TrimRight(cut, " \t\r\n")
	}
	return s
}

func stripTrailingExecutionPolicy(s string) string {
	trimmed := strings.TrimRight(s, " \t\r\n")
	const closeTag = "</execution-policy>"
	if !strings.HasSuffix(trimmed, closeTag) {
		return s
	}
	if idx := strings.LastIndex(trimmed, "<execution-policy"); idx >= 0 {
		return strings.TrimRight(trimmed[:idx], " \t\r\n")
	}
	return s
}

func stripTrailingMemoryRecall(s string) string {
	trimmed := strings.TrimRight(s, " \t\r\n")
	const openTag = "<memory-recall>"
	const closeTag = "</memory-recall>"
	if !strings.HasSuffix(trimmed, closeTag) {
		return s
	}
	if idx := strings.LastIndex(trimmed, openTag); idx >= 0 {
		return strings.TrimRight(trimmed[:idx], " \t\r\n")
	}
	return s
}

func stripTransientUserBlocks(content string) string {
	s := dropLeadingTransientBlocks(content)
	s = stripTrailingDeliveryRuntime(s)
	s = stripTrailingExecutionPolicy(s)
	s = stripTrailingMemoryRecall(s)
	return strings.TrimLeft(s, " \t\r\n")
}

func handoffTask(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "# "+executorHandoffMarker) {
		return s
	}
	const header = "Original task:\n"
	_, after, ok := strings.Cut(trimmed, header)
	if !ok {
		return s
	}
	rest := after
	if j := strings.Index(rest, "\n\nPlanner output:"); j >= 0 {
		rest = rest[:j]
	}
	if task := strings.TrimSpace(rest); task != "" {
		return task
	}
	return s
}

func userAuthoredText(content string) string {
	s := stripTransientUserBlocks(content)
	s = handoffTask(s)
	s = stripTransientUserBlocks(s)
	return strings.TrimSpace(s)
}

func stripPlanModeMarker(trimmed string) string {
	if rest, ok := strings.CutPrefix(trimmed, planModeMarker); ok {
		if _, after, ok := strings.Cut(rest, "]"); ok {
			return strings.TrimSpace(after)
		}
	}
	return trimmed
}

func isSyntheticUserText(content string) bool {
	trimmed := strings.TrimSpace(stripTransientUserBlocks(content))
	for _, prefix := range syntheticUserPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// humanPromptText returns only genuine human user-authored text, or "" for
// host-authored, synthetic, compaction, steer-notice, or empty turns.
func humanPromptText(msg rawMessage) string {
	if msg.HostAuthored || originIsHost(msg.Origin) {
		return ""
	}
	content := msg.RawContent
	if content == "" {
		content = msg.Content
	}
	if strings.TrimSpace(content) == "" {
		return ""
	}
	text := userAuthoredText(content)
	if rest, ok := strings.CutPrefix(text, hostNoticePrefix); ok {
		_ = rest
		return ""
	}
	if rest, ok := strings.CutPrefix(text, midTurnSteerPrefix); ok {
		text = userAuthoredText(strings.TrimPrefix(rest, "\n"))
	}
	text = stripPlanModeMarker(text)
	if text == "" {
		return ""
	}
	if isSyntheticUserText(text) {
		return ""
	}
	return text
}

func toolCallArgsString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	return trimmed
}

func parseToolArgs(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
		return obj
	}
	var s string
	if json.Unmarshal([]byte(trimmed), &s) == nil {
		if json.Unmarshal([]byte(strings.TrimSpace(s)), &obj) == nil && obj != nil {
			return obj
		}
	}
	return nil
}

func toolInputFromArgs(name string, obj map[string]any) string {
	if obj == nil {
		return ""
	}
	candidates := []map[string]any{}
	if op, ok := obj["operation"].(map[string]any); ok && op != nil {
		candidates = append(candidates, op)
	}
	candidates = append(candidates, obj)
	if inner, ok := obj["input"].(map[string]any); ok && inner != nil {
		candidates = append(candidates, inner)
	}
	if args, ok := obj["args"].(map[string]any); ok && args != nil {
		candidates = append(candidates, args)
	}
	lowerName := strings.ToLower(name)
	for _, m := range candidates {
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
			if s := commandValue(m[key]); s != "" {
				return s
			}
		}
		if strings.Contains(lowerName, "patch") {
			for _, key := range []string{"input", "patch", "patch_text"} {
				if s, ok := m[key].(string); ok && s != "" {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
		}
		for _, key := range []string{"path", "file_path", "filePath", "absolute_path", "notebook_path", "target_file", "source_path", "destination_path"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		for _, key := range []string{"paths", "file_paths", "files"} {
			if arr, ok := m[key].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		if arr, ok := m["edits"].([]any); ok {
			for _, item := range arr {
				if edit, ok := item.(map[string]any); ok {
					for _, key := range []string{"path", "file_path", "filePath"} {
						if s, ok := edit[key].(string); ok && strings.TrimSpace(s) != "" {
							return strings.TrimSpace(s)
						}
					}
				}
			}
		}
		for _, key := range []string{"url", "uri", "query", "queries", "pattern", "summary", "description", "prompt", "message", "title", "tool", "capability", "name"} {
			switch v := m[key].(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func commandValue(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, raw := range c {
			s, ok := raw.(string)
			if !ok {
				return ""
			}
			parts = append(parts, s)
		}
		if len(parts) >= 3 {
			for i := 1; i < len(parts)-1; i++ {
				p := strings.TrimSpace(parts[i])
				if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
					return strings.Join(parts[i+1:], " ")
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func stateIsFailure(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "failed", "failure", "error", "cancelled", "canceled", "timeout", "timed_out", "killed", "refused", "blocked":
		return true
	default:
		return false
	}
}

func isBackgroundResultText(text string) bool {
	return strings.Contains(text, "Command running in background") ||
		strings.Contains(text, "Command is still running with task ID") ||
		strings.Contains(text, "Foreground command moved to background")
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return 0, false
	}
	m := matches[len(matches)-1]
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

type actionMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	tsMS       int64
	background bool
}

type pendingResult struct {
	isError    bool
	hasExit    bool
	exit       int
	background bool
	durationMS int64
	tsMS       int64
	ts         string
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	subAgentID string
	actions    []contract.ActionEvent
	seq        int
	callSeq    int
	toolCalls  int
	seenCalls  map[string]bool
	calls      map[string]actionMeta
	pending    map[string]pendingResult
	resultSeen map[string]bool
}

func (b *actionBuilder) addCall(name, rawCallID, rawArgs string, tsMS int64, ts string) (string, bool) {
	b.callSeq++
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID := strings.TrimSpace(rawCallID)
	if callID == "" {
		callID = "reasonix:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls == nil {
		b.seenCalls = map[string]bool{}
	}
	if b.seenCalls[key] {
		return callID, false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	if b.calls == nil {
		b.calls = map[string]actionMeta{}
	}
	normalized := classifyToolName(name)
	argsObj := parseToolArgs(rawArgs)
	input := toolInputFromArgs(name, argsObj)
	background := false
	if v, ok := argsObj["run_in_background"].(bool); ok && v {
		background = true
	}
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	meta := actionMeta{tool: name, kind: kind, class: class, callID: callID, tsMS: tsMS, background: background}
	b.calls[key] = meta
	if ts == "" {
		ts = msToTS(tsMS)
	}
	if len(b.actions) < maxActions {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(redact.Text(name), 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
		}
		if b.subAgentID != "" {
			action.SubAgentID = redact.Cap(b.subAgentID, 200)
		}
		if kind == "fetch" {
			action.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			action.TargetPath = sources.TargetPath(redactedInput)
		}
		b.actions = append(b.actions, action)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, isError, hasExit bool, exit int, background bool, explicitDurationMS, tsMS int64, ts string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen == nil {
		b.resultSeen = map[string]bool{}
	}
	if b.resultSeen[key] {
		return
	}
	rr := pendingResult{
		isError: isError, hasExit: hasExit, exit: exit, background: background,
		durationMS: explicitDurationMS, tsMS: tsMS, ts: ts,
	}
	meta, ok := b.calls[key]
	if !ok {
		if b.pending == nil {
			b.pending = map[string]pendingResult{}
		}
		if _, exists := b.pending[key]; !exists {
			b.pending[key] = rr
		}
		return
	}
	b.emitResult(meta, key, rr)
}

func (b *actionBuilder) emitResult(meta actionMeta, key string, rr pendingResult) {
	if b.resultSeen == nil {
		b.resultSeen = map[string]bool{}
	}
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		return
	}
	ts := rr.ts
	if ts == "" {
		ts = msToTS(rr.tsMS)
	}
	if ts == "" {
		ts = msToTS(meta.tsMS)
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	action := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(meta.tool), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if b.subAgentID != "" {
		action.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	var exitCode *int
	switch {
	case rr.hasExit:
		v := rr.exit
		exitCode = &v
	case rr.isError:
		v := 1
		exitCode = &v
	case meta.kind == "bash" && !meta.background && !rr.background:
		v := 0
		exitCode = &v
	}
	if exitCode != nil {
		action.ExitCode = exitCode
	}
	if rr.durationMS > 0 && rr.durationMS <= maxDurationMS {
		if ms := rr.durationMS; ms > 0 {
			action.DurationMS = &ms
		}
	} else if meta.tsMS > 0 && rr.tsMS > meta.tsMS {
		if ms := rr.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			action.DurationMS = &ms
		}
	}
	b.actions = append(b.actions, action)
	b.seq++
}

func classifyToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash", "exec_command", "execcommand", "write_stdin", "writestdin",
		"kill_bash", "killbash", "bashoutput", "bash_output", "shell",
		"shell_command", "shellcommand", "local_shell", "local_shell_call",
		"kill_shell", "killshell":
		return "bash"
	case "web_search", "websearch", "webfetch", "web_fetch", "fetch_webpage",
		"browser_open", "browser_act", "browser_read":
		return "web_fetch"
	case "task", "parallel_tasks", "fleet", "list_subagents", "listagents",
		"read_subagent_result", "readsubagentresult", "send_peer_message",
		"list_peers":
		return "subagent_agent"
	}
	return name
}

func splitModelHandle(handle string) (string, string) {
	handle = strings.TrimSpace(handle)
	if handle == "" {
		return "", ""
	}
	if i := strings.Index(handle, "/"); i > 0 && i < len(handle)-1 {
		return handle[:i], handle[i+1:]
	}
	return "", handle
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "reasonix"
	}
	return strings.TrimSpace(provider)
}

func minPositive(values ...int64) int64 {
	var min int64
	for _, v := range values {
		if v > 0 && (min == 0 || v < min) {
			min = v
		}
	}
	return min
}

func maxPositive(values ...int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
}

func minSlicePositive(values []int64) int64 {
	var min int64
	for _, v := range values {
		if v > 0 && (min == 0 || v < min) {
			min = v
		}
	}
	return min
}

func maxSlicePositive(values []int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
}

func minMessageMS(messages []transcriptMessage) int64 {
	var min int64
	for _, m := range messages {
		if m.tsMS > 0 && (min == 0 || m.tsMS < min) {
			min = m.tsMS
		}
	}
	return min
}

func maxMessageMS(messages []transcriptMessage) int64 {
	var max int64
	for _, m := range messages {
		if m.tsMS > max {
			max = m.tsMS
		}
	}
	return max
}
