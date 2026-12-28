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
// Prompt-secret scanning is limited to genuine visible human user text in
// root sessions: it prefers raw_content (the user-authored text before host
// injections), skips host_authored/origin=host rows, hidden/visibility/
// synthetic/auto/hook/sender prompts, leading transient blocks, injected
// reminder/XML wrappers, executor handoffs, trailing delivery-runtime/
// execution-policy/memory-recall blocks, plan-mode markers, synthetic host
// turns, mid-turn host notices, and subagent/compaction prompts. Assistant
// text/reasoning, images, tool arguments' file contents, tool results/outputs,
// and raw JSONL payloads are never prompt-scanned or emitted as prompt text.
//
// Per-session token usage comes only from <session>.jsonl.telemetry.json
// (usage report version 1): fresh input = promptTokens - cacheHitTokens,
// cache read = cacheHitTokens, cache write = 0, output = completionTokens.
// Daily global stats JSONL files carry no session IDs and are not used. Every
// emitted session carries one aggregate session_rollup turn (zero-token when no
// telemetry exists); the message format has no per-turn usage.
//
// Tool calls become classified actions with native or synthesized deduped
// call IDs, message TurnID/SubAgentId provenance, and safe scalar inputs only
// (commands/argv reduced for shell -lc, paths/URIs, patterns/queries/URLs,
// descriptions, AskUser questions, patch header paths, safe MCP scalars; never
// file contents, edit old/new strings, prompts, metadata bodies, summaries,
// or outputs). Shell aliases normalize to bash and web tools to an egress
// fetch; tool results carry structured exit/duration/status/error/denial/
// cancellation/timeout/background/acknowledgement metadata and tool_execution
// details, with bash exit-code text/JSON fallback, foreground-success exit 0,
// errors/denials 1, Decision deny on denials, explicit durations over
// call-to-result timestamp deltas, and no invented exits for cancelled/
// timeout/background/in-progress/acknowledgement states.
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
	"sort"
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
	maxTranscriptBytes     = 128 * 1024 * 1024
	maxTranscriptLineBytes = 32 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
	maxResultText          = 256 * 1024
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
		diag.AddCount("parse-limit-reached", 1, "additional Reasonix sessions skipped")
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
	ID                       string            `json:"id"`
	Role                     string            `json:"role"`
	Content                  string            `json:"content"`
	RawContent               string            `json:"raw_content"`
	HostAuthored             bool              `json:"host_authored"`
	Origin                   json.RawMessage   `json:"origin"`
	ModelRef                 string            `json:"modelRef"`
	ReasoningContent         string            `json:"reasoning_content"`
	Images                   []json.RawMessage `json:"images"`
	ToolCalls                []rawToolCall     `json:"tool_calls"`
	ToolCallID               string            `json:"tool_call_id"`
	Name                     string            `json:"name"`
	ErrorMessage             string            `json:"errorMessage"`
	CreatedAt                int64             `json:"createdAt"`
	ToolExecution            *rawToolExecution `json:"tool_execution"`
	ToolFailure              *rawToolFailure   `json:"tool_failure"`
	Hidden                   bool              `json:"hidden"`
	IsHidden                 bool              `json:"isHidden"`
	HiddenFromUserViews      bool              `json:"hiddenFromUserViews"`
	HiddenFromUserViewsSnake bool              `json:"hidden_from_user_views"`
	Visibility               string            `json:"visibility"`
	Synthetic                bool              `json:"synthetic"`
	IsSynthetic              bool              `json:"isSynthetic"`
	IsSyntheticSnake         bool              `json:"is_synthetic"`
	AutoGenerated            bool              `json:"auto_generated"`
	AutoGeneratedCamel       bool              `json:"autoGenerated"`
	IsAuto                   bool              `json:"isAuto"`
	IsAutoSnake              bool              `json:"is_auto"`
	IsAutomated              bool              `json:"isAutomated"`
	IsAutomatedSnake         bool              `json:"is_automated"`
	Sender                   json.RawMessage   `json:"sender"`
	HookEventName            string            `json:"hookEventName"`
	HookStatus               string            `json:"hookStatus"`
	UserMessageSource        string            `json:"userMessageSource"`
	Source                   string            `json:"source"`
	CustomType               string            `json:"customType"`
	CustomTypeSnake          string            `json:"custom_type"`
	IsUserVisible            *bool             `json:"isUserVisible"`
	IsUserVisibleSnake       *bool             `json:"is_user_visible"`
	IsVisible                *bool             `json:"isVisible"`
	IsVisibleSnake           *bool             `json:"is_visible"`
}

type transcriptMessage struct {
	msg  rawMessage
	raw  map[string]any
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
	if info.Size() > maxMetaBytes {
		diag.AddCount("parse-limit-reached", 1, "Reasonix branch metadata exceeds size limit")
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
	if info.Size() > maxMetaBytes {
		diag.AddCount("parse-limit-reached", 1, "Reasonix subagent metadata exceeds size limit")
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
	if info.Size() > maxMetaBytes {
		diag.AddCount("parse-limit-reached", 1, "Reasonix telemetry exceeds size limit")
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
		var rawMap map[string]any
		_ = json.Unmarshal(raw, &rawMap)
		ts := msg.CreatedAt
		if ts <= 0 {
			ts = fallbackMS
		}
		out = append(out, transcriptMessage{msg: msg, raw: rawMap, tsMS: ts})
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
		} else if info.Size() > maxTranscriptBytes {
			diag.AddCount("parse-limit-reached", 1, "Reasonix event log exceeds size limit")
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
			diag.AddCount("parse-limit-reached", 1, "additional Reasonix event records skipped")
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
				diag.AddCount("parse-limit-reached", 1, "additional Reasonix transcript entries skipped")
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
				diag.AddCount("parse-limit-reached", 1, "additional Reasonix transcript entries skipped")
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
			diag.AddCount("parse-limit-reached", 1, "additional Reasonix transcript entries skipped")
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
	var rawMap map[string]any
	_ = json.Unmarshal(raws[0], &rawMap)
	ts := msg.CreatedAt
	if ts <= 0 {
		ts = atMS
	}
	return transcriptMessage{msg: msg, raw: rawMap, tsMS: ts}, true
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
			diag.AddCount("parse-limit-reached", 1, "additional Reasonix event records skipped")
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
		diag.AddCount("parse-limit-reached", 1, "additional Reasonix transcript entries skipped")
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
	if info.Size() > maxTranscriptBytes {
		diag.AddCount("parse-limit-reached", 1, "Reasonix transcript exceeds size limit")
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
		diag.AddCount("parse-limit-reached", 1, "additional Reasonix transcript entries skipped")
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
		diag:       diag,
	}
	sawContent := false
	for idx := range tr.messages {
		tm := tr.messages[idx]
		msg := tm.msg
		ts := msToTS(tm.tsMS)
		turnID := strings.TrimSpace(msg.ID)
		if turnID == "" {
			turnID = "reasonix:msg:" + strconv.Itoa(idx)
		}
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
				b.addCall(name, call.ID, call.Arguments, turnID, tm.tsMS, ts)
			}
		case "tool":
			if messagePresent(msg) {
				sawContent = true
			}
			if strings.TrimSpace(msg.ToolCallID) == "" {
				continue
			}
			rr := inspectReasonixOutcome(msg, tm.raw, msg.Content)
			rr.tsMS = tm.tsMS
			rr.ts = ts
			b.addResult(msg.ToolCallID, rr)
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

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]"
}

func hasSenderValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]" && s != `""`
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func originIsHost(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		s := strings.TrimSpace(str)
		return strings.EqualFold(s, "host") || strings.EqualFold(s, "system")
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, key := range []string{"source", "kind", "origin"} {
			if v, ok := obj[key].(string); ok {
				s := strings.TrimSpace(v)
				if strings.EqualFold(s, "host") || strings.EqualFold(s, "system") {
					return true
				}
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

var reminderBlocks = []string{
	"system-reminder", "system_reminder", "system-notification", "system_notification",
	"system_alert", "system-alert", "local-command", "local-command-stdout",
	"local-command-stderr", "command-name", "command-message", "command-args",
	"environment_details", "environment-details", "user_info", "rules",
	"git_status", "attached_files", "memory", "context", "summary",
	"conversation_summary", "agent_skills", "custom_subagents", "mcp",
	"repository_info", "project_layout", "files", "folders", "external_links",
	"skill", "skills", "skill-content", "skill_content", "timestamp",
	"task-notification", "task_notification", "user_rules", "workspace_layout",
	"active_file", "current_file", "cascade_rules", "cursor_rules",
	"additional_data", "ide_state", "open_files", "warnings", "execution-policy",
	"memory-recall", "delivery-runtime", "attachments", "attachment", "images",
	"image", "documents", "document", "user_context", "project_context",
	"context_files", "rules_applied", "relevant_memories", "memories",
	"memories_applied",
}

func stripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range reminderBlocks {
			open := "<" + name
			idx := strings.Index(low, open)
			if idx < 0 {
				continue
			}
			after := idx + len(open)
			if after < len(low) {
				c := low[after]
				if c != '>' && c != ' ' && c != '\t' && c != '\r' && c != '\n' {
					continue
				}
			}
			if bestIdx < 0 || idx < bestIdx {
				bestIdx = idx
				bestName = name
			}
		}
		if bestIdx < 0 {
			return strings.TrimSpace(s)
		}
		gtRel := strings.Index(low[bestIdx:], ">")
		if gtRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		gt := bestIdx + gtRel
		closeNeedle := "</" + bestName
		closeRel := strings.Index(low[gt+1:], closeNeedle)
		if closeRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		closeAbs := gt + 1 + closeRel + len(closeNeedle)
		gt2 := strings.Index(low[closeAbs:], ">")
		if gt2 < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		s = s[:bestIdx] + " " + s[closeAbs+gt2+1:]
	}
	return strings.TrimSpace(s)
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
	s = stripReminderBlocks(s)
	s = handoffTask(s)
	s = stripTransientUserBlocks(s)
	s = stripReminderBlocks(s)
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
	if msg.Hidden || msg.IsHidden || msg.HiddenFromUserViews || msg.HiddenFromUserViewsSnake ||
		strings.TrimSpace(msg.Visibility) != "" ||
		msg.Synthetic || msg.IsSynthetic || msg.IsSyntheticSnake ||
		msg.AutoGenerated || msg.AutoGeneratedCamel || msg.IsAuto || msg.IsAutoSnake ||
		msg.IsAutomated || msg.IsAutomatedSnake ||
		hasSenderValue(msg.Sender) || strings.TrimSpace(msg.HookEventName) != "" ||
		strings.TrimSpace(msg.HookStatus) != "" || strings.TrimSpace(msg.CustomType) != "" ||
		strings.TrimSpace(msg.CustomTypeSnake) != "" {
		return ""
	}
	if (msg.IsUserVisible != nil && !*msg.IsUserVisible) ||
		(msg.IsUserVisibleSnake != nil && !*msg.IsUserVisibleSnake) ||
		(msg.IsVisible != nil && !*msg.IsVisible) ||
		(msg.IsVisibleSnake != nil && !*msg.IsVisibleSnake) {
		return ""
	}
	if source := strings.ToLower(strings.TrimSpace(msg.UserMessageSource)); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return ""
		}
	}
	if source := strings.ToLower(strings.TrimSpace(msg.Source)); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
			"context", "wiki", "readiness", "injected":
			return ""
		}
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
	text = strings.TrimSpace(stripReminderBlocks(text))
	if text == "" || strings.HasPrefix(text, "<") {
		return ""
	}
	if isSyntheticUserText(text) {
		return ""
	}
	return text
}

var genericSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory", "dir",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"notebook_path", "target_file", "targetFile", "source_path", "destination_path",
	"url", "uri", "query", "queries", "pattern", "patterns", "regex", "search_term",
	"searchTerm", "glob", "include", "description", "name", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "server",
	"serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
	"skill", "mode", "operation", "question", "questionnaire", "capability",
	"task_id", "taskId",
}

var mcpSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "title", "target", "command", "cmd", "cwd", "workdir", "directory",
	"mode", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "document_id", "documentId", "domain",
	"question", "questionnaire", "task_id", "taskId", "capability",
}

func reasonixArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				if m, ok := parsed.(map[string]any); ok {
					return m, ""
				}
				if s, ok := parsed.(string); ok {
					if strings.HasPrefix(strings.TrimSpace(s), "{") {
						var nested map[string]any
						if json.Unmarshal([]byte(strings.TrimSpace(s)), &nested) == nil && nested != nil {
							return nested, ""
						}
					}
					return nil, strings.TrimSpace(s)
				}
				return nil, ""
			}
			return nil, ""
		}
		return nil, raw
	}
	return nil, ""
}

func reasonixScalar(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return strings.TrimSpace(x.String())
	case []any:
		for _, item := range x {
			if s := reasonixScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func reasonixFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := reasonixScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func reasonixCandidates(m map[string]any) []map[string]any {
	if m == nil {
		return nil
	}
	var out []map[string]any
	add := func(v any) {
		if sub, _ := reasonixArgsMap(v); len(sub) > 0 {
			out = append(out, sub)
		}
	}
	add(m["operation"])
	out = append(out, m)
	add(m["input"])
	add(m["args"])
	add(m["arguments"])
	return out
}

func reasonixFirstCandidates(candidates []map[string]any, keys ...string) string {
	for _, obj := range candidates {
		if s := reasonixFirstScalar(obj, keys...); s != "" {
			return s
		}
	}
	return ""
}

func isCommandToolName(lower, norm string) bool {
	return norm == "bash" || strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || lower == "execute" || lower == "exec" ||
		strings.Contains(lower, "command") || strings.Contains(lower, "script") ||
		strings.Contains(lower, "write_stdin")
}

func isReadToolName(lower, norm string) bool {
	return norm == "read" || strings.Contains(lower, "read") || lower == "view" || lower == "cat"
}

func isSearchToolName(lower, norm string) bool {
	return norm == "search" || strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls" ||
		strings.Contains(lower, "list")
}

func isWebToolName(lower, norm string) bool {
	return norm == "web_fetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "http") || strings.Contains(lower, "browser") || lower == "curl"
}

func isTaskToolName(lower, norm string) bool {
	return norm == "subagent_agent" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "fleet") ||
		strings.Contains(lower, "delegate") || lower == "handoff"
}

func toolInputFromArgs(name string, raw json.RawMessage) string {
	trimmedRaw := strings.TrimSpace(string(raw))
	if trimmedRaw == "" || trimmedRaw == "null" {
		return ""
	}
	var rawAny any
	if err := json.Unmarshal(raw, &rawAny); err != nil {
		return ""
	}
	m, rawString := reasonixArgsMap(rawAny)
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyToolName(name))
	isMCP := lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
	if isMCP {
		if len(m) == 0 {
			return ""
		}
		for _, obj := range reasonixCandidates(m) {
			for _, key := range mcpSafeKeys {
				if s := reasonixScalar(obj[key]); s != "" {
					return s
				}
			}
			for _, container := range []string{"arguments", "argumentsJson", "args", "params", "parameters", "input", "operation"} {
				if nested, _ := reasonixArgsMap(obj[container]); len(nested) > 0 {
					for _, key := range mcpSafeKeys {
						if s := reasonixScalar(nested[key]); s != "" {
							return s
						}
					}
				}
			}
		}
		return ""
	}
	isPatch := strings.Contains(lower, "patch") || norm == "apply_patch"
	if len(m) == 0 {
		if rawString == "" {
			return ""
		}
		if isPatch {
			return extractPatchPath(rawString)
		}
		switch {
		case isCommandToolName(lower, norm), isReadToolName(lower, norm), isSearchToolName(lower, norm),
			isWebToolName(lower, norm):
			return rawString
		default:
			return ""
		}
	}
	if isPatch {
		for _, obj := range reasonixCandidates(m) {
			if p := reasonixFirstScalar(obj, "path", "file_path", "filePath", "absolute_path", "absolutePath"); p != "" {
				return p
			}
			for _, key := range []string{"input", "patch", "patch_text", "patchText", "patch_content", "patchContent", "diff"} {
				if s, ok := obj[key].(string); ok && s != "" {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
		}
		return ""
	}
	if isCommandToolName(lower, norm) {
		for _, obj := range reasonixCandidates(m) {
			if s := reasonixCommandInput(obj); s != "" {
				return s
			}
		}
		return ""
	}
	if norm == "subagent_agent" || isTaskToolName(lower, norm) {
		return reasonixFirstCandidates(reasonixCandidates(m), "description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	}
	if strings.Contains(lower, "ask") || strings.Contains(lower, "question") {
		if s := reasonixFirstCandidates(reasonixCandidates(m), "questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
	}
	switch {
	case isWebToolName(lower, norm):
		queryFirst := strings.Contains(lower, "search")
		for _, obj := range reasonixCandidates(m) {
			if queryFirst {
				if s := reasonixFirstScalar(obj, "query", "queries", "search_term", "searchTerm", "url", "uri"); s != "" {
					return s
				}
			} else {
				if s := reasonixFirstScalar(obj, "url", "uri", "query", "queries"); s != "" {
					return s
				}
			}
		}
	case isSearchToolName(lower, norm):
		for _, obj := range reasonixCandidates(m) {
			if s := reasonixFirstScalar(obj, "query", "queries", "pattern", "patterns", "regex",
				"search_term", "searchTerm", "glob", "include"); s != "" {
				return s
			}
			if s := reasonixFirstScalar(obj, "path", "paths", "file_path", "filePath", "absolute_path",
				"absolutePath", "directory", "dir", "cwd", "workdir"); s != "" {
				return s
			}
		}
	case isReadToolName(lower, norm), norm == "write", norm == "edit":
		for _, obj := range reasonixCandidates(m) {
			if s := reasonixFirstScalar(obj, "file_path", "filePath", "absolute_path", "absolutePath",
				"path", "paths", "notebook_path", "target_file", "targetFile", "source_path",
				"destination_path", "directory", "dir", "uri", "url"); s != "" {
				return s
			}
			for _, key := range []string{"edits", "files", "file_paths"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if edit, ok := item.(map[string]any); ok {
							if s := reasonixFirstScalar(edit, "path", "file_path", "filePath", "target_file"); s != "" {
								return s
							}
						} else if s := reasonixScalar(item); s != "" {
							return s
						}
					}
				}
			}
		}
	default:
		for _, obj := range reasonixCandidates(m) {
			if s := reasonixFirstScalar(obj, genericSafeInputKeys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func reasonixCommandInput(m map[string]any) string {
	if s := reasonixFirstScalar(m, "command_line", "commandLine", "cmd", "shell_command", "shellCommand"); s != "" {
		return s
	}
	if v, ok := m["command"]; ok && v != nil {
		base := commandValue(v)
		if base != "" {
			if arr, ok := m["args"].([]any); ok && len(arr) > 0 {
				tokens := []string{base}
				for _, raw := range arr {
					if s := reasonixScalar(raw); s != "" {
						tokens = append(tokens, s)
					} else {
						return base
					}
				}
				if reduced := reduceShellInvocation(tokens); reduced != "" {
					return reduced
				}
				return strings.Join(tokens, " ")
			}
			return base
		}
	}
	if v, ok := m["argv"]; ok && v != nil {
		if s := commandValue(v); s != "" {
			return s
		}
	}
	if s := reasonixFirstScalar(m, "script", "command_text", "commandText"); s != "" {
		return s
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
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		if len(parts) == 0 {
			return ""
		}
		if len(parts) >= 3 {
			if reduced := reduceShellInvocation(parts); reduced != "" {
				return reduced
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func reduceShellInvocation(parts []string) string {
	if len(parts) < 3 {
		return ""
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(parts[0])))
	switch base {
	case "bash", "sh", "zsh", "fish", "dash", "ksh":
	default:
		return ""
	}
	for i := 1; i < len(parts)-1; i++ {
		p := strings.TrimSpace(parts[i])
		if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
			return strings.Join(parts[i+1:], " ")
		}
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
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var obj map[string]any
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &obj) == nil && obj != nil {
		for _, key := range []string{"exit", "exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode"} {
			if v, ok := obj[key]; ok {
				if n, ok := signedInt(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					return int(n), true
				}
			}
		}
	}
	matches := exitCodeRe.FindAllStringSubmatch(raw, -1)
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

func inspectReasonixOutcome(msg rawMessage, rawMap map[string]any, text string) pendingResult {
	var rr pendingResult
	truthy := func(v any) bool {
		switch x := v.(type) {
		case nil:
			return false
		case bool:
			return x
		case float64:
			return x != 0 && !math.IsNaN(x)
		case int:
			return x != 0
		case int64:
			return x != 0
		case string:
			s := strings.TrimSpace(x)
			return s != "" && s != "0" && !strings.EqualFold(s, "false") && !strings.EqualFold(s, "null")
		case map[string]any:
			return len(x) > 0
		case []any:
			return len(x) > 0
		}
		return false
	}
	applyStatus := func(s string) {
		l := strings.ToLower(strings.TrimSpace(s))
		if l == "" {
			return
		}
		switch {
		case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"),
			strings.Contains(l, "blocked"), strings.Contains(l, "refused"):
			rr.denied = true
		case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
			rr.cancelled = true
		case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
			rr.timedOut = true
		case strings.Contains(l, "background"), strings.Contains(l, "async"):
			rr.background = true
		case strings.Contains(l, "error"), strings.Contains(l, "fail"):
			rr.isError = true
		case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
			strings.Contains(l, "running"), strings.Contains(l, "pending"),
			strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
			strings.Contains(l, "started"):
			rr.inProgress = true
		}
	}
	if msg.ToolExecution != nil {
		if stateIsFailure(msg.ToolExecution.State) {
			rr.isError = true
		}
		if msg.ToolExecution.ExitCode != nil {
			if v := *msg.ToolExecution.ExitCode; v >= math.MinInt32 && v <= math.MaxInt32 {
				cv := v
				rr.explicitExit = &cv
			}
		}
		if msg.ToolExecution.DurationMs > 0 && msg.ToolExecution.DurationMs <= maxDurationMS {
			v := msg.ToolExecution.DurationMs
			rr.explicitDuration = &v
		}
	}
	if msg.ToolFailure != nil {
		rr.isError = true
		if msg.ToolFailure.Blocked || strings.TrimSpace(msg.ToolFailure.RefusalCode) != "" {
			rr.denied = true
		}
	}
	if strings.TrimSpace(msg.ErrorMessage) != "" {
		rr.isError = true
	}
	var walk func(any, int)
	walk = func(v any, depth int) {
		if v == nil || depth > 6 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				rawVal := x[key]
				lower := strings.ToLower(key)
				switch lower {
				case "content", "output", "stdout", "stderr", "text", "diff", "patch",
					"oldtext", "newtext", "old_string", "new_string", "fulloutputpath",
					"prompt", "body", "reasoning_content", "arguments", "input":
					continue
				}
				switch lower {
				case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
					if rawVal != nil {
						if n, ok := signedInt(rawVal); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
							code := int(n)
							rr.explicitExit = &code
						}
					}
				case "durationms", "duration_ms", "duration", "elapsedms", "elapsed_ms", "elapsed", "totaldurationms", "latency_ms", "latencyms":
					if n, ok := signedInt(rawVal); ok && n > 0 && n <= maxDurationMS {
						ms := n
						rr.explicitDuration = &ms
					}
				case "durationseconds", "duration_seconds", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
					if f, ok := reasonixFloat(rawVal); ok && f > 0 {
						ms := int64(math.Round(f * 1000))
						if ms > 0 && ms <= maxDurationMS {
							v := ms
							rr.explicitDuration = &v
						}
					}
				case "timedout", "timed_out", "timeout":
					if truthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.timedOut = true
					}
				case "cancelled", "canceled", "aborted", "interrupted":
					if truthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.cancelled = true
					}
				case "background":
					if truthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.background = true
					}
				case "isbackground", "is_background", "backgrounded", "runinbackground", "run_in_background":
					if truthy(rawVal) {
						rr.background = true
					}
				case "denied", "rejected", "user_rejected", "userrejected", "permissiondenied", "permission_denied", "blocked":
					if truthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.denied = true
					}
				case "refusalcode", "refusal_code":
					if s, ok := rawVal.(string); ok && strings.TrimSpace(s) != "" {
						rr.denied = true
					}
				case "error", "failure", "spawnerror", "spawn_error":
					if truthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.isError = true
					}
				case "iserror", "is_error":
					if truthy(rawVal) {
						rr.isError = true
					}
				case "success":
					if b, ok := rawVal.(bool); ok && !b {
						rr.isError = true
					}
				case "status", "outcome", "state":
					if s := reasonixStatusString(rawVal); s != "" {
						applyStatus(s)
					}
				case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
					rr.ack = true
					if s := reasonixStatusString(rawVal); s != "" {
						applyStatus(s)
					}
				}
				switch rawVal.(type) {
				case map[string]any, []any:
					walk(rawVal, depth+1)
				}
			}
		case []any:
			for _, item := range x {
				walk(item, depth+1)
			}
		}
	}
	walk(rawMap, 0)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lowerText := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lowerText, marker) {
			rr.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lowerText, marker) {
			rr.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lowerText, marker) {
			rr.cancelled = true
			break
		}
	}
	for _, marker := range []string{"command running in background", "background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lowerText, marker) {
			rr.background = true
			break
		}
	}
	if isBackgroundResultText(text) {
		rr.background = true
	}
	for _, marker := range []string{"exit code is undefined", "exit status is unknown", "unknown exit code", "terminated without an exit code"} {
		if strings.Contains(lowerText, marker) {
			rr.ack = true
			break
		}
	}
	if code, ok := lastExitCode(text); ok {
		rr.hasExit = true
		rr.exit = code
	}
	return rr
}

func reasonixStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s, ok := x[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func mapValueMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func reasonixFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func signedInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
		}
	}
	return 0, false
}

type actionMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	turnID     string
	tsMS       int64
	background bool
}

type pendingResult struct {
	isError          bool
	explicitExit     *int
	hasExit          bool
	exit             int
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	explicitDuration *int64
	tsMS             int64
	ts               string
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	subAgentID    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	seq           int
	callSeq       int
	toolCalls     int
	seenCalls     map[string]bool
	calls         map[string]actionMeta
	pending       map[string]pendingResult
	resultSeen    map[string]bool
	limitReported bool
}

func (b *actionBuilder) reportLimit() {
	if b.limitReported || b.diag == nil {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional Reasonix actions skipped")
}

func reasonixBackgroundArg(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var rawAny any
	if json.Unmarshal(raw, &rawAny) != nil {
		return false
	}
	m, _ := reasonixArgsMap(rawAny)
	for _, obj := range reasonixCandidates(m) {
		for _, key := range []string{"run_in_background", "runInBackground", "background", "isBackground", "is_background"} {
			if v, ok := obj[key].(bool); ok && v {
				return true
			}
		}
	}
	return false
}

func (b *actionBuilder) addCall(name, rawCallID string, rawArgs json.RawMessage, turnID string, tsMS int64, ts string) (string, bool) {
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
	input := toolInputFromArgs(name, rawArgs)
	background := reasonixBackgroundArg(rawArgs)
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	meta := actionMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, tsMS: tsMS, background: background}
	b.calls[key] = meta
	if ts == "" {
		ts = msToTS(tsMS)
	}
	if len(b.actions) < maxActions {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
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
	} else {
		b.reportLimit()
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, rr pendingResult) {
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
		b.reportLimit()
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
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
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
	background := rr.background || meta.background
	var exitCode *int
	switch {
	case rr.explicitExit != nil && *rr.explicitExit >= math.MinInt32 && *rr.explicitExit <= math.MaxInt32:
		v := *rr.explicitExit
		exitCode = &v
	case rr.denied:
		v := 1
		exitCode = &v
		action.Decision = "deny"
	case rr.timedOut || rr.cancelled || background || rr.inProgress || rr.ack:
		exitCode = nil
	case meta.kind == "bash":
		if rr.hasExit && rr.exit >= math.MinInt32 && rr.exit <= math.MaxInt32 {
			v := rr.exit
			exitCode = &v
		} else if rr.isError {
			v := 1
			exitCode = &v
		} else {
			v := 0
			exitCode = &v
		}
	case rr.isError:
		v := 1
		exitCode = &v
	}
	if exitCode != nil {
		action.ExitCode = exitCode
	}
	if rr.explicitDuration != nil && *rr.explicitDuration > 0 && *rr.explicitDuration <= maxDurationMS {
		v := *rr.explicitDuration
		action.DurationMS = &v
	} else if meta.tsMS > 0 && rr.tsMS > meta.tsMS {
		if ms := rr.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			action.DurationMS = &ms
		}
	}
	b.actions = append(b.actions, action)
	b.seq++
}

func classifyToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") {
		if lower == "mcp" {
			return "mcp"
		}
		rest := lower
		switch {
		case strings.HasPrefix(rest, "mcp:"):
			rest = strings.TrimPrefix(rest, "mcp:")
		case strings.HasPrefix(rest, "mcp__"):
			rest = strings.TrimPrefix(rest, "mcp__")
		case strings.HasPrefix(rest, "mcp_"):
			rest = strings.TrimPrefix(rest, "mcp_")
		}
		rest = strings.NewReplacer("/", "__", ":", "__", ".", "__", "-", "_").Replace(rest)
		rest = strings.TrimLeft(rest, "_")
		if rest == "" {
			return "mcp"
		}
		return "mcp__" + rest
	}
	switch lower {
	case "bash", "exec_command", "execcommand", "write_stdin", "writestdin",
		"kill_bash", "killbash", "bashoutput", "bash_output", "shell",
		"shell_command", "shellcommand", "local_shell", "local_shell_call",
		"kill_shell", "killshell":
		return "bash"
	case "web_search", "websearch", "webfetch", "web_fetch", "fetch_webpage", "fetch",
		"fetch_url", "fetchurl", "browser_open", "browser_act", "browser_read":
		return "web_fetch"
	case "task", "parallel_tasks", "fleet", "list_subagents", "listagents",
		"read_subagent_result", "readsubagentresult", "send_peer_message",
		"list_peers", "agent", "subagent", "delegate", "handoff":
		return "subagent_agent"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace", "delete":
		return "edit"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "grep", "search", "glob", "find", "ls", "list", "list_dir", "list_files":
		return "search"
	}
	return trimmed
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
