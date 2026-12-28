// Package deepseekharness reads DeepSeek Harness (dsh) local session logs.
//
// DeepSeek Harness resolves its home from DSH_HOME (trimmed, tilde-expanded,
// relative paths resolved from the working directory), otherwise ~/.dsh on
// every platform. Sessions live under <home>/sessions/ in
// <project-dir>/<encoded-session-id>/ directories. Each session directory
// retains immutable format generations named session.jsonl[.zstd] for v0 and
// session.vN.jsonl[.zstd] for later generations; the numerically highest
// canonical generation is authoritative. The current writer format is v4,
// with checksummed Zstandard frames the default physical encoding and raw
// newline-delimited JSONL available when compression is disabled.
//
// The first line is the session header (type=session, version, id, createdAt,
// optional cwd/parentSession/origin/delegationDepth/agentPreset). Remaining
// lines are append-only event envelopes (type, seq, time, data, optional
// surfaceOp/sourceEventSeqs/ignorable). This adapter parses the user/assistant/
// tool/usage event subset used for forensics: user/message, assistant/message,
// tool/call, tool/result, job/settled, request/header, request/context, and
// model/selection. Released v0-v3 logs are read best-effort for that subset
// (including v3 wrapped tool-result blocks); packed historical assistant-delta
// frames and full host format-migration semantics are not replayed. Future
// header versions are refused rather than treated as current data.
//
// Prompt-secret scanning is limited to genuine human user text in root
// sessions: only user/message events whose source.kind is "user" (not
// runtime-context, hooks, compaction, plugin, or other host-injected sources),
// only text content blocks (images/files excluded), with leading
// <system-reminder> wrappers stripped. Subagent sessions (origin=subagent or
// delegationDepth > 0) and inherited/forked history are not prompt-scanned;
// assistant text/reasoning, tool arguments' file contents, tool results/output,
// and raw JSONL payloads are never prompt-scanned or emitted as prompt text.
//
// Assistant messages carrying usage become usage turns preserving the disjoint
// input/output plus cache read/write counters and per-message tool-call counts.
// Tool calls become classified actions with tool_call_id pairing; structured
// job/settled exit codes/durations, bash [exit code: N] text fallback,
// foreground-success exit 0, error exit 1, background acknowledgements without
// an invented exit code, and derived durations are emitted. Sessions with no
// usage emit a zero-token session_rollup; subagent children carry SubAgentId
// and ParentSessionId from their header lineage. Symlinked/non-regular
// artifacts and directories are refused and malformed artifacts emit
// content-free diagnostics.
package deepseekharness

import (
	"bufio"
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "deepseek-harness"

const (
	maxSessions            = 2000
	maxEventRecords        = 100_000
	maxTurns               = 2000
	maxActions             = 5000
	maxTranscriptBytes     = 64 * 1024 * 1024
	maxTranscriptLineBytes = 32 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
	maxResultText          = 256 * 1024
	currentSessionFormat   = 4
)

var (
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code|exit code is)\s*[:=]?\s*(-?\d+)`)
	sessionLogNameRe = regexp.MustCompile(`^session(?:\.v([1-9][0-9]*))?\.jsonl(\.zstd|\.zst)?$`)

	dshReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system-alert", "system_alert", "local-command", "local-command-stdout", "local-command-stderr",
		"command-name", "command-message", "command-args", "environment_context",
		"environment_details", "environment-details", "user_info", "rules", "git_status",
		"attached_files", "memory", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info", "project_layout",
		"files", "folders", "external_links", "skill", "skills", "timestamp",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	root := dshSessionsDir()
	return root != "" && realDir(root)
}

func expandDshDir(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home, _ = os.UserHomeDir()
	}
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

// dshHomeDir mirrors resolveDshHome: an empty/whitespace DSH_HOME is unset,
// non-empty values expand a leading tilde and resolve relative to cwd, and the
// default is ~/.dsh on every platform.
func dshHomeDir() string {
	if override := expandDshDir(os.Getenv("DSH_HOME")); override != "" {
		return override
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(home, ".dsh"))
}

func dshSessionsDir() string {
	home := dshHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "sessions")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func fileMtimeMS(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0
	}
	return info.ModTime().UnixMilli()
}

type candidateLog struct {
	path       string
	version    int
	compressed bool
}

func parseSessionLogName(name string) (version int, compressed bool, ok bool) {
	m := sessionLogNameRe.FindStringSubmatch(name)
	if m == nil {
		return 0, false, false
	}
	version = 0
	if m[1] != "" {
		v, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false, false
		}
		version = v
	}
	return version, m[2] != "", true
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	root := dshSessionsDir()
	if root == "" {
		return nil, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "DeepSeek Harness sessions directory could not be read")
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular DeepSeek Harness sessions root refused")
		return nil, nil
	}
	projects, err := os.ReadDir(root)
	if err != nil {
		diag.AddCount("unreadable-directory", 1, "DeepSeek Harness sessions directory could not be read")
		return nil, nil
	}
	var out []contract.Session
	seen := map[string]bool{}
	limitHit := false
	for _, project := range projects {
		if limitHit {
			break
		}
		projectPath := filepath.Join(root, project.Name())
		pinfo, err := os.Lstat(projectPath)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "DeepSeek Harness project directory could not be inspected")
			}
			continue
		}
		if pinfo.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked DeepSeek Harness project directory refused")
			continue
		}
		if !pinfo.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "non-directory DeepSeek Harness project entry refused")
			continue
		}
		sessionDirs, err := os.ReadDir(projectPath)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "DeepSeek Harness project directory could not be read")
			continue
		}
		for _, sessionEntry := range sessionDirs {
			if len(out) >= maxSessions {
				limitHit = true
				break
			}
			if strings.Contains(sessionEntry.Name(), "~deleting-") {
				continue
			}
			sessionDir := filepath.Join(projectPath, sessionEntry.Name())
			st, err := os.Lstat(sessionDir)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-directory", 1, "DeepSeek Harness session directory could not be inspected")
				}
				continue
			}
			if st.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked DeepSeek Harness session directory refused")
				continue
			}
			if !st.IsDir() {
				diag.AddCount("unsafe-session-artifact", 1, "non-directory DeepSeek Harness session entry refused")
				continue
			}
			best, ok := selectSessionLog(sessionDir, diag)
			if !ok {
				continue
			}
			if best.version > currentSessionFormat {
				diag.AddCount("unsupported-session-format", 1, "unsupported DeepSeek Harness session log generation")
				continue
			}
			fileInfo, err := os.Lstat(best.path)
			if err != nil || fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular DeepSeek Harness session log refused")
				continue
			}
			if opts.SinceMillis > 0 && fileInfo.ModTime().UnixMilli() < opts.SinceMillis {
				continue
			}
			sess := parseSessionLog(best.path, opts)
			if sess == nil {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
			if key != "" && seen[key] {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	if limitHit {
		diag.AddCount("session-limit-reached", 1, "additional DeepSeek Harness sessions skipped")
	}
	return out, nil
}

func selectSessionLog(sessionDir string, diag *sources.Diagnostics) (candidateLog, bool) {
	entries, err := os.ReadDir(sessionDir)
	if err != nil {
		diag.AddCount("unreadable-directory", 1, "DeepSeek Harness session directory could not be read")
		return candidateLog{}, false
	}
	var best candidateLog
	found := false
	for _, entry := range entries {
		name := entry.Name()
		version, compressed, ok := parseSessionLogName(name)
		if !ok {
			continue
		}
		path := filepath.Join(sessionDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "DeepSeek Harness session log could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular DeepSeek Harness session log refused")
			continue
		}
		cand := candidateLog{path: path, version: version, compressed: compressed}
		if !found || cand.version > best.version ||
			(cand.version == best.version && cand.compressed && !best.compressed) {
			best = cand
			found = true
		}
	}
	return best, found
}

type dshHeader struct {
	Type            string `json:"type"`
	Version         *int   `json:"version"`
	ID              string `json:"id"`
	CreatedAt       int64  `json:"createdAt"`
	Cwd             string `json:"cwd"`
	ParentSession   string `json:"parentSession"`
	IsSeeded        bool   `json:"isSeeded"`
	Origin          string `json:"origin"`
	DelegationDepth int    `json:"delegationDepth"`
	AgentPreset     string `json:"agentPreset"`
}

type dshSource struct {
	Kind     string `json:"kind"`
	Plugin   string `json:"plugin"`
	CallID   string `json:"callId"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type dshBlock struct {
	Type       string          `json:"type"`
	Text       string          `json:"text"`
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Arguments  json.RawMessage `json:"arguments"`
	ToolCallID string          `json:"toolCallId"`
	Content    json.RawMessage `json:"content"`
	IsError    bool            `json:"isError"`
}

type dshMessage struct {
	ID         string     `json:"id"`
	Role       string     `json:"role"`
	Name       string     `json:"name"`
	Content    []dshBlock `json:"content"`
	Source     dshSource  `json:"source"`
	ToolCallID string     `json:"toolCallId"`
	IsError    bool       `json:"isError"`
}

type dshUsage struct {
	InputTokens      int64 `json:"inputTokens"`
	OutputTokens     int64 `json:"outputTokens"`
	TotalTokens      int64 `json:"totalTokens"`
	CacheReadTokens  int64 `json:"cacheReadTokens"`
	CacheWriteTokens int64 `json:"cacheWriteTokens"`
	ReasoningTokens  int64 `json:"reasoningTokens"`
}

type dshEventRow struct {
	Type string          `json:"type"`
	Seq  int64           `json:"seq"`
	Time int64           `json:"time"`
	Data json.RawMessage `json:"data"`
}

type dshAssistantData struct {
	Turn    int        `json:"turn"`
	Step    int        `json:"step"`
	Message dshMessage `json:"message"`
	Usage   *dshUsage  `json:"usage"`
}

type dshToolCallData struct {
	Turn      int    `json:"turn"`
	Step      int    `json:"step"`
	CallID    string `json:"callId"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type dshErrorInfo struct {
	Name   string `json:"name"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

type dshToolResultData struct {
	Turn    int             `json:"turn"`
	Step    int             `json:"step"`
	Message dshMessage      `json:"message"`
	Error   *dshErrorInfo   `json:"error"`
	Meta    json.RawMessage `json:"meta"`
}

type dshJobCall struct {
	CallID     string `json:"callId"`
	RootCallID string `json:"rootCallId"`
}

type dshJobSettled struct {
	CallID     string      `json:"-"`
	RootCallID string      `json:"-"`
	Status     string      `json:"status"`
	Detail     string      `json:"detail"`
	StartedAt  int64       `json:"startedAt"`
	FinishedAt int64       `json:"finishedAt"`
	ToolCall   *dshJobCall `json:"toolCall"`
}

type dshRequestContext struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Header   *struct {
		Config struct {
			Provider string `json:"provider"`
			Model    string `json:"model"`
		} `json:"config"`
	} `json:"header"`
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func parseSessionLog(path string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	data, err := sources.ReadFileBounded(path, maxTranscriptBytes)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "limit") {
			diag.AddCount("parse-limit-reached", 1, "DeepSeek Harness session log exceeds size limit")
		} else {
			diag.AddCount("malformed-session-log", 1, "DeepSeek Harness session log unreadable")
		}
		return nil
	}
	inheritedCut := findInheritedCut(data)
	f := bufio.NewScanner(bytes.NewReader(data))
	f.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)

	var header dshHeader
	foundHeader := false
	for f.Scan() {
		line := strings.TrimSpace(f.Text())
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &header); err != nil {
			diag.AddCount("malformed-session-header", 1, "DeepSeek Harness session header malformed")
			return nil
		}
		foundHeader = true
		break
	}
	if !foundHeader {
		diag.AddCount("malformed-session-header", 1, "DeepSeek Harness session header missing")
		return nil
	}
	if header.Type != "session" || header.Version == nil {
		diag.AddCount("malformed-session-header", 1, "DeepSeek Harness session header missing")
		return nil
	}
	if *header.Version < 0 || *header.Version > currentSessionFormat {
		diag.AddCount("unsupported-session-format", 1, "unsupported DeepSeek Harness session format version")
		return nil
	}
	headerID := redact.Cap(redact.Text(strings.TrimSpace(header.ID)), 200)
	if headerID == "" {
		diag.AddCount("malformed-session-header", 1, "DeepSeek Harness session header identity missing")
		return nil
	}
	extID := headerID
	sessionID := sources.SessionID(slug, extID)
	fallbackMS := minPositive(header.CreatedAt, fileMtimeMS(path))
	if fallbackMS <= 0 {
		diag.AddCount("malformed-session-header", 1, "DeepSeek Harness session timestamp missing")
		return nil
	}
	promptEligible := header.Origin != "subagent" && header.DelegationDepth == 0
	subAgentID := ""
	if header.Origin == "subagent" || (header.DelegationDepth > 0 && strings.TrimSpace(header.ParentSession) != "") {
		subAgentID = extID
	}
	parentSessionID := ""
	if parent := strings.TrimSpace(header.ParentSession); parent != "" {
		parentSessionID = sources.SessionID(slug, parent)
	}

	scanner := sources.NewPromptScanner()
	b := &actionBuilder{sessionID: sessionID, sourcePath: path, subAgentID: subAgentID, diag: diag}
	provider, model := "", ""
	updateModel := func(p, m string) {
		p, m = strings.TrimSpace(p), strings.TrimSpace(m)
		if p != "" {
			provider = p
		}
		if m != "" {
			model = m
		}
	}
	var turns []contract.Turn
	var minEventMS, maxEventMS int64
	sawContent := false
	malformedLines, malformedRows := 0, 0
	jobs := map[string]dshJobSettled{}
	turnIDs := map[string]string{}
	rowCount := 0
	for f.Scan() {
		line := strings.TrimSpace(f.Text())
		if line == "" {
			continue
		}
		rowCount++
		if rowCount > maxEventRecords {
			diag.AddCount("parse-limit-reached", 1, "additional DeepSeek Harness session events skipped")
			break
		}
		var row dshEventRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			malformedLines++
			continue
		}
		if row.Type == "" {
			malformedRows++
			continue
		}
		tsMS := row.Time
		if tsMS <= 0 {
			tsMS = fallbackMS
		} else {
			if minEventMS == 0 || tsMS < minEventMS {
				minEventMS = tsMS
			}
			if tsMS > maxEventMS {
				maxEventMS = tsMS
			}
		}
		ts := msToTS(tsMS)
		switch row.Type {
		case "user/message":
			var msg dshMessage
			if len(row.Data) == 0 || json.Unmarshal(row.Data, &msg) != nil {
				malformedRows++
				continue
			}
			var rawData map[string]any
			_ = json.Unmarshal(row.Data, &rawData)
			if contentPresent(msg.Content) {
				sawContent = true
			}
			if promptEligible && (inheritedCut == 0 || row.Seq >= inheritedCut) && dshPromptEligible(rawData, msg) {
				if text := userPromptText(rawData, msg); text != "" {
					scanner.ScanText(text)
				}
			}
		case "assistant/message":
			var ev dshAssistantData
			if len(row.Data) == 0 || json.Unmarshal(row.Data, &ev) != nil {
				malformedRows++
				continue
			}
			if ev.Message.Source.Provider != "" || ev.Message.Source.Model != "" {
				updateModel(ev.Message.Source.Provider, ev.Message.Source.Model)
			}
			if msgID := strings.TrimSpace(ev.Message.ID); msgID != "" {
				turnIDs[dshTurnKey(ev.Turn, ev.Step)] = msgID
			}
			toolCalls := 0
			for _, block := range ev.Message.Content {
				if block.Type == "tool-call" {
					toolCalls++
				}
			}
			if contentPresent(ev.Message.Content) || toolCalls > 0 || ev.Usage != nil {
				sawContent = true
			}
			if ev.Usage != nil {
				if len(turns) >= maxTurns {
					diag.AddCount("parse-limit-reached", 1, "additional DeepSeek Harness usage turns skipped")
				} else {
					turnID := strings.TrimSpace(ev.Message.ID)
					if turnID == "" {
						turnID = "turn-" + strconv.Itoa(ev.Turn) + "-step-" + strconv.Itoa(ev.Step) + "-seq-" + strconv.FormatInt(row.Seq, 10)
					}
					prov := strings.TrimSpace(ev.Message.Source.Provider)
					if prov == "" {
						prov = provider
					}
					mod := strings.TrimSpace(ev.Message.Source.Model)
					if mod == "" {
						mod = model
					}
					tc := toolCalls
					turns = append(turns, contract.Turn{
						TurnID:           redact.Cap(redact.Text(turnID), 200),
						TS:               ts,
						ModelProvider:    redact.Cap(redact.Text(providerOrDefault(prov)), 200),
						ModelSlug:        redact.Cap(redact.Text(mod), 200),
						InputTokens:      nonNeg(ev.Usage.InputTokens),
						OutputTokens:     nonNeg(ev.Usage.OutputTokens),
						CacheReadTokens:  nonNeg(ev.Usage.CacheReadTokens),
						CacheWriteTokens: nonNeg(ev.Usage.CacheWriteTokens),
						ToolCallCount:    &tc,
					})
				}
			}
		case "tool/call":
			var ev dshToolCallData
			if len(row.Data) == 0 || json.Unmarshal(row.Data, &ev) != nil {
				malformedRows++
				continue
			}
			if strings.TrimSpace(ev.Name) == "" {
				continue
			}
			sawContent = true
			turnID := dshTurnID(ev.Turn, ev.Step, turnIDs)
			b.addCall(ev.Name, ev.CallID, ev.Arguments, tsMS, ts, turnID)
		case "job/settled":
			var ev dshJobSettled
			if len(row.Data) == 0 || json.Unmarshal(row.Data, &ev) != nil {
				continue
			}
			if ev.ToolCall != nil {
				ev.CallID = strings.TrimSpace(ev.ToolCall.CallID)
				ev.RootCallID = strings.TrimSpace(ev.ToolCall.RootCallID)
				if ev.CallID != "" {
					jobs[strings.ToLower(ev.CallID)] = ev
				}
				if ev.RootCallID != "" {
					jobs[strings.ToLower(ev.RootCallID)] = ev
				}
			}
		case "tool/result":
			var ev dshToolResultData
			if len(row.Data) == 0 || json.Unmarshal(row.Data, &ev) != nil {
				malformedRows++
				continue
			}
			callID, msgIsError, text := normalizeToolResult(ev.Message)
			if callID == "" {
				malformedRows++
				continue
			}
			var rawData map[string]any
			_ = json.Unmarshal(row.Data, &rawData)
			sawContent = true
			isBash := b.isBashCall(callID) || classifyToolName(ev.Message.Name) == "bash"
			var settled *dshJobSettled
			if job, ok := jobs[strings.ToLower(callID)]; ok {
				settled = &job
			}
			resultTurnID := dshTurnID(ev.Turn, ev.Step, turnIDs)
			rr := inspectDshOutcome(ev, rawData, text, msgIsError, isBash, settled, resultTurnID, tsMS, ts)
			b.addResult(callID, rr)
		case "request/context", "model/selection":
			var ev dshRequestContext
			if len(row.Data) > 0 && json.Unmarshal(row.Data, &ev) == nil {
				updateModel(ev.Provider, ev.Model)
			}
		case "request/header":
			var ev dshRequestContext
			if len(row.Data) > 0 && json.Unmarshal(row.Data, &ev) == nil && ev.Header != nil {
				updateModel(ev.Header.Config.Provider, ev.Header.Config.Model)
			}
		}
	}
	if err := f.Err(); err != nil {
		if err == bufio.ErrTooLong {
			diag.AddCount("malformed-jsonl-line", 1, "oversized DeepSeek Harness session log line skipped")
		} else {
			diag.AddCount("read-error", 1, "DeepSeek Harness session log stream ended early")
		}
	}
	if malformedLines > 0 {
		diag.AddCount("malformed-jsonl-line", malformedLines, "malformed DeepSeek Harness session log lines skipped")
	}
	if malformedRows > 0 {
		diag.AddCount("malformed-event-row", malformedRows, "malformed DeepSeek Harness session events skipped")
	}
	if !sawContent && len(b.actions) == 0 && scanner.Hits() == nil {
		return nil
	}
	startMS := minPositive(header.CreatedAt, minEventMS)
	if startMS <= 0 {
		startMS = fallbackMS
	}
	endMS := maxPositive(header.CreatedAt, maxEventMS)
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
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(providerOrDefault(provider)), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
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
		Turns:             turns,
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

func findInheritedCut(data []byte) int64 {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	var cut int64
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.Contains(line, "session/end-seed") {
			continue
		}
		var row struct {
			Type string `json:"type"`
			Seq  int64  `json:"seq"`
			Data struct {
				Inherited bool `json:"inherited"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(line), &row) == nil && row.Type == "session/end-seed" && row.Data.Inherited {
			cut = row.Seq
		}
	}
	return cut
}

func contentPresent(blocks []dshBlock) bool {
	for _, block := range blocks {
		if block.Type != "" || block.Text != "" {
			return true
		}
	}
	return false
}

func dshTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func dshPromptMapEligible(m map[string]any) bool {
	if m == nil {
		return true
	}
	if v, exists := m["visibility"]; exists && v != nil {
		if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated",
		"isMeta", "is_meta", "auto", "generated", "rejected", "userRejected", "user_rejected",
	} {
		if dshTruthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !dshTruthy(v) {
			return false
		}
	}
	for _, key := range []string{"sender", "fromAgent", "from_agent"} {
		if v, exists := m[key]; exists && v != nil {
			return false
		}
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hook_event_name", "hook_status"} {
		if strings.TrimSpace(sources.Str(m, key)) != "" {
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if author := sources.Sub(m, "author"); author != nil {
		for _, key := range []string{"kind", "type", "role"} {
			switch strings.ToLower(strings.TrimSpace(sources.Str(author, key))) {
			case "agent", "assistant", "system", "subagent", "automation", "bot", "tool", "hook":
				return false
			}
		}
	}
	for _, key := range []string{"metadata", "meta"} {
		if sub := sources.Sub(m, key); sub != nil && !dshPromptMapEligible(sub) {
			return false
		}
	}
	for _, key := range []string{"source", "sourceKind", "source_kind", "origin", "kind", "originKind"} {
		if s := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); s != "" {
			switch s {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "plugin", "runtime", "runtime-context",
				"rules", "compaction", "fork":
				return false
			}
		}
	}
	return true
}

func dshPromptEligible(raw map[string]any, msg dshMessage) bool {
	if msg.Role != "" && !strings.EqualFold(strings.TrimSpace(msg.Role), "user") {
		return false
	}
	if msg.Source.Kind != "user" || strings.TrimSpace(msg.Source.Plugin) != "" {
		return false
	}
	if !dshPromptMapEligible(raw) {
		return false
	}
	if raw != nil {
		if src := sources.Sub(raw, "source"); src != nil {
			if !dshPromptMapEligible(src) {
				return false
			}
			if kind := strings.ToLower(strings.TrimSpace(sources.Str(src, "kind"))); kind != "" && kind != "user" {
				return false
			}
		}
		if meta := sources.Sub(raw, "metadata"); meta != nil && !dshPromptMapEligible(meta) {
			return false
		}
	}
	return true
}

func dshStripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		trimmed := strings.TrimLeft(low, " \t\r\n")
		if trimmed == "" {
			return ""
		}
		if strings.HasPrefix(trimmed, "[request interrupted") {
			return ""
		}
		offset := len(low) - len(trimmed)
		bestIdx := -1
		bestName := ""
		for _, name := range dshReminderBlocks {
			open := "<" + name
			idx := strings.Index(low[offset:], open)
			if idx < 0 {
				continue
			}
			idx += offset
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

func dshIsSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"<system-reminder", "<system_reminder", "<local-command", "[request interrupted"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func userPromptText(raw map[string]any, msg dshMessage) string {
	if msg.Role != "" && !strings.EqualFold(strings.TrimSpace(msg.Role), "user") {
		return ""
	}
	if msg.Source.Kind != "user" {
		return ""
	}
	var parts []string
	rawHandled := false
	if raw != nil {
		if content, exists := raw["content"]; exists {
			rawHandled = true
			switch v := content.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					parts = append(parts, v)
				}
			case []any:
				for _, item := range v {
					switch block := item.(type) {
					case string:
						if strings.TrimSpace(block) != "" {
							parts = append(parts, block)
						}
					case map[string]any:
						typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
						if typ != "" && typ != "text" && typ != "input_text" {
							continue
						}
						if !dshPromptMapEligible(block) {
							continue
						}
						if text := sources.Str(block, "text"); text != "" {
							parts = append(parts, text)
						}
					}
				}
			}
		}
	}
	if !rawHandled {
		for _, block := range msg.Content {
			if block.Type == "text" && block.Text != "" {
				parts = append(parts, block.Text)
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	cleaned := strings.TrimSpace(dshStripReminderBlocks(strings.Join(parts, "\n")))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || dshIsSystemText(cleaned) {
		return ""
	}
	return cleaned
}

func normalizeToolResult(msg dshMessage) (callID string, isError bool, text string) {
	callID = strings.TrimSpace(msg.ToolCallID)
	if callID == "" {
		callID = strings.TrimSpace(msg.Source.CallID)
	}
	isError = msg.IsError
	var b strings.Builder
	for _, block := range msg.Content {
		switch block.Type {
		case "text":
			if block.Text != "" {
				b.WriteString(block.Text)
				b.WriteByte('\n')
			}
		case "tool-result":
			if callID == "" {
				callID = strings.TrimSpace(block.ToolCallID)
			}
			if block.IsError {
				isError = true
			}
			if len(block.Content) > 0 {
				var nested []dshBlock
				if json.Unmarshal(block.Content, &nested) == nil {
					for _, item := range nested {
						if item.Type == "text" && item.Text != "" {
							b.WriteString(item.Text)
							b.WriteByte('\n')
						}
					}
				}
			}
		}
	}
	text = b.String()
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	return callID, isError, text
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

func dshInt64(v any) (int64, bool) {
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
	}
	return 0, false
}

func dshFloat(v any) (float64, bool) {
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
	}
	return 0, false
}

func dshScalarValue(v any) string {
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
			if s := dshScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func dshArgMap(v any) (map[string]any, bool) {
	switch x := v.(type) {
	case map[string]any:
		return x, true
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return nil, false
		}
		var parsed map[string]any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil && parsed != nil {
			return parsed, true
		}
	}
	return nil, false
}

var dshMCPInputKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

var dshSafeInputKeys = []string{
	"path", "file_path", "filePath", "absolute_path", "absolutePath", "notebook_path",
	"notebookPath", "target_file", "targetFile", "source_path", "destination_path",
	"url", "uri", "query", "queries", "pattern", "patterns", "regex", "glob",
	"glob_pattern", "globPattern", "filePattern", "include", "search_term", "searchTerm",
	"description", "title", "name", "id", "target", "agent_type", "agentType",
	"subagent_type", "subagentType", "task_id", "taskId", "capability", "skill", "mode",
	"operation", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri",
}

func dshQuestionValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		for _, item := range x {
			if s := dshQuestionValue(item); s != "" {
				return s
			}
		}
	case map[string]any:
		for _, key := range []string{"question", "header", "title", "text", "name", "description"} {
			if s := dshQuestionValue(x[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

func dshQuestionInput(m map[string]any) string {
	for _, key := range []string{"questions", "questionnaire"} {
		if s := dshQuestionValue(m[key]); s != "" {
			return s
		}
	}
	for _, key := range []string{"question", "title", "name", "description"} {
		if s := dshScalarValue(m[key]); s != "" {
			return s
		}
	}
	return ""
}

func dshMCPInput(m map[string]any) string {
	for _, container := range []string{"arguments", "args", "params", "input"} {
		if nested, ok := dshArgMap(m[container]); ok {
			for _, key := range dshMCPInputKeys {
				if s := dshScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range dshMCPInputKeys {
		if s := dshScalarValue(m[key]); s != "" {
			return s
		}
	}
	return ""
}

func isDshShellTool(lower string) bool {
	switch lower {
	case "bash", "pwsh", "powershell", "shell", "exec_command", "execcommand", "local_shell",
		"local_shell_call", "terminal_send", "terminalsend", "run", "exec":
		return true
	}
	return false
}

func isDshPatchTool(lower string) bool {
	return lower == "apply_patch" || lower == "applypatch" || lower == "patch" || strings.Contains(lower, "apply_patch")
}

func isDshMCPTool(lower string) bool {
	return lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool")
}

func isDshAskTool(lower string) bool {
	return strings.Contains(lower, "question") || strings.Contains(lower, "ask")
}

func dshToolInput(name, rawArgs string) string {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	obj := parseToolArgs(trimmed)
	if obj == nil {
		decoded := trimmed
		if strings.HasPrefix(trimmed, `"`) {
			var str string
			if json.Unmarshal([]byte(trimmed), &str) == nil {
				decoded = strings.TrimSpace(str)
				if strings.HasPrefix(decoded, "{") {
					if parsed := parseToolArgs(decoded); parsed != nil {
						obj = parsed
					}
				}
			}
		}
		if obj == nil {
			if isDshPatchTool(lower) || strings.Contains(lower, "patch") {
				return extractPatchPath(decoded)
			}
			if isDshShellTool(lower) && !strings.HasPrefix(decoded, "{") && !strings.HasPrefix(decoded, "[") {
				return decoded
			}
			return ""
		}
	}
	return toolInputFromArgs(name, obj)
}

func toolInputFromArgs(name string, obj map[string]any) string {
	if obj == nil {
		return ""
	}
	lowerName := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(strings.TrimSpace(classifyToolName(name)))
	shellTool := isDshShellTool(lowerName) || norm == "bash"
	patchTool := isDshPatchTool(lowerName) || strings.Contains(lowerName, "patch")
	mcpTool := isDshMCPTool(lowerName) || strings.HasPrefix(norm, "mcp")
	askTool := isDshAskTool(lowerName)
	candidates := []map[string]any{}
	if op, ok := obj["operation"].(map[string]any); ok && op != nil {
		candidates = append(candidates, op)
	}
	candidates = append(candidates, obj)
	if inner, ok := dshArgMap(obj["input"]); ok && inner != nil {
		candidates = append(candidates, inner)
	}
	if args, ok := dshArgMap(obj["args"]); ok && args != nil {
		candidates = append(candidates, args)
	}
	for _, m := range candidates {
		if mcpTool {
			if s := dshMCPInput(m); s != "" {
				return s
			}
			continue
		}
		if askTool {
			if s := dshQuestionInput(m); s != "" {
				return s
			}
		}
		if shellTool {
			for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv"} {
				if s := commandValue(m[key]); s != "" {
					return s
				}
			}
		}
		if patchTool {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := dshScalarValue(m[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patch_text", "patchText", "diff"} {
				if s, ok := m[key].(string); ok && s != "" {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
		}
		for _, key := range []string{"path", "file_path", "filePath", "absolute_path", "absolutePath", "notebook_path", "notebookPath", "target_file", "targetFile", "source_path", "destination_path"} {
			if s := dshScalarValue(m[key]); s != "" {
				return s
			}
		}
		for _, key := range []string{"paths", "file_paths", "files"} {
			if arr, ok := m[key].([]any); ok {
				for _, item := range arr {
					if s := dshScalarValue(item); s != "" {
						return s
					}
					if entry, ok := item.(map[string]any); ok {
						for _, pathKey := range []string{"path", "file_path", "filePath"} {
							if s := dshScalarValue(entry[pathKey]); s != "" {
								return s
							}
						}
					}
				}
			}
		}
		if arr, ok := m["edits"].([]any); ok {
			for _, item := range arr {
				if edit, ok := item.(map[string]any); ok {
					for _, key := range []string{"path", "file_path", "filePath"} {
						if s := dshScalarValue(edit[key]); s != "" {
							return s
						}
					}
				}
			}
		}
		for _, key := range dshSafeInputKeys {
			if s := dshScalarValue(m[key]); s != "" {
				return s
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
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := firstNonEmptyString(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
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

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ", "*** Move to File: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func dshNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"exit code: <undefined", "exit status: <undefined", "exit code: undefined",
		"exit status: undefined", "took longer than expected", "unknown exit code",
		"in progress", "still running", "acknowledg", "command accepted",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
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

func dshTurnKey(turn, step int) string {
	return strconv.Itoa(turn) + "/" + strconv.Itoa(step)
}

func dshTurnID(turn, step int, turnIDs map[string]string) string {
	if turnIDs != nil {
		if id := strings.TrimSpace(turnIDs[dshTurnKey(turn, step)]); id != "" {
			return id
		}
	}
	if turn != 0 || step != 0 {
		return "turn-" + strconv.Itoa(turn) + "-step-" + strconv.Itoa(step)
	}
	return ""
}

type dshOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	textExit         *int
	textNoExit       bool
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	success          bool
}

func dshStatusString(raw any) string {
	switch x := raw.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s := strings.TrimSpace(sources.Str(x, key)); s != "" {
				return s
			}
		}
	}
	return ""
}

func (o *dshOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "acknowledg"), l == "ack":
		o.ack = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "inprogress"), strings.Contains(l, "running"),
		strings.Contains(l, "pending"), strings.Contains(l, "queued"),
		strings.Contains(l, "waiting"), strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func dshSkipOutcomeKey(norm string) bool {
	switch norm {
	case "content", "stdout", "stderr", "text", "prompt", "arguments", "input", "diff",
		"patch", "old", "new", "oldstring", "newstring", "oldtext", "newtext", "log", "script":
		return true
	}
	return false
}

func (o *dshOutcome) applyMap(m map[string]any, depth int) {
	if m == nil || depth > 8 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw := m[k]
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
		if strings.HasPrefix(norm, "elapsed") {
			if strings.Contains(norm, "second") {
				if f, ok := dshFloat(raw); ok && f >= 0 {
					if ms := int64(math.Round(f * 1000)); ms >= 0 && ms <= maxDurationMS {
						dv := ms
						o.explicitDuration = &dv
					}
				}
			} else if n, ok := dshInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			} else if f, ok := dshFloat(raw); ok && f >= 0 {
				if ms := int64(math.Round(f)); ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
			continue
		}
		switch norm {
		case "exitcode", "exitstatus", "returncode", "exit":
			if n, ok := dshInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				o.explicitExit = &cv
			}
		case "durationms", "duration", "elapsedms", "elapsed", "totaldurationms", "latencyms":
			if n, ok := dshInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			}
		case "durationseconds", "elapsedseconds", "walltimeseconds", "walltime":
			if f, ok := dshFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
		case "iserror", "haserror":
			if dshTruthy(raw) {
				o.hasError = true
			}
		case "error":
			if dshTruthy(raw) || sources.Sub(m, k) != nil {
				o.hasError = true
			}
		case "success":
			if b, ok := raw.(bool); ok {
				if !b {
					o.hasError = true
				} else {
					o.success = true
				}
			}
		case "userrejected", "rejected", "declined", "denied", "permissiondenied":
			if dshTruthy(raw) || sources.Sub(m, k) != nil {
				o.denied = true
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if dshTruthy(raw) {
				o.cancelled = true
			}
		case "timedout", "timeout":
			if dshTruthy(raw) || sources.Sub(m, k) != nil {
				o.timedOut = true
			}
		case "background", "isbackground", "backgrounded", "runinbackground":
			if dshTruthy(raw) {
				o.background = true
			}
		case "inprogress", "running":
			if dshTruthy(raw) {
				o.inProgress = true
			}
		case "acknowledgementtype", "acknowledgmenttype", "acktype":
			if s := dshStatusString(raw); s != "" {
				o.ack = true
				o.applyStatusString(s)
			}
		case "status", "outcome", "state":
			if s := dshStatusString(raw); s != "" {
				o.applyStatusString(s)
			}
		case "code", "name", "reason":
			if s, ok := raw.(string); ok {
				l := strings.ToLower(s)
				if strings.Contains(l, "denied") || strings.Contains(l, "deny") ||
					strings.Contains(l, "rejected") || strings.Contains(l, "declined") {
					o.denied = true
				}
				if strings.Contains(l, "timedout") || strings.Contains(l, "timed_out") || strings.Contains(l, "timeout") {
					o.timedOut = true
				}
				if strings.Contains(l, "cancel") || strings.Contains(l, "abort") || strings.Contains(l, "interrupt") {
					o.cancelled = true
				}
			}
		}
		if depth >= 8 || dshSkipOutcomeKey(norm) {
			continue
		}
		switch v := raw.(type) {
		case map[string]any:
			o.applyMap(v, depth+1)
		case []any:
			for _, item := range v {
				if sub, ok := item.(map[string]any); ok {
					o.applyMap(sub, depth+1)
				}
			}
		}
	}
}

func applyDshTextMarkers(out *dshOutcome, text string) {
	if text == "" || out == nil {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"denied by the user", "the user has denied", "user denied", "request was rejected",
		"user denied permission",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:", "timed out", "timeout"} {
		if strings.Contains(lower, marker) {
			out.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		"cancelled", "canceled", "aborted",
	} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded", "background job", "in background"} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	for _, marker := range []string{"still running", "in progress", "acknowledg", "command accepted", "job started", "pending", "queued", "waiting"} {
		if strings.Contains(lower, marker) {
			if strings.Contains(lower, "acknowledg") || strings.Contains(lower, "accepted") || strings.Contains(lower, "started") {
				out.ack = true
			} else {
				out.inProgress = true
			}
			break
		}
	}
}

type pendingResult struct {
	outcome dshOutcome
	turnID  string
	tsMS    int64
	ts      string
}

func inspectDshOutcome(ev dshToolResultData, raw map[string]any, text string, msgIsError, isBash bool, settled *dshJobSettled, turnID string, tsMS int64, ts string) pendingResult {
	var out dshOutcome
	if msgIsError || ev.Error != nil {
		out.hasError = true
	}
	if raw != nil {
		out.applyMap(raw, 0)
		if msg := sources.Sub(raw, "message"); msg != nil {
			out.applyMap(msg, 1)
		}
		if meta := sources.Sub(raw, "meta"); meta != nil {
			out.applyMap(meta, 1)
		}
	}
	if len(ev.Meta) > 0 {
		var meta map[string]any
		if json.Unmarshal(ev.Meta, &meta) == nil {
			out.applyMap(meta, 0)
		}
	}
	if ev.Error != nil {
		for _, s := range []string{ev.Error.Code, ev.Error.Name, ev.Error.Reason} {
			l := strings.ToLower(s)
			if strings.Contains(l, "denied") || strings.Contains(l, "deny") ||
				strings.Contains(l, "rejected") || strings.Contains(l, "declined") {
				out.denied = true
			}
			if strings.Contains(l, "timedout") || strings.Contains(l, "timed_out") || strings.Contains(l, "timeout") {
				out.timedOut = true
			}
			if strings.Contains(l, "cancel") || strings.Contains(l, "abort") || strings.Contains(l, "interrupt") {
				out.cancelled = true
			}
		}
	}
	if settled != nil {
		if strings.TrimSpace(settled.Status) != "" {
			out.applyStatusString(settled.Status)
		}
		applyDshTextMarkers(&out, settled.Detail)
		if isBash && out.explicitExit == nil && !out.cancelled && !out.timedOut && !out.background && !out.inProgress && !out.ack && !out.denied {
			if code, ok := lastExitCode(settled.Detail); ok {
				cv := code
				out.explicitExit = &cv
			}
		}
		if out.explicitDuration == nil && settled.FinishedAt > settled.StartedAt && settled.StartedAt > 0 {
			if ms := settled.FinishedAt - settled.StartedAt; ms > 0 && ms <= maxDurationMS {
				dv := ms
				out.explicitDuration = &dv
			}
		}
	}
	applyDshTextMarkers(&out, text)
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			out.applyMap(obj, 0)
		}
	}
	if isBash && out.explicitExit == nil && !out.denied && !out.timedOut && !out.cancelled && !out.background && !out.inProgress && !out.ack {
		if code, ok := lastExitCode(text); ok {
			cv := code
			out.textExit = &cv
		} else if dshNoExitAcknowledgement(strings.ToLower(text)) {
			out.textNoExit = true
		}
	}
	return pendingResult{outcome: out, turnID: turnID, tsMS: tsMS, ts: ts}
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

func (b *actionBuilder) reportActionLimit() {
	if b.limitReported {
		return
	}
	b.limitReported = true
	if b.diag != nil {
		b.diag.AddCount("parse-limit-reached", 1, "additional DeepSeek Harness actions skipped")
	}
}

func (b *actionBuilder) addCall(name, rawCallID, rawArgs string, tsMS int64, ts, turnID string) (string, bool) {
	b.callSeq++
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID := strings.TrimSpace(rawCallID)
	if callID == "" {
		callID = "deepseek-harness:call:" + strconv.Itoa(b.callSeq)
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
	input := dshToolInput(name, rawArgs)
	background := false
	if argsObj != nil {
		for _, key := range []string{"run_in_background", "runInBackground", "background"} {
			if dshTruthy(argsObj[key]) {
				background = true
				break
			}
		}
	}
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	meta := actionMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, tsMS: tsMS, background: background}
	b.calls[key] = meta
	if ts == "" {
		ts = msToTS(tsMS)
	}
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "events", b.seq),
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
		if turnID = strings.TrimSpace(turnID); turnID != "" {
			action.TurnID = redact.Cap(redact.Text(turnID), 200)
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

func (b *actionBuilder) isBashCall(callID string) bool {
	if b.calls == nil {
		return false
	}
	meta, ok := b.calls[strings.ToLower(strings.TrimSpace(callID))]
	return ok && meta.kind == "bash"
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
		b.reportActionLimit()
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
	turnID := strings.TrimSpace(meta.turnID)
	if turnID == "" {
		turnID = strings.TrimSpace(rr.turnID)
	}
	action := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "events", b.seq),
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
	if turnID != "" {
		action.TurnID = redact.Cap(redact.Text(turnID), 200)
	}
	if b.subAgentID != "" {
		action.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	out := rr.outcome
	if out.denied {
		action.Decision = "deny"
	}
	var exitCode *int
	switch {
	case out.explicitExit != nil:
		v := *out.explicitExit
		exitCode = &v
	case out.denied:
		v := 1
		exitCode = &v
	case out.timedOut || out.cancelled || out.background || meta.background || out.inProgress || out.ack:
		// Acknowledgement/cancellation: never invent an exit code.
	case out.textExit != nil:
		v := *out.textExit
		exitCode = &v
	case out.textNoExit:
	case out.hasError:
		v := 1
		exitCode = &v
	case meta.kind == "bash":
		v := 0
		exitCode = &v
	}
	if exitCode != nil {
		action.ExitCode = exitCode
	}
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		ms := *out.explicitDuration
		action.DurationMS = &ms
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
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool") {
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
	case "bash", "pwsh", "powershell", "shell", "exec_command", "execcommand",
		"local_shell", "local_shell_call", "terminal_send", "terminalsend":
		return "bash"
	case "web_search", "websearch", "web_fetch", "webfetch", "fetch_webpage":
		return "web_fetch"
	case "subagent", "subagent_fork", "subagentfork", "send_message", "sendmessage",
		"list_agents", "listagents", "interrupt_agent", "interruptagent", "report":
		return "subagent_agent"
	}
	return trimmed
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "deepseek-harness"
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
