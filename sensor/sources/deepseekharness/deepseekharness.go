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
	currentSessionFormat   = 4
)

var (
	exitCodeRe       = regexp.MustCompile(`(?i)exit code:\s*(-?\d+)`)
	sessionLogNameRe = regexp.MustCompile(`^session(?:\.v([1-9][0-9]*))?\.jsonl(\.zstd)?$`)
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
			if sess == nil || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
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
	badArtifact := false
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
				diag.AddCount("unreadable-session", 1, "DeepSeek Harness session log could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular DeepSeek Harness session log refused")
			badArtifact = true
			continue
		}
		cand := candidateLog{path: path, version: version, compressed: compressed}
		if !found || cand.version > best.version ||
			(cand.version == best.version && cand.compressed && !best.compressed) {
			best = cand
			found = true
		}
	}
	return best, found && !badArtifact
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
	data, err := sources.ReadFileBounded(path, maxTranscriptBytes)
	if err != nil {
		diag.AddCount("malformed-session-log", 1, "DeepSeek Harness session log unreadable or over size limit")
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
	b := &actionBuilder{sessionID: sessionID, sourcePath: path, subAgentID: subAgentID}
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
	rowCount := 0
	for f.Scan() {
		line := strings.TrimSpace(f.Text())
		if line == "" {
			continue
		}
		rowCount++
		if rowCount > maxEventRecords {
			diag.AddCount("event-limit-reached", 1, "additional DeepSeek Harness session events skipped")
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
			if contentPresent(msg.Content) {
				sawContent = true
			}
			if promptEligible && msg.Source.Kind == "user" && (inheritedCut == 0 || row.Seq >= inheritedCut) {
				if text := userPromptText(msg); text != "" {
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
					diag.AddCount("turn-limit-reached", 1, "additional DeepSeek Harness usage turns skipped")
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
			b.addCall(ev.Name, ev.CallID, ev.Arguments, tsMS, ts)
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
			sawContent = true
			isError := msgIsError || ev.Error != nil
			hasExit := false
			exit := 0
			var explicitDuration int64
			isBash := b.isBashCall(callID) || classifyToolName(ev.Message.Name) == "bash"
			if settled, ok := jobs[strings.ToLower(callID)]; ok {
				if isBash {
					if code, ok := lastExitCode(settled.Detail); ok {
						hasExit, exit = true, code
					}
				}
				if settled.FinishedAt > settled.StartedAt && settled.StartedAt > 0 {
					if ms := settled.FinishedAt - settled.StartedAt; ms > 0 && ms <= maxDurationMS {
						explicitDuration = ms
					}
				}
			}
			if !hasExit && !isError && isBash {
				if code, ok := lastExitCode(text); ok {
					hasExit, exit = true, code
				}
			}
			background := isBackgroundResultText(text)
			b.addResult(callID, isError, hasExit, exit, background, explicitDuration, tsMS, ts)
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

func stripLeadingSystemReminders(s string) string {
	s = strings.TrimLeft(s, " \t\r\n")
	for {
		if !strings.HasPrefix(s, "<system-reminder>") {
			return strings.TrimSpace(s)
		}
		end := strings.Index(s, "</system-reminder>")
		if end < 0 {
			return ""
		}
		s = strings.TrimLeft(s[end+len("</system-reminder>"):], " \t\r\n")
	}
}

func userPromptText(msg dshMessage) string {
	if msg.Role != "" && msg.Role != "user" {
		return ""
	}
	if msg.Source.Kind != "user" {
		return ""
	}
	var parts []string
	for _, block := range msg.Content {
		if block.Type == "text" && block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return stripLeadingSystemReminders(strings.Join(parts, "\n"))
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
	return callID, isError, b.String()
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
	lowerName := strings.ToLower(strings.TrimSpace(name))
	shellTool := false
	switch lowerName {
	case "bash", "pwsh", "powershell", "shell", "exec_command", "execcommand", "local_shell", "local_shell_call":
		shellTool = true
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
	for _, m := range candidates {
		if shellTool {
			for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
				if s := commandValue(m[key]); s != "" {
					return s
				}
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
					if entry, ok := item.(map[string]any); ok {
						for _, pathKey := range []string{"path", "file_path", "filePath"} {
							if s, ok := entry[pathKey].(string); ok && strings.TrimSpace(s) != "" {
								return strings.TrimSpace(s)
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
						if s, ok := edit[key].(string); ok && strings.TrimSpace(s) != "" {
							return strings.TrimSpace(s)
						}
					}
				}
			}
		}
		for _, key := range []string{"url", "uri", "query", "queries", "pattern", "summary", "description", "prompt", "message", "title", "name", "capability", "tool", "code"} {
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

func isBackgroundResultText(text string) bool {
	return strings.Contains(text, "[still running after") ||
		strings.Contains(text, "moved to background job") ||
		strings.Contains(text, "running in background")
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
	case "bash", "pwsh", "powershell", "shell", "exec_command", "execcommand",
		"local_shell", "local_shell_call", "terminal_send", "terminalsend":
		return "bash"
	case "web_search", "websearch", "web_fetch", "webfetch", "fetch_webpage":
		return "web_fetch"
	case "subagent", "subagent_fork", "subagentfork", "send_message", "sendmessage",
		"list_agents", "listagents", "interrupt_agent", "interruptagent", "report":
		return "subagent_agent"
	}
	return name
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
