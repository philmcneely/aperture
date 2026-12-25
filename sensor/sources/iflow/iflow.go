// Package iflow reads iFlow CLI conversation history under
// ${IFLOW_HOME:-~/.iflow}/projects/<encoded-project>/<session-id>.jsonl.
//
// Records are append-only JSONL messages written by the host HistoryManager:
// user prompts (string, or mixed text/image content blocks), assistant
// messages with text/thinking/tool_use content blocks plus model/usage
// metadata, and user tool_result records carrying toolUseResult metadata.
// Prompt-secret scanning is limited to visible human user text: tool_result
// records, compaction summaries, meta messages, sidechain/subagent turns,
// non-external user messages, reasoning/thinking, assistant text, images, and
// tool output are never scanned or emitted. Tool_use blocks become classified
// actions with call IDs; tool_result blocks pair by tool_use_id with shell exit
// codes extracted from structured response fields or host text and derived
// call-to-result durations. Assistant usage records with nonzero token
// counters become turns (input/output/cache read/cache write) with
// per-message tool-call counts; interactive sessions whose usage counters are
// all zero emit a zero-token session_rollup with model/tool-call metadata.
// Symlinked/non-regular artifacts are refused and malformed JSONL emits
// content-free diagnostics.
package iflow

import (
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

const slug = "iflow-cli"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxTurns          = 2000
	maxActions        = 5000
	maxDurationMS     = 31_536_000_000
)

var exitCodeRe = regexp.MustCompile(`(?i)(?:(?:Command|Process) exited with code|Exit code)\s*:?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range iflowRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func expandHomePath(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if home != "" && (strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`)) {
		return filepath.Join(home, path[2:])
	}
	return path
}

// iflowDataDir resolves iFlow's data root. IFLOW_HOME overrides the default
// ~/.iflow location for session history (host Tn() behavior).
func iflowDataDir() string {
	home, _ := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("IFLOW_HOME")); configured != "" {
		return filepath.Clean(expandHomePath(home, configured))
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".iflow")
}

func iflowRoots() []string {
	dir := iflowDataDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "projects")}
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range iflowRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root) {
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "iFlow projects directory could not be read")
			continue
		}
		for _, project := range projects {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional iFlow sessions skipped")
				break
			}
			if !project.IsDir() || project.Type()&os.ModeSymlink != 0 {
				continue
			}
			projectDir := filepath.Join(root, project.Name())
			if !realDir(projectDir) {
				continue
			}
			entries, err := os.ReadDir(projectDir)
			if err != nil {
				opts.Diagnostics.AddCount("unreadable-directory", 1, "iFlow project session directory could not be read")
				continue
			}
			for _, entry := range entries {
				if count >= maxSessions {
					opts.Diagnostics.AddCount("session-limit-reached", 1, "additional iFlow sessions skipped")
					break
				}
				if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
					continue
				}
				name := entry.Name()
				if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".jsonl") {
					continue
				}
				fp := filepath.Join(projectDir, name)
				if !regularFile(fp) {
					continue
				}
				if sources.FileMTimeMS(fp) < opts.SinceMillis {
					continue
				}
				extID := strings.TrimSpace(strings.TrimSuffix(name, ".jsonl"))
				if extID == "" {
					continue
				}
				key := strings.ToLower(extID)
				if seen[key] {
					continue
				}
				sess := parseSessionFile(fp, extID, opts.Attribution, opts.Diagnostics)
				if sess == nil || beforeSince(sess, opts.SinceMillis) {
					continue
				}
				seen[key] = true
				count++
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

// ── session parsing ─────────────────────────────────────────────────

type callMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	sourcePath string
	ts         time.Time
}

type rawResult struct {
	callID     string
	content    any
	sourcePath string
	isError    bool
	ts         time.Time
	exit       *int
	duration   *int64
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	startedAt  string
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	seenCalls  map[string]bool
	resultSeen map[string]bool
	pending    map[string]rawResult
	seq        int
	callSeq    int
	toolCalls  int
}

func newActionBuilder(sessionID, sourcePath, startedAt string) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		startedAt:  startedAt,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]rawResult{},
	}
}

func parseSessionFile(fp, extID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	var earliest, latest time.Time
	recordTime := func(tm time.Time) {
		if tm.IsZero() {
			return
		}
		if earliest.IsZero() || tm.Before(earliest) {
			earliest = tm
		}
		if latest.IsZero() || tm.After(latest) {
			latest = tm
		}
	}

	sessionID := sources.SessionID(slug, extID)
	fallbackStart := fileTm
	b := newActionBuilder(sessionID, fp, "")
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	model := ""
	gitBranch := ""
	sawContent := false
	recordCount := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		if recordCount >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional iFlow session records skipped")
			return false
		}
		if rec == nil {
			diag.AddCount("malformed-session-line", 1, "iFlow session record is not a JSON object")
			return true
		}
		idx := recordCount
		recordCount++
		msgTm, hasTm := parseIflowTime(rec["timestamp"])
		if hasTm && !msgTm.IsZero() {
			recordTime(msgTm)
		} else {
			if fallbackStart.IsZero() {
				msgTm = time.UnixMilli(int64(idx)).UTC()
			} else {
				msgTm = fallbackStart.Add(time.Duration(idx) * time.Millisecond)
			}
		}
		ts := formatTS(msgTm)
		if b.startedAt == "" {
			b.startedAt = ts
		}
		if branch := strings.TrimSpace(iflowString(rec["gitBranch"])); branch != "" && gitBranch == "" {
			gitBranch = branch
		}
		msg := sources.Sub(rec, "message")
		if msg == nil {
			return true
		}
		if m := strings.TrimSpace(iflowString(msg["model"])); m != "" {
			model = m
		}
		role := strings.ToLower(strings.TrimSpace(iflowString(msg["role"])))
		if role == "" {
			role = strings.ToLower(strings.TrimSpace(iflowString(rec["type"])))
		}
		isSidechain, _ := rec["isSidechain"].(bool)
		isCompact, _ := rec["isCompactSummary"].(bool)
		isMeta, _ := rec["isMeta"].(bool)
		userType := strings.ToLower(strings.TrimSpace(iflowString(rec["userType"])))
		hasToolResult := contentHasToolResult(msg["content"])

		if role == "user" {
			if !isSidechain && !isCompact && !isMeta && !hasToolResult && (userType == "" || userType == "external") {
				for _, text := range visibleUserTexts(msg["content"]) {
					if strings.TrimSpace(text) == "" {
						continue
					}
					prompts.ScanText(text)
					sawContent = true
				}
			}
		}

		switch role {
		case "assistant":
			msgCalls := 0
			switch content := msg["content"].(type) {
			case string:
				if strings.TrimSpace(content) != "" {
					sawContent = true
				}
			case []any:
				for _, rawBlock := range content {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(iflowString(block["type"]))) {
					case "text":
						if strings.TrimSpace(iflowString(block["text"])) != "" {
							sawContent = true
						}
					case "tool_use":
						name := strings.TrimSpace(iflowString(block["name"]))
						if name == "" {
							continue
						}
						sawContent = true
						msgCalls++
						b.addCall(name, iflowString(block["id"]), iflowArgsInput(block["input"]), msgTm, ts)
					}
				}
			}
			if usage := sources.Sub(msg, "usage"); usage != nil {
				counts, ok := parseUsage(usage)
				if ok && len(turns) < maxTurns {
					turnID := strings.TrimSpace(iflowString(msg["id"]))
					if turnID == "" {
						turnID = strings.TrimSpace(iflowString(rec["uuid"]))
					}
					if turnID == "" {
						turnID = extID + ":msg:" + strconv.Itoa(idx)
					}
					msgModel := strings.TrimSpace(iflowString(msg["model"]))
					if msgModel == "" {
						msgModel = model
					}
					turn := contract.Turn{
						TurnID:           redact.Cap(turnID, 200),
						TS:               ts,
						ModelProvider:    redact.Cap(redact.Text("iflow"), 200),
						ModelSlug:        redact.Cap(redact.Text(msgModel), 200),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}
					if msgCalls > 0 {
						tc := msgCalls
						turn.ToolCallCount = &tc
					}
					turns = append(turns, turn)
					sawContent = true
				}
			}
		case "user":
			blocks, _ := msg["content"].([]any)
			for _, rawBlock := range blocks {
				block, ok := rawBlock.(map[string]any)
				if !ok {
					continue
				}
				if strings.ToLower(strings.TrimSpace(iflowString(block["type"]))) != "tool_result" {
					continue
				}
				sawContent = true
				callID := strings.TrimSpace(iflowString(block["tool_use_id"]))
				if callID == "" {
					continue
				}
				isError, _ := block["is_error"].(bool)
				if tur := sources.Sub(rec, "toolUseResult"); tur != nil {
					if status := strings.ToLower(strings.TrimSpace(iflowString(tur["status"]))); status == "error" {
						isError = true
					}
				}
				content := block["content"]
				b.addResult(rawResult{
					callID:     callID,
					content:    content,
					sourcePath: fp,
					isError:    isError,
					ts:         msgTm,
					exit:       extractExitCode(content),
				})
			}
		}
		return true
	})

	if recordCount == 0 {
		if earliest.IsZero() && fileTm.IsZero() {
			diag.AddCount("malformed-session-header", 1, "iFlow session timestamp missing")
		}
		return nil
	}
	started := earliest
	if started.IsZero() {
		started = fileTm
	}
	if started.IsZero() {
		diag.AddCount("malformed-session-header", 1, "iFlow session timestamp missing")
		return nil
	}
	ended := latest
	if ended.IsZero() || ended.Before(started) {
		ended = started
	}
	startedAt := formatTS(started)
	endedAt := formatTS(ended)
	b.startedAt = startedAt

	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(turns) == 0 {
		if !sawContent && len(actions) == 0 {
			return nil
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text("iflow"), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	} else if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		GitBranch:         redact.Cap(gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	return sess
}

func (b *actionBuilder) addCall(name, callID, rawInput string, tm time.Time, ts string) {
	b.callSeq++
	if ts == "" {
		ts = b.startedAt
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "iflow:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	if len(b.actions) >= maxActions {
		return
	}
	kind, class, input, signals := sources.Classify(iflowClassifyName(name), rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          ts,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, a)
	b.seq++
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, sourcePath: b.sourcePath, ts: tm}
	b.calls[key] = meta
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
}

func (b *actionBuilder) addResult(rr rawResult) {
	callID := strings.TrimSpace(rr.callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen[key] {
		return
	}
	meta, ok := b.calls[key]
	if !ok {
		if _, exists := b.pending[key]; !exists {
			b.pending[key] = rr
		}
		return
	}
	b.emitResult(meta, key, rr)
}

func (b *actionBuilder) emitResult(meta callMeta, key string, rr rawResult) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		return
	}
	exit := rr.exit
	if exit == nil {
		exit = extractExitCode(rr.content)
	}
	duration := rr.duration
	if duration == nil && !meta.ts.IsZero() && !rr.ts.IsZero() {
		if ms := rr.ts.Sub(meta.ts).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := formatTS(rr.ts)
	if ts == "" {
		ts = b.startedAt
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(meta.tool, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── content, args, and timestamp helpers ────────────────────────────

func iflowClassifyName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	switch lower {
	case "run_shell_command", "shell", "bash":
		return "bash"
	case "write_file", "write":
		return "write"
	case "replace", "edit", "multi_edit", "edit_file":
		return "edit"
	case "read_file", "read", "read_many_files":
		return "read"
	case "list_directory", "ls", "glob", "search_file_content", "grep", "find":
		return "search"
	case "web_fetch", "webfetch", "http_request":
		return "fetch"
	case "task", "subagent":
		return "agent"
	}
	return trimmed
}

func iflowArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return iflowArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := iflowCommandValue(val); s != "" {
					return s
				}
			}
		}
		for _, key := range []string{
			"absolute_path", "file_path", "filePath", "path", "paths", "notebook_path",
			"target_file", "url", "uri", "query", "pattern", "description", "prompt",
		} {
			switch val := t[key].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			case []any:
				for _, item := range val {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func iflowCommandValue(v any) string {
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
				if s := iflowString(item["command"]); s != "" {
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

func visibleUserTexts(content any) []string {
	switch t := content.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, raw := range t {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok {
					out = append(out, s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(iflowString(block["type"])))
			if typ != "" && typ != "text" && typ != "input_text" {
				continue
			}
			if text := iflowString(block["text"]); text != "" {
				out = append(out, text)
			}
		}
		return out
	}
	return nil
}

func contentHasToolResult(content any) bool {
	blocks, _ := content.([]any)
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(iflowString(block["type"])), "tool_result") {
			return true
		}
	}
	return false
}

type usageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func parseUsage(usage map[string]any) (usageCounts, bool) {
	readNum := func(keys ...string) int64 {
		for _, key := range keys {
			if v, ok := usage[key]; ok {
				if n, ok := uintValue(v); ok {
					return n
				}
			}
		}
		return 0
	}
	counts := usageCounts{
		input:      readNum("input", "input_tokens", "prompt_tokens"),
		output:     readNum("output", "output_tokens", "completion_tokens"),
		cacheRead:  readNum("cacheRead", "cache_read", "cache_read_input_tokens"),
		cacheWrite: readNum("cacheWrite", "cache_write", "cache_creation_input_tokens"),
	}
	if counts.input == 0 && counts.output == 0 && counts.cacheRead == 0 && counts.cacheWrite == 0 {
		return usageCounts{}, false
	}
	return counts, true
}

// extractExitCode inspects a tool_result content value (decoded JSON object,
// array, or plain string) for an explicit exitCode field or host exit-code
// text. It walks bounded scalar strings only; tool output is never emitted.
func extractExitCode(content any) *int {
	var found *int
	seen := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || seen > 2000 {
			return
		}
		seen++
		switch t := v.(type) {
		case map[string]any:
			for key, child := range t {
				lk := strings.ToLower(strings.TrimSpace(key))
				if (lk == "exitcode" || lk == "exit_code") && found == nil {
					if code, ok := intValue(child); ok {
						c := code
						found = &c
					}
				}
			}
			if found != nil {
				return
			}
			for key, child := range t {
				lk := strings.ToLower(strings.TrimSpace(key))
				if lk == "exitcode" || lk == "exit_code" {
					continue
				}
				walk(child, depth+1)
			}
		case []any:
			for _, child := range t {
				walk(child, depth+1)
			}
		case string:
			text := strings.TrimSpace(t)
			if text == "" {
				return
			}
			matches := exitCodeRe.FindAllStringSubmatch(text, -1)
			if len(matches) == 0 {
				return
			}
			m := matches[len(matches)-1]
			if len(m) != 2 {
				return
			}
			code, err := strconv.Atoi(strings.TrimSpace(m[1]))
			if err != nil || code < -2147483648 || code > 2147483647 {
				return
			}
			c := code
			found = &c
		}
	}
	walk(content, 0)
	return found
}

func iflowString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func uintValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < 0 {
			return 0, false
		}
		return i, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return uintValue(f)
	}
	return 0, false
}

func intValue(v any) (int, bool) {
	n, ok := int64Value(v)
	if !ok || n < -2147483648 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

func int64Value(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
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
			return int64Value(f)
		}
	}
	return 0, false
}

func parseIflowTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if tm := timeFromMS(f); !tm.IsZero() {
				return tm, true
			}
		}
	case float64:
		if tm := timeFromMS(t); !tm.IsZero() {
			return tm, true
		}
	case int64:
		if tm := timeFromMS(float64(t)); !tm.IsZero() {
			return tm, true
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			if tm := timeFromMS(f); !tm.IsZero() {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func timeFromMS(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	if v < 1e11 {
		return time.Unix(int64(v), 0).UTC()
	}
	return time.UnixMilli(int64(math.Round(v))).UTC()
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ts == "" {
		return false
	}
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}
