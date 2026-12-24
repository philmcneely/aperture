// Package antigravity reads Google Antigravity brain transcripts:
//
//	~/.gemini/<data-dir>/brain/<conversation-id>/.system_generated/logs/
//	  transcript_full.jsonl | chunks/transcript_full/*.jsonl
//	  transcript.jsonl      | chunks/transcript/*.jsonl
//
// The data directory can be antigravity-cli, antigravity (desktop app),
// antigravity-ide, or antigravity-backup. Every transcript line carries a
// top-level step_index, type, source, status, created_at and content.
// USER_INPUT lines embed the visible prompt in <USER_REQUEST> tags plus
// metadata/settings blocks; PLANNER_RESPONSE lines carry assistant text,
// thinking (both never emitted), tool_calls, and per-step input/output/cache
// token counts. Tool result lines follow their planner call in order and do
// not name the tool, so results are paired with the pending call queue.
package antigravity

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "antigravity"

const (
	maxSessions             = 2000
	maxActions              = 5000
	maxTurns                = 2000
	maxDurationMS           = 31_536_000_000
	maxTranscriptChunks     = 2048
	maxTranscriptChunkBytes = 8 * 1024 * 1024
	maxTranscriptTotalBytes = 32 * 1024 * 1024
)

const (
	settingsOpenTag  = "<USER_SETTINGS_CHANGE>"
	settingsCloseTag = "</USER_SETTINGS_CHANGE>"
)

var modelSelectionRe = regexp.MustCompile("`Model Selection`\\s+from\\s+[^\\r\\n]+?\\s+to\\s+([^\\r\\n<]+)")

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("antigravity.brain") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("antigravity.brain") {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		count := 0
		for _, entry := range entries {
			if !entry.Type().IsDir() {
				continue
			}
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional antigravity sessions skipped")
				break
			}
			count++
			externalID := strings.TrimSpace(entry.Name())
			if externalID == "" || seen[externalID] {
				continue
			}
			logsDir := filepath.Join(root, externalID, ".system_generated", "logs")
			src, ok := findTranscript(logsDir, opts.Diagnostics)
			if !ok {
				continue
			}
			sess := parseTranscript(src, externalID, opts)
			if sess == nil || seen[sess.ExternalSessionID] || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

type transcriptSource struct {
	path    string
	chunks  []string
	chunked bool
	mtimeMS int64
}

func findTranscript(logsDir string, diag *sources.Diagnostics) (transcriptSource, bool) {
	info, err := os.Lstat(logsDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return transcriptSource{}, false
	}
	if fi, ok := regularFileInfo(filepath.Join(logsDir, "transcript_full.jsonl")); ok {
		return transcriptSource{
			path:    filepath.Join(logsDir, "transcript_full.jsonl"),
			mtimeMS: fi.ModTime().UnixMilli(),
		}, true
	}
	if chunks, mtimeMS := listChunkFiles(filepath.Join(logsDir, "chunks", "transcript_full"), diag); len(chunks) > 0 {
		return transcriptSource{chunks: chunks, chunked: true, mtimeMS: mtimeMS}, true
	}
	if fi, ok := regularFileInfo(filepath.Join(logsDir, "transcript.jsonl")); ok {
		return transcriptSource{
			path:    filepath.Join(logsDir, "transcript.jsonl"),
			mtimeMS: fi.ModTime().UnixMilli(),
		}, true
	}
	if chunks, mtimeMS := listChunkFiles(filepath.Join(logsDir, "chunks", "transcript"), diag); len(chunks) > 0 {
		return transcriptSource{chunks: chunks, chunked: true, mtimeMS: mtimeMS}, true
	}
	return transcriptSource{}, false
}

func regularFileInfo(path string) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	return info, true
}

func listChunkFiles(dir string, diag *sources.Diagnostics) ([]string, int64) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0
	}
	var out []string
	var mtimeMS int64
	truncated := false
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".jsonl") {
			continue
		}
		fp := filepath.Join(dir, entry.Name())
		fi, ok := regularFileInfo(fp)
		if !ok {
			continue
		}
		if len(out) >= maxTranscriptChunks {
			truncated = true
			break
		}
		out = append(out, fp)
		if ms := fi.ModTime().UnixMilli(); ms > mtimeMS {
			mtimeMS = ms
		}
	}
	if truncated {
		diag.AddCount("transcript-chunk-limit", 1, "antigravity transcript chunk list truncated")
	}
	return out, mtimeMS
}

func parseTranscript(src transcriptSource, externalID string, opts sources.ScanOpts) *contract.Session {
	fileTS := ""
	if src.mtimeMS > 0 {
		fileTS = time.UnixMilli(src.mtimeMS).UTC().Format(time.RFC3339)
	}
	p := &sessionParser{
		attr:       opts.Attribution,
		diag:       opts.Diagnostics,
		sessionID:  sources.SessionID(slug, externalID),
		extID:      externalID,
		fileTS:     fileTS,
		prompts:    sources.NewPromptScanner(),
		seenTurnID: map[string]bool{},
	}
	if src.chunked {
		parseChunkedTranscript(src.chunks, opts.Diagnostics, func(rec map[string]any) bool {
			p.consume(rec)
			return true
		})
	} else {
		_ = sources.EachLineWithDiagnostics(src.path, opts.Diagnostics, func(rec map[string]any) bool {
			p.consume(rec)
			return true
		})
	}
	return p.finalize()
}

func parseChunkedTranscript(chunks []string, diag *sources.Diagnostics, fn func(map[string]any) bool) {
	var buf bytes.Buffer
	for _, fp := range chunks {
		data, err := sources.ReadFileBounded(fp, maxTranscriptChunkBytes)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "antigravity transcript chunk could not be read")
			continue
		}
		if buf.Len()+len(data) > maxTranscriptTotalBytes {
			diag.AddCount("transcript-too-large", 1, "antigravity transcript chunks exceeded parser limit")
			break
		}
		buf.Write(data)
	}
	scanJSONLines(bytes.NewReader(buf.Bytes()), diag, fn)
}

// scanJSONLines is the chunk-stream equivalent of sources.EachLineWithDiagnostics
// over an already-concatenated bounded byte stream.
func scanJSONLines(r *bytes.Reader, diag *sources.Diagnostics, fn func(map[string]any) bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), sources.MaxLineBytes)
	malformed := 0
	defer func() {
		if malformed > 0 {
			diag.AddCount("malformed-jsonl-line", malformed, "malformed JSONL lines skipped")
		}
	}()
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m == nil {
			malformed++
			continue
		}
		if !fn(m) {
			return
		}
	}
	if err := sc.Err(); err != nil {
		diag.AddCount("read-error", 1, "source stream ended early")
	}
}

type pendingCall struct {
	name      string
	kind      string
	class     string
	callID    string
	startedAt time.Time
	hasStart  bool
}

type sessionParser struct {
	attr      contract.Attribution
	diag      *sources.Diagnostics
	sessionID string
	extID     string
	fileTS    string

	startTime      time.Time
	endTime        time.Time
	hasTS          bool
	lastObservedTS string

	selectedModel string
	currentModel  string
	turns         []contract.Turn
	actions       []contract.ActionEvent
	prompts       *sources.PromptScanner
	pending       []pendingCall
	lastCall      pendingCall
	seq           int
	lineSeq       int
	toolCalls     int

	sawStepRecord bool
	seenTurnID    map[string]bool
}

func (p *sessionParser) consume(rec map[string]any) {
	p.lineSeq++
	typ := strings.ToUpper(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" {
		return
	}
	stepIdx, hasStep := stepFromAny(rec["step_index"])
	if hasStep {
		p.sawStepRecord = true
	}
	ts := sources.NormalizeTS(rec["created_at"])
	if ts != "" {
		p.observeTS(ts)
	}
	eventTS := firstNonEmpty(ts, p.lastObservedTS, p.fileTS)
	if fields, ok := rec["truncated_fields"].([]any); ok && len(fields) > 0 {
		p.diag.AddCount("truncated-transcript-fields", 1, "antigravity transcript fields truncated by CLI")
	}
	effectiveStep := int64(p.lineSeq)
	if hasStep {
		effectiveStep = stepIdx
	}
	switch typ {
	case "USER_INPUT":
		source := strings.ToUpper(strings.TrimSpace(sources.Str(rec, "source")))
		if source != "" && source != "USER_EXPLICIT" {
			return
		}
		content := sources.ContentText(rec["content"])
		if prompt := unwrapUserRequest(content); prompt != "" && !isSystemText(prompt) {
			p.prompts.ScanText(prompt)
		}
		if selected := modelSelection(content); selected != "" {
			p.selectedModel = selected
			p.currentModel = selected
		}
	case "PLANNER_RESPONSE":
		explicit := strings.TrimSpace(sources.Str(rec, "model"))
		effective := explicit
		if effective == "" {
			effective = p.selectedModel
		}
		if effective != "" {
			p.currentModel = effective
		}
		callCount := p.consumeToolCalls(rec, eventTS, effectiveStep)
		p.consumeUsage(rec, eventTS, effective, callCount, effectiveStep, hasStep)
	default:
		source := strings.ToUpper(strings.TrimSpace(sources.Str(rec, "source")))
		if isToolResult(typ, source) {
			p.consumeResult(typ, rec, eventTS)
		}
	}
}

func (p *sessionParser) observeTS(ts string) {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return
	}
	if !p.hasTS || t.Before(p.startTime) {
		p.startTime = t
	}
	if !p.hasTS || t.After(p.endTime) {
		p.endTime = t
	}
	p.hasTS = true
	p.lastObservedTS = ts
}

func (p *sessionParser) consumeUsage(rec map[string]any, eventTS, model string, callCount int, effectiveStep int64, hasStep bool) {
	input, cacheRead, output, present, valid := usageFromRec(rec)
	if present && !valid {
		p.diag.AddCount("malformed-usage-tokens", 1, "antigravity planner token counts are malformed")
		return
	}
	if !present {
		return
	}
	if len(p.turns) >= maxTurns {
		last := &p.turns[len(p.turns)-1]
		last.InputTokens += input
		last.OutputTokens += output
		last.CacheReadTokens += cacheRead
		if callCount > 0 {
			if last.ToolCallCount == nil {
				c := callCount
				last.ToolCallCount = &c
			} else {
				*last.ToolCallCount += callCount
			}
		}
		return
	}
	turnID := p.nextTurnID(effectiveStep, hasStep)
	tc := callCount
	p.turns = append(p.turns, contract.Turn{
		TurnID:          turnID,
		TS:              eventTS,
		ModelProvider:   providerForModel(model),
		ModelSlug:       cleanModel(model),
		InputTokens:     input,
		OutputTokens:    output,
		CacheReadTokens: cacheRead,
		ToolCallCount:   &tc,
	})
}

func (p *sessionParser) nextTurnID(effectiveStep int64, hasStep bool) string {
	base := fmt.Sprintf("line_%d", p.lineSeq)
	if hasStep {
		base = fmt.Sprintf("step_%d", effectiveStep)
	}
	id := base
	if p.seenTurnID[id] {
		id = fmt.Sprintf("%s_line_%d", base, p.lineSeq)
		for n := 1; p.seenTurnID[id]; n++ {
			id = fmt.Sprintf("%s_line_%d_%d", base, p.lineSeq, n)
		}
	}
	p.seenTurnID[id] = true
	return id
}

func (p *sessionParser) consumeToolCalls(rec map[string]any, eventTS string, effectiveStep int64) int {
	raw, exists := rec["tool_calls"]
	if !exists || raw == nil {
		return 0
	}
	calls, ok := raw.([]any)
	if !ok {
		p.diag.AddCount("malformed-tool-calls", 1, "antigravity tool_calls field is not an array")
		return 0
	}
	pending := make([]pendingCall, 0, len(calls))
	count := 0
	startedAt, startErr := time.Parse(time.RFC3339, eventTS)
	for ci, item := range calls {
		call, ok := item.(map[string]any)
		if !ok {
			p.diag.AddCount("malformed-tool-calls", 1, "antigravity tool call entry is not an object")
			continue
		}
		name := strings.TrimSpace(sources.Str(call, "name"))
		args := callArgsValue(call)
		if fn := sources.Sub(call, "function"); fn != nil {
			if name == "" {
				name = strings.TrimSpace(sources.Str(fn, "name"))
			}
			if args == nil {
				args = fn["arguments"]
			}
		}
		if name == "" {
			p.diag.AddCount("malformed-tool-calls", 1, "antigravity tool call missing name")
			continue
		}
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(call, "id")),
			strings.TrimSpace(sources.Str(call, "tool_call_id")),
			strings.TrimSpace(sources.Str(call, "toolCallId")),
		)
		if callID == "" {
			callID = fmt.Sprintf("ag:%d:%d", effectiveStep, ci)
		}
		rawInput := antigravityInput(args, name)
		kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
		meta := pendingCall{
			name:      name,
			kind:      kind,
			class:     class,
			callID:    callID,
			startedAt: startedAt,
			hasStart:  startErr == nil,
		}
		pending = append(pending, meta)
		p.lastCall = meta
		p.toolCalls++
		count++
		if len(p.actions) >= maxActions {
			continue
		}
		a := contract.ActionEvent{
			EventID:     sources.EventID(p.sessionID, "transcript", p.seq),
			SessionID:   p.sessionID,
			Seq:         p.seq,
			TS:          eventTS,
			ToolName:    redact.Cap(name, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		p.actions = append(p.actions, a)
		p.seq++
	}
	p.pending = pending
	return count
}

func (p *sessionParser) consumeResult(typ string, rec map[string]any, eventTS string) {
	if len(p.actions) >= maxActions {
		if len(p.pending) > 0 {
			p.pending = p.pending[1:]
		}
		return
	}
	var paired pendingCall
	hasPaired := false
	if len(p.pending) > 0 {
		paired = p.pending[0]
		p.pending = p.pending[1:]
		hasPaired = true
	}
	name := ""
	callID := ""
	kind := ""
	class := ""
	if hasPaired {
		name = paired.name
		callID = paired.callID
		kind = paired.kind
		class = paired.class
	} else if p.lastCall.name != "" {
		name = p.lastCall.name
		kind = p.lastCall.kind
		class = p.lastCall.class
	} else {
		name = resultFallbackTool(typ)
		kind, class, _, _ = sources.Classify(classifyToolName(name), "")
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID: p.sessionID,
		Seq:       p.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(name, 200),
		Kind:      kind,
		ToolClass: class,
		EventType: eventType,
	}
	if callID != "" {
		a.ToolCallID = redact.Cap(callID, 200)
	}
	if hasPaired {
		a.DurationMS = durationBetween(paired.startedAt, paired.hasStart, eventTS)
	}
	if code, ok := exitCodeFromRec(rec); ok {
		v := code
		a.ExitCode = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *sessionParser) finalize() *contract.Session {
	if !p.sawStepRecord {
		p.diag.AddCount("malformed-session-header", 1, "antigravity transcript missing step_index records")
		return nil
	}
	started, ended := p.fileTS, p.fileTS
	if p.hasTS {
		started = p.startTime.UTC().Format(time.RFC3339)
		ended = p.endTime.UTC().Format(time.RFC3339)
	}
	if started == "" {
		p.diag.AddCount("malformed-session-header", 1, "antigravity transcript timestamp missing")
		return nil
	}
	if ended == "" {
		ended = started
	}
	turns := p.turns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: providerForModel(p.currentModel),
			ModelSlug:     cleanModel(p.currentModel),
		}
		if p.toolCalls > 0 {
			tc := p.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	actions := p.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         p.sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     p.prompts.Hits(),
	}
}

func usageFromRec(rec map[string]any) (input, cacheRead, output int64, present, valid bool) {
	valid = true
	read := func(key string) (int64, bool) {
		v, ok := rec[key]
		if !ok {
			return 0, false
		}
		present = true
		n, ok := tokenCount(v)
		if !ok {
			valid = false
			return 0, false
		}
		return n, true
	}
	if v, ok := read("input_tokens"); ok {
		input = v
	}
	if v, ok := read("cache_read_tokens"); ok {
		cacheRead = v
	}
	if v, ok := read("output_tokens"); ok {
		output = v
	}
	return input, cacheRead, output, present, valid
}

func tokenCount(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 9_007_199_254_740_991 || math.Trunc(n) != n {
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
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func stepFromAny(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 9_007_199_254_740_991 || math.Trunc(n) != n {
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
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func exitCodeFromRec(rec map[string]any) (int, bool) {
	for _, key := range []string{"exit_code", "exitCode"} {
		if v, ok := rec[key]; ok {
			if code, ok := intField(v); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func intField(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < -2147483648 || n > 2147483647 || math.Trunc(n) != n {
			return 0, false
		}
		return int(n), true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= -2147483648 && i <= 2147483647 {
			return int(i), true
		}
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func durationBetween(startedAt time.Time, hasStart bool, endedTS string) *int64 {
	if !hasStart || endedTS == "" {
		return nil
	}
	ended, err := time.Parse(time.RFC3339, endedTS)
	if err != nil || ended.Before(startedAt) {
		return nil
	}
	ms := ended.Sub(startedAt).Milliseconds()
	if ms < 0 || ms > maxDurationMS {
		return nil
	}
	return &ms
}

func isToolResult(typ, source string) bool {
	switch typ {
	case "RUN_COMMAND", "VIEW_FILE", "LIST_DIRECTORY", "CODE_ACTION", "SEARCH_WEB", "GREP_SEARCH", "GENERIC":
		return true
	case "USER_INPUT", "PLANNER_RESPONSE", "CHECKPOINT", "CONVERSATION_HISTORY", "SYSTEM_MESSAGE":
		return false
	default:
		return source == "MODEL"
	}
}

func resultFallbackTool(typ string) string {
	switch typ {
	case "RUN_COMMAND":
		return "run_command"
	case "VIEW_FILE":
		return "view_file"
	case "LIST_DIRECTORY":
		return "list_directory"
	case "GREP_SEARCH":
		return "grep_search"
	case "SEARCH_WEB":
		return "search_web"
	case "CODE_ACTION":
		return "code_action"
	case "GENERIC":
		return "generic"
	default:
		return "tool"
	}
}

func unwrapUserRequest(content string) string {
	if i := strings.Index(content, "<USER_REQUEST>"); i >= 0 {
		rest := content[i+len("<USER_REQUEST>"):]
		if j := strings.Index(rest, "</USER_REQUEST>"); j >= 0 {
			return strings.TrimSpace(rest[:j])
		}
		return strings.TrimSpace(cutAtMetadata(rest))
	}
	return strings.TrimSpace(cutAtMetadata(content))
}

func cutAtMetadata(s string) string {
	cut := len(s)
	for _, tag := range []string{"<ADDITIONAL_METADATA>", settingsOpenTag, "</USER_REQUEST>"} {
		if i := strings.Index(s, tag); i >= 0 && i < cut {
			cut = i
		}
	}
	return s[:cut]
}

func modelSelection(content string) string {
	open := strings.LastIndex(content, settingsOpenTag)
	if open < 0 {
		return ""
	}
	block := content[open+len(settingsOpenTag):]
	if closeIdx := strings.Index(block, settingsCloseTag); closeIdx >= 0 {
		block = block[:closeIdx]
	}
	m := modelSelectionRe.FindStringSubmatch(block)
	if len(m) < 2 {
		return ""
	}
	name := m[1]
	for i := 0; i < len(name); i++ {
		if name[i] != '.' {
			continue
		}
		if i == len(name)-1 || name[i+1] == ' ' || name[i+1] == '\t' || name[i+1] == '\r' || name[i+1] == '\n' || name[i+1] == '<' {
			name = name[:i]
			break
		}
	}
	name = strings.TrimSpace(name)
	if len(name) > 500 {
		name = redact.Cap(name, 500)
	}
	return name
}

func isSystemText(text string) bool {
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

func cleanModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	return redact.Cap(redact.Text(model), 200)
}

func providerForModel(model string) string {
	l := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(l, "gemini"):
		return "google"
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai"
	default:
		return ""
	}
}

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "mcp__") || l == "mcp" {
		return name
	}
	switch {
	case l == "run_command" || l == "run_terminal_cmd" || l == "execute_command" ||
		l == "bash" || l == "exec" || l == "execute" || l == "run" ||
		strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case l == "read_url_content" || l == "search_web" || l == "web_search" ||
		l == "web_fetch" || l == "fetch_url" || l == "browser_navigate":
		return "FetchURL"
	case strings.Contains(l, "grep") || l == "search_files" || l == "search_project":
		return "Grep"
	case strings.Contains(l, "list_dir") || l == "list_directory" || l == "list_files" ||
		l == "find_by_name" || strings.Contains(l, "glob"):
		return "Glob"
	case strings.Contains(l, "write") || strings.Contains(l, "create_file") || strings.Contains(l, "save_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch") || l == "modify_file":
		return "Edit"
	case strings.Contains(l, "view") || strings.Contains(l, "read") || l == "open_file" || strings.Contains(l, "cat"):
		return "Read"
	case strings.Contains(l, "search") || strings.Contains(l, "query"):
		return "Grep"
	default:
		return name
	}
}

func callArgsValue(call map[string]any) any {
	for _, key := range []string{"arguments_json", "args", "arguments"} {
		if v, ok := call[key]; ok && v != nil {
			return v
		}
	}
	return nil
}

func antigravityInput(v any, toolName string) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil && obj != nil {
			return antigravityInput(obj, toolName)
		}
		var scalar string
		if json.Unmarshal([]byte(raw), &scalar) == nil {
			scalar = strings.TrimSpace(scalar)
			if scalar != "" {
				return scalar
			}
		}
		return raw
	case map[string]any:
		if len(t) == 0 {
			return ""
		}
		if primary := extractArgs(t, toolName); primary != "" {
			return primary
		}
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
		return ""
	default:
		return ""
	}
}

var (
	commandArgKeys = []string{"commandline", "command", "cmd", "commandlineargs", "commandargs", "shellcommand"}
	fileArgKeys    = []string{
		"targetfile", "targetfileuri", "filepath", "file", "path", "absolutepath", "absolutepathuri",
		"directorypath", "directory", "dir", "targetdirectory", "cwd", "workingdirectory", "searchpath",
	}
	urlArgKeys   = []string{"url", "uri", "endpoint", "link"}
	queryArgKeys = []string{"query", "searchquery", "pattern", "regex", "regexpattern", "searchterm", "prompt", "description", "question"}
)

func extractArgs(args map[string]any, toolName string) string {
	normalized := make(map[string]any, len(args))
	for k, v := range args {
		normalized[normalizeArgKey(k)] = v
	}
	lowerTool := strings.ToLower(strings.TrimSpace(toolName))
	var order []string
	switch {
	case strings.Contains(lowerTool, "grep") || (strings.Contains(lowerTool, "search") && !strings.Contains(lowerTool, "web")):
		order = append(order, queryArgKeys...)
		order = append(order, fileArgKeys...)
		order = append(order, urlArgKeys...)
	case strings.Contains(lowerTool, "url") || strings.Contains(lowerTool, "fetch") || strings.Contains(lowerTool, "web"):
		order = append(order, urlArgKeys...)
		order = append(order, queryArgKeys...)
		order = append(order, commandArgKeys...)
		order = append(order, fileArgKeys...)
	default:
		order = append(order, commandArgKeys...)
		order = append(order, fileArgKeys...)
		order = append(order, urlArgKeys...)
		order = append(order, queryArgKeys...)
	}
	for _, key := range order {
		if v, ok := normalized[key]; ok {
			if s := scalarArgString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func normalizeArgKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func scalarArgString(v any) string {
	switch t := v.(type) {
	case string:
		return unwrapArgString(t)
	case []any:
		var parts []string
		for _, item := range t {
			if s := scalarArgString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func unwrapArgString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var decoded string
		if err := json.Unmarshal([]byte(s), &decoded); err == nil {
			return strings.TrimSpace(decoded)
		}
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := firstNonEmpty(sess.EndedAt, sess.StartedAt)
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
