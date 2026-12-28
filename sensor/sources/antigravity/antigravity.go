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
	maxTranscriptFileBytes  = 64 * 1024 * 1024
	maxResultText           = 256 * 1024
)

const (
	settingsOpenTag  = "<USER_SETTINGS_CHANGE>"
	settingsCloseTag = "</USER_SETTINGS_CHANGE>"
)

var (
	modelSelectionRe = regexp.MustCompile("`Model Selection`\\s+from\\s+[^\\r\\n]+?\\s+to\\s+([^\\r\\n<]+)")
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe      = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	antigravityReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "attachments", "attachment", "image",
		"memory", "memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info",
		"project_layout", "files", "folders", "external_links", "skill", "skills",
		"timestamp", "additional_metadata", "user_settings_change",
		"additional_data", "user_rules", "workspace_layout", "active_file",
		"current_file", "ide_state", "open_files", "workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("antigravity.brain") {
		if realBrainDir(root) {
			return true
		}
	}
	return false
}

func realBrainDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("antigravity.brain") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "antigravity brain root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked or non-regular antigravity brain root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "antigravity brain root could not be read")
			continue
		}
		count := 0
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked antigravity conversation directory refused")
				continue
			}
			if !entry.IsDir() {
				continue
			}
			if count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional antigravity sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional antigravity sessions skipped")
				break
			}
			count++
			externalID := strings.TrimSpace(entry.Name())
			if externalID == "" || seen[externalID] {
				continue
			}
			logsDir := filepath.Join(root, externalID, ".system_generated", "logs")
			src, ok := findTranscript(logsDir, diag)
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
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "antigravity logs directory could not be inspected")
		}
		return transcriptSource{}, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked or non-regular antigravity logs directory refused")
		return transcriptSource{}, false
	}
	fullPath := filepath.Join(logsDir, "transcript_full.jsonl")
	if fi, ok := probeTranscriptFile(fullPath, diag); ok {
		return transcriptSource{
			path:    fullPath,
			mtimeMS: fi.ModTime().UnixMilli(),
		}, true
	}
	if chunks, mtimeMS := listChunkFiles(filepath.Join(logsDir, "chunks", "transcript_full"), diag); len(chunks) > 0 {
		return transcriptSource{path: chunks[0], chunks: chunks, chunked: true, mtimeMS: mtimeMS}, true
	}
	shortPath := filepath.Join(logsDir, "transcript.jsonl")
	if fi, ok := probeTranscriptFile(shortPath, diag); ok {
		return transcriptSource{
			path:    shortPath,
			mtimeMS: fi.ModTime().UnixMilli(),
		}, true
	}
	if chunks, mtimeMS := listChunkFiles(filepath.Join(logsDir, "chunks", "transcript"), diag); len(chunks) > 0 {
		return transcriptSource{path: chunks[0], chunks: chunks, chunked: true, mtimeMS: mtimeMS}, true
	}
	return transcriptSource{}, false
}

func probeTranscriptFile(path string, diag *sources.Diagnostics) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "antigravity transcript could not be inspected")
		}
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked or non-regular antigravity transcript refused")
		return nil, false
	}
	if info.Size() > maxTranscriptFileBytes {
		diag.AddCount("parse-limit-reached", 1, "antigravity transcript exceeds size limit")
		return nil, false
	}
	return info, true
}

func listChunkFiles(dir string, diag *sources.Diagnostics) ([]string, int64) {
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "antigravity transcript chunk directory could not be inspected")
		}
		return nil, 0
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked or non-regular antigravity transcript chunk directory refused")
		return nil, 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "antigravity transcript chunk directory could not be read")
		return nil, 0
	}
	var out []string
	var mtimeMS int64
	truncated := false
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-antigravity-artifact", 1, "symlinked antigravity transcript chunk refused")
			continue
		}
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".jsonl") {
			continue
		}
		fp := filepath.Join(dir, entry.Name())
		fi, err := os.Lstat(fp)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "antigravity transcript chunk could not be inspected")
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			diag.AddCount("unsafe-antigravity-artifact", 1, "non-regular antigravity transcript chunk refused")
			continue
		}
		if fi.Size() > maxTranscriptChunkBytes {
			diag.AddCount("parse-limit-reached", 1, "antigravity transcript chunk exceeds size limit")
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
		diag.AddCount("parse-limit-reached", 1, "additional antigravity transcript chunks skipped")
	}
	return out, mtimeMS
}

func parseTranscript(src transcriptSource, externalID string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	fileTS := ""
	if src.mtimeMS > 0 {
		fileTS = time.UnixMilli(src.mtimeMS).UTC().Format(time.RFC3339Nano)
	}
	p := &sessionParser{
		attr:        opts.Attribution,
		diag:        diag,
		sessionID:   sources.SessionID(slug, externalID),
		extID:       externalID,
		fileTS:      fileTS,
		sourcePath:  src.path,
		prompts:     sources.NewPromptScanner(),
		seenTurnID:  map[string]bool{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
		callsByID:   map[string]pendingCall{},
	}
	if src.chunked {
		parseChunkedTranscript(src.chunks, diag, func(rec map[string]any) bool {
			p.consume(rec)
			return true
		})
	} else {
		_ = sources.EachLineWithDiagnostics(src.path, diag, func(rec map[string]any) bool {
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
			diag.AddCount("parse-limit-reached", 1, "antigravity transcript chunks exceeded parser limit")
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
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type sessionParser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	fileTS     string
	sourcePath string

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
	pendingByKey  map[string]bool
	lastCall      pendingCall
	seenCalls     map[string]bool
	seenResults   map[string]bool
	callsByID     map[string]pendingCall
	seq           int
	lineSeq       int
	toolCalls     int
	actionLimit   bool
	turnLimit     bool

	sawStepRecord bool
	seenTurnID    map[string]bool
}

func (p *sessionParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *sessionParser) reportLimit(message string) {
	if p.actionLimit {
		return
	}
	p.actionLimit = true
	p.diag.AddCount("parse-limit-reached", 1, message)
}

func (p *sessionParser) reportTurnLimit() {
	if p.turnLimit {
		return
	}
	p.turnLimit = true
	p.diag.AddCount("parse-limit-reached", 1, "additional antigravity turns skipped")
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
	ts := tsFromAny(rec["created_at"])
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
		content := strings.Join(antigravityPromptTexts(rec["content"]), "\n")
		if selected := modelSelection(content); selected != "" {
			p.selectedModel = selected
			p.currentModel = selected
		}
		if promptEligible(rec) {
			for _, part := range antigravityPromptTexts(rec["content"]) {
				if prompt := unwrapUserRequest(part); validPromptText(prompt) {
					p.prompts.ScanText(prompt)
				}
			}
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
		turnID := p.actionTurnID(effectiveStep, hasStep)
		callCount := p.consumeToolCalls(rec, eventTS, effectiveStep, turnID)
		p.consumeUsage(rec, eventTS, effective, callCount, effectiveStep, hasStep)
	default:
		source := strings.ToUpper(strings.TrimSpace(sources.Str(rec, "source")))
		if isToolResult(typ, source) {
			p.consumeResult(typ, rec, eventTS, effectiveStep, hasStep)
		}
	}
}

func (p *sessionParser) actionTurnID(effectiveStep int64, hasStep bool) string {
	if hasStep {
		return fmt.Sprintf("step_%d", effectiveStep)
	}
	return fmt.Sprintf("line_%d", p.lineSeq)
}

func (p *sessionParser) observeTS(ts string) {
	t, err := time.Parse(time.RFC3339Nano, ts)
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
		p.reportTurnLimit()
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

func (p *sessionParser) consumeToolCalls(rec map[string]any, eventTS string, effectiveStep int64, turnID string) int {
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
	startedAt, startErr := time.Parse(time.RFC3339Nano, eventTS)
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
			base := fmt.Sprintf("ag:%d:%d", effectiveStep, ci)
			callID = base
			for n := 1; p.seenCalls[strings.ToLower(callID)]; n++ {
				callID = fmt.Sprintf("%s_%d", base, n)
			}
		}
		callKey := strings.ToLower(callID)
		if p.seenCalls[callKey] {
			continue
		}
		p.seenCalls[callKey] = true
		rawInput := antigravityInput(args, name)
		kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
		meta := pendingCall{
			name:      name,
			kind:      kind,
			class:     class,
			callID:    callID,
			turnID:    turnID,
			startedAt: startedAt,
			hasStart:  startErr == nil,
		}
		pending = append(pending, meta)
		p.callsByID[callKey] = meta
		p.lastCall = meta
		p.toolCalls++
		count++
		if len(p.actions) >= maxActions {
			p.reportLimit("additional antigravity actions skipped")
			continue
		}
		a := contract.ActionEvent{
			EventID:     sources.EventID(p.sessionID, "transcript", p.seq),
			SessionID:   p.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			Seq:         p.seq,
			TS:          eventTS,
			ToolName:    redact.Cap(redact.Text(name), 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(redact.Text(callID), 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   p.sourceRef(),
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = antigravityTargetPath(input)
		}
		p.actions = append(p.actions, a)
		p.seq++
	}
	p.pending = pending
	return count
}

func antigravityTargetPath(input string) string {
	if p := sources.TargetPath(input); p != "" {
		return p
	}
	lower := strings.ToLower(input)
	if strings.HasPrefix(lower, "file://") {
		rest := input[len("file://"):]
		if len(rest) >= 3 && rest[0] == '/' && rest[2] == ':' &&
			((rest[1] >= 'a' && rest[1] <= 'z') || (rest[1] >= 'A' && rest[1] <= 'Z')) {
			rest = rest[1:]
		}
		if p := sources.TargetPath(rest); p != "" {
			return p
		}
	}
	return ""
}

func (p *sessionParser) consumeResult(typ string, rec map[string]any, eventTS string, effectiveStep int64, hasStep bool) {
	explicitID := firstNonEmpty(
		strings.TrimSpace(sources.Str(rec, "tool_call_id")),
		strings.TrimSpace(sources.Str(rec, "toolCallId")),
		strings.TrimSpace(sources.Str(rec, "call_id")),
		strings.TrimSpace(sources.Str(rec, "callId")),
		strings.TrimSpace(sources.Str(rec, "command_id")),
		strings.TrimSpace(sources.Str(rec, "commandId")),
	)
	var paired pendingCall
	hasPaired := false
	if explicitID != "" {
		key := strings.ToLower(explicitID)
		meta, ok := p.callsByID[key]
		if !ok {
			return // orphan result with unknown call id
		}
		if p.seenResults[key] {
			return
		}
		paired = meta
		hasPaired = true
		p.removePending(key)
	} else {
		if len(p.pending) > 0 {
			paired = p.pending[0]
			p.pending = p.pending[1:]
			hasPaired = true
		} else if p.lastCall.callID != "" && !p.seenResults[strings.ToLower(p.lastCall.callID)] {
			paired = p.lastCall
			hasPaired = true
		} else {
			return // orphan result without a pending call
		}
	}
	resultKey := strings.ToLower(paired.callID)
	if p.seenResults[resultKey] {
		return
	}
	p.seenResults[resultKey] = true
	if len(p.actions) >= maxActions {
		p.reportLimit("additional antigravity actions skipped")
		return
	}
	name := paired.name
	callID := paired.callID
	kind := paired.kind
	class := paired.class
	turnID := paired.turnID
	if !hasPaired {
		name = resultFallbackTool(typ)
		kind, class, _, _ = sources.Classify(classifyToolName(name), "")
		turnID = p.actionTurnID(effectiveStep, hasStep)
	}
	exit, duration, decision := inspectAntigravityOutcome(rec, kind, paired, eventTS)
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID:  p.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        p.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(name), 200),
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   decision,
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		a.DurationMS = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *sessionParser) removePending(key string) {
	if len(p.pending) == 0 {
		return
	}
	out := p.pending[:0]
	for _, call := range p.pending {
		if strings.ToLower(call.callID) == key {
			continue
		}
		out = append(out, call)
	}
	p.pending = out
}

func (p *sessionParser) finalize() *contract.Session {
	if !p.sawStepRecord {
		p.diag.AddCount("malformed-session-header", 1, "antigravity transcript missing step_index records")
		return nil
	}
	started, ended := p.fileTS, p.fileTS
	if p.hasTS {
		started = p.startTime.UTC().Format(time.RFC3339Nano)
		ended = p.endTime.UTC().Format(time.RFC3339Nano)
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

type antigravityOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledged     bool
	success          bool
	text             string
}

func inspectAntigravityOutcome(rec map[string]any, kind string, meta pendingCall, resultTS string) (*int, *int64, string) {
	var out antigravityOutcome
	applyMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					cv := v
					out.explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"duration_ms", "durationMs", "elapsed_ms", "elapsedMs", "elapsed_time_ms", "elapsedTimeMs", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt(raw); ok && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"duration_seconds", "durationSeconds", "elapsed_seconds", "elapsedSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := signedFloat(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthyValue(m[key]) {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok && !v {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected"} {
			if truthyValue(m[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthyValue(m[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background"} {
			if truthyValue(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
				lower := strings.ToLower(s)
				if !strings.Contains(lower, "complete") && !strings.Contains(lower, "done") && !strings.Contains(lower, "success") &&
					(strings.Contains(lower, "acknowledg") || strings.Contains(lower, "ack")) {
					out.acknowledged = true
				}
			}
		}
	}
	applyMap(rec)
	for _, key := range []string{"metadata", "result", "output", "action_result", "actionResult", "toolResult", "tool_result", "toolUseResult"} {
		if sub := sources.Sub(rec, key); sub != nil {
			applyMap(sub)
		}
	}
	text := collectAntigravityText(rec)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	out.text = text
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lower, marker) {
			out.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	var exit *int
	if out.explicitExit != nil {
		exit = clampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledged {
		exit = nil
	} else if kind == "bash" {
		if code, ok := exitCodeFromText(text); ok {
			exit = clampInt32(code)
		} else if noExitAcknowledgement(lower) {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	} else if meta.hasStart && resultTS != "" {
		if ended, err := time.Parse(time.RFC3339Nano, resultTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				duration = &v
			}
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return exit, duration, decision
}

func (o *antigravityOutcome) applyStatusString(s string) {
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
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
		strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "acknowledg"):
		o.acknowledged = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func statusString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, k := range []string{"status", "state", "value", "name", "type"} {
			if s := sources.Str(x, k); strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func collectAntigravityText(rec map[string]any) string {
	keys := []string{"content", "output", "result", "text", "message", "combined_output", "combinedOutput",
		"combined", "raw_output", "rawOutput", "stdout", "stderr", "stdout_buffer", "stderr_buffer",
		"error", "error_message", "errorMessage"}
	var b strings.Builder
	var appendValue func(v any)
	appendValue = func(v any) {
		if b.Len() >= maxResultText {
			return
		}
		switch x := v.(type) {
		case string:
			remaining := maxResultText - b.Len()
			if remaining <= 0 {
				return
			}
			if len(x) > remaining {
				x = x[:remaining]
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(x)
		case map[string]any:
			for _, k := range []string{"text", "content", "output", "result", "message"} {
				if vv, ok := x[k]; ok {
					appendValue(vv)
				}
			}
		case []any:
			for _, item := range x {
				appendValue(item)
			}
		}
	}
	for _, k := range keys {
		if v, ok := rec[k]; ok && v != nil {
			appendValue(v)
		}
	}
	if sub := sources.Sub(rec, "result"); sub != nil {
		for _, k := range keys {
			if v, ok := sub[k]; ok && v != nil {
				appendValue(v)
			}
		}
	}
	return b.String()
}

func exitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
				if v, ok := signedInt(m[key]); ok {
					return v, true
				}
			}
			for _, container := range []string{"result", "output"} {
				if sub := sources.Sub(m, container); sub != nil {
					for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
						if v, ok := signedInt(sub[key]); ok {
							return v, true
						}
					}
				}
			}
		}
	}
	matches := exitCodeRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return 0, false
	}
	last := matches[len(matches)-1]
	if len(last) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(last[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "backgrounded", "took longer than expected", "timed out",
		"command timed out", "timeout", "timed_out", "terminated by signal",
		"command was aborted before completion", "command aborted", "operation aborted",
		"interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined",
		"exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
		return 0, false
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= -2147483648 && i <= 2147483647 {
			return int(i), true
		}
	}
	return 0, false
}

func nonNegInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < 0 || n > 9_007_199_254_740_991 {
			return 0, false
		}
		return int64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i, true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil && i >= 0 {
			return i, true
		}
	}
	return 0, false
}

func signedFloat(v any) (float64, bool) {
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

func mapValueOptional(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func truthyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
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
	s := stripAntigravityReminders(content)
	if i := strings.Index(s, "<USER_REQUEST>"); i >= 0 {
		rest := s[i+len("<USER_REQUEST>"):]
		if j := strings.Index(rest, "</USER_REQUEST>"); j >= 0 {
			s = rest[:j]
		} else {
			s = rest
		}
	}
	s = cutAtMetadata(s)
	return strings.TrimSpace(stripAntigravityReminders(s))
}

func cutAtMetadata(s string) string {
	cut := len(s)
	for _, tag := range []string{"<ADDITIONAL_METADATA>", settingsOpenTag, "</USER_REQUEST>", "<USER_SETTINGS_CHANGE>"} {
		if i := strings.Index(s, tag); i >= 0 && i < cut {
			cut = i
		}
	}
	return s[:cut]
}

func antigravityPromptTexts(content any) []string {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			switch x := item.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					out = append(out, x)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(x, "type")))
				if typ != "" && typ != "text" && typ != "input_text" {
					continue
				}
				if s := sources.Str(x, "text"); strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
			}
		}
		return out
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if typ != "" && typ != "text" && typ != "input_text" {
			return nil
		}
		if s := sources.Str(v, "text"); strings.TrimSpace(s) != "" {
			return []string{s}
		}
	}
	return nil
}

func validPromptText(prompt string) bool {
	text := strings.TrimSpace(prompt)
	if text == "" || strings.HasPrefix(text, "<") || isSystemText(text) {
		return false
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		var parsed any
		if json.Unmarshal([]byte(text), &parsed) == nil {
			return false
		}
	}
	return true
}

func promptEligible(rec map[string]any) bool {
	if rec == nil {
		return true
	}
	maps := []map[string]any{rec}
	for _, key := range []string{"metadata", "user_input", "userInput", "message", "content"} {
		if m := sources.Sub(rec, key); m != nil {
			maps = append(maps, m)
		}
	}
	for _, m := range maps {
		if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
			return false
		}
		for _, key := range []string{
			"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
			"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
			"is_auto", "isAuto", "is_automated", "isAutomated",
			"subagent", "subAgent", "isSubagent", "is_subagent", "interAgent", "inter_agent",
		} {
			if truthyValue(m[key]) {
				return false
			}
		}
		for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
			if v, exists := m[key]; exists && v != nil && !truthyValue(v) {
				return false
			}
		}
		if v, exists := m["sender"]; exists && v != nil {
			return false
		}
		for _, key := range []string{"fromAgent", "from_agent", "senderAgent", "sender_agent", "subagentId", "subAgentId", "subagent_id", "sub_agent_id"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
		}
		if strings.TrimSpace(sources.Str(m, "hookEventName")) != "" ||
			strings.TrimSpace(sources.Str(m, "hookStatus")) != "" ||
			strings.TrimSpace(sources.Str(m, "hook_event_name")) != "" ||
			strings.TrimSpace(sources.Str(m, "hook_status")) != "" {
			return false
		}
		if agent := sources.Sub(m, "agent"); agent != nil {
			for _, key := range []string{"kind", "type", "role", "name"} {
				lower := strings.ToLower(strings.TrimSpace(sources.Str(agent, key)))
				if lower != "" && (strings.Contains(lower, "sub") || strings.Contains(lower, "worker") ||
					strings.Contains(lower, "child") || strings.Contains(lower, "delegate")) {
					return false
				}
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
		if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
			switch source {
			case "user", "user_explicit", "human", "cli", "ide", "desktop", "web", "ui", "manual":
			default:
				return false
			}
		}
	}
	return true
}

func stripAntigravityReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range antigravityReminderBlocks {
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
	if l == "" {
		return ""
	}
	if l == "mcp" || strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp:") ||
		strings.HasPrefix(l, "mcp_") || strings.Contains(l, "mcptool") {
		if l == "mcp" {
			return "mcp"
		}
		rest := l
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
	switch {
	case l == "run_command" || l == "run_terminal_cmd" || l == "execute_command" ||
		l == "bash" || l == "exec" || l == "execute" || l == "run" ||
		strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case l == "apply_patch" || l == "applypatch" || l == "patch":
		return "apply_patch"
	case l == "read_url_content" || l == "search_web" || l == "web_search" ||
		l == "web_fetch" || l == "webfetch" || l == "fetch_url" || l == "fetchurl" ||
		l == "fetch" || l == "browser_navigate" || strings.Contains(l, "fetch") || strings.Contains(l, "http"):
		return "FetchURL"
	case strings.Contains(l, "grep") || l == "search_files" || l == "search_project":
		return "Grep"
	case strings.Contains(l, "list_dir") || l == "list_directory" || l == "list_files" ||
		l == "find_by_name" || l == "find" || l == "ls" || strings.Contains(l, "glob"):
		return "Glob"
	case strings.Contains(l, "write") || strings.Contains(l, "create_file") || strings.Contains(l, "save_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch") || l == "modify_file":
		return "Edit"
	case strings.Contains(l, "view") || strings.Contains(l, "read") || l == "open_file" || strings.Contains(l, "cat"):
		return "Read"
	case l == "task" || l == "agent" || l == "subagent" || l == "delegate":
		return "Task"
	case strings.Contains(l, "askuser") || strings.Contains(l, "ask_user") || strings.Contains(l, "questionnaire"):
		return "AskUser"
	case strings.Contains(l, "search") || strings.Contains(l, "query"):
		return "Grep"
	default:
		return name
	}
}

func callArgsValue(call map[string]any) any {
	for _, key := range []string{"arguments_json", "argumentsJson", "args", "arguments", "input"} {
		if v, ok := call[key]; ok && v != nil {
			return v
		}
	}
	return nil
}

func antigravityInput(v any, toolName string) string {
	args, raw := antigravityArgsValue(v)
	normTool := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(classifyToolName(toolName))
	if len(args) == 0 {
		if raw == "" {
			return ""
		}
		if strings.HasPrefix(normTool, "mcp") || kind == "mcp" || normTool == "mcp" {
			return ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			return ""
		}
		if antigravityRawScalarAllowed(normTool, kind) {
			return raw
		}
		return ""
	}
	return antigravityExtractArgs(args, toolName, 0)
}

func antigravityArgsValue(v any) (map[string]any, string) {
	switch t := v.(type) {
	case map[string]any:
		return t, ""
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				switch p := parsed.(type) {
				case map[string]any:
					return p, ""
				case string:
					return nil, strings.TrimSpace(p)
				default:
					return nil, ""
				}
			}
			return nil, ""
		}
		return nil, raw
	}
	return nil, ""
}

func antigravityRawScalarAllowed(lower, kind string) bool {
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		return false
	}
	switch kind {
	case "bash", "read", "write", "edit", "grep", "glob", "fetchurl", "apply_patch", "task", "askuser":
		return true
	}
	switch {
	case strings.Contains(lower, "read"), strings.Contains(lower, "write"), strings.Contains(lower, "edit"),
		strings.Contains(lower, "grep"), strings.Contains(lower, "search"), strings.Contains(lower, "fetch"),
		strings.Contains(lower, "url"), strings.Contains(lower, "list"), strings.Contains(lower, "glob"),
		strings.Contains(lower, "task"), strings.Contains(lower, "agent"), strings.Contains(lower, "ask"),
		strings.Contains(lower, "patch"):
		return true
	}
	return false
}

func antigravityNormalizedArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[normalizeArgKey(k)] = v
	}
	return out
}

func antigravityExtractArgs(args map[string]any, toolName string, depth int) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(classifyToolName(toolName))
	norm := antigravityNormalizedArgs(args)
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		if lower == "mcp_tool" || lower == "mcp" || lower == "mcp_tool_use" || lower == "mcp_tool_call" {
			if tc := sources.Sub(args, "tool_call"); tc != nil {
				if nested, _ := antigravityArgsValue(tc["arguments"]); len(nested) > 0 {
					if v := antigravityMCPSafeInput(nested); v != "" {
						return v
					}
				}
				if v := antigravityMCPSafeInput(tc); v != "" {
					return v
				}
			}
		}
		if v := antigravityMCPSafeInput(args); v != "" {
			return v
		}
	}
	if kind == "apply_patch" || strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") || lower == "patch" {
		if v := antigravityPatchPath(norm); v != "" {
			return v
		}
	}
	switch {
	case kind == "bash" || strings.Contains(lower, "command") || strings.Contains(lower, "terminal") || strings.Contains(lower, "shell"):
		if v := antigravityCommandInput(norm); v != "" {
			return v
		}
	case kind == "fetchurl" || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "web"):
		if v := firstScalarIn(norm, "url", "uri", "endpoint", "link", "targeturl"); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "query", "queries", "q", "searchquery", "searchterm", "search_query", "searchterm", "description"); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "directory", "dir"); v != "" {
			return v
		}
	case kind == "grep" || strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "query"):
		if v := firstScalarIn(norm, "query", "queries", "pattern", "patterns", "regex", "regexpattern", "searchquery", "searchterm", "search_query", "glob", "include", "filepattern", "description"); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "directory", "dir", "searchpath", "searchdirectory", "targetdirectory"); v != "" {
			return v
		}
	case kind == "glob" || strings.Contains(lower, "list") || strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls":
		if strings.Contains(lower, "glob") || strings.Contains(lower, "find") {
			if v := firstScalarIn(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
				return v
			}
		}
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "directory", "dir", "targetdirectory", "directorypath", "searchpath", "searchdirectory", "absolute_path", "absolutepath"); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
			return v
		}
	case kind == "read":
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file", "resourceuri", "uri", "url"); v != "" {
			return v
		}
	case kind == "write" || strings.Contains(lower, "write") || strings.Contains(lower, "save") || strings.Contains(lower, "create_file"):
		if v := antigravityPatchPath(norm); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "edit" || strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		if v := antigravityPatchPath(norm); v != "" {
			return v
		}
		if v := firstScalarIn(norm, "path", "paths", "filepath", "files", "targetfile", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "task" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if v := firstScalarIn(norm, "description", "name", "title", "agenttype", "agent_type", "subagenttype", "subagent_type"); v != "" {
			return v
		}
	case kind == "askuser" || strings.Contains(lower, "askuser") || strings.Contains(lower, "ask_user") || strings.Contains(lower, "questionnaire"):
		if v := firstScalarIn(norm, "questionnaire", "question", "questions", "title", "name"); v != "" {
			return v
		}
	}
	if v := firstScalarIn(norm, "skill", "skillname", "name", "title"); v != "" && strings.Contains(lower, "skill") {
		return v
	}
	if v := firstScalarIn(norm,
		"command", "cmd", "path", "paths", "filepath", "targetfile", "absolutepath", "absolutepathuri",
		"directory", "dir", "cwd", "workdir", "workingdirectory", "url", "uri", "endpoint",
		"query", "pattern", "regex", "glob", "include", "description", "name", "title", "id", "target",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "skill", "mode",
		"operation", "agenttype", "subagenttype", "question", "questionnaire"); v != "" {
		return v
	}
	// Unwrap nested argument containers with a bounded depth.
	if depth < 2 {
		for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
			if raw, ok := norm[container]; ok && raw != nil {
				if nested, _ := antigravityArgsValue(raw); len(nested) > 0 {
					if v := antigravityExtractArgs(nested, toolName, depth+1); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func firstScalarIn(norm map[string]any, keys ...string) string {
	for _, key := range keys {
		k := normalizeArgKey(key)
		if v, ok := norm[k]; ok && v != nil {
			if s := antigravityScalarValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func antigravityScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return unwrapArgString(x)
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
			if s := antigravityScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func antigravityCommandInput(norm map[string]any) string {
	var extra []any
	for _, key := range []string{"args", "argv", "commandlineargs", "commandargs"} {
		if arr, ok := norm[key].([]any); ok && len(arr) > 0 {
			extra = arr
			break
		}
	}
	for _, key := range []string{"commandline", "command", "cmd", "shellcommand", "script", "commandtext"} {
		if v, ok := norm[key]; ok && v != nil {
			base := antigravityCommandValue(v)
			if base == "" {
				continue
			}
			if len(extra) > 0 {
				tokens := []string{base}
				okAll := true
				for _, item := range extra {
					s := antigravityScalarValue(item)
					if s == "" {
						okAll = false
						break
					}
					tokens = append(tokens, s)
				}
				if okAll {
					if reduced := reduceShellInvocation(tokens); reduced != "" {
						return reduced
					}
					return strings.Join(tokens, " ")
				}
			}
			return base
		}
	}
	return ""
}

func antigravityCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		raw := unwrapArgString(c)
		if strings.HasPrefix(raw, "[") {
			var arr []any
			if json.Unmarshal([]byte(raw), &arr) == nil {
				if s := antigravityCommandValue(arr); s != "" {
					return s
				}
			}
		}
		return raw
	case []any:
		var parts []string
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				parts = append(parts, unwrapArgString(item))
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); strings.TrimSpace(s) != "" {
					parts = append(parts, unwrapArgString(s))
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
		if reduced := reduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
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

func antigravityPatchPath(norm map[string]any) string {
	if v := firstScalarIn(norm, "path", "filepath", "targetfile", "absolutepath", "filename", "file"); v != "" {
		return v
	}
	for _, key := range []string{"input", "patch", "patchcontent", "diff"} {
		if v, ok := norm[key]; ok {
			if s, ok := v.(string); ok {
				if m := patchFileRe.FindStringSubmatch(s); len(m) == 2 {
					return strings.TrimSpace(m[1])
				}
			}
		}
	}
	return ""
}

func antigravityMCPSafeInput(args map[string]any) string {
	norm := antigravityNormalizedArgs(args)
	safeKeys := []string{
		"query", "queries", "searchterm", "searchquery", "pattern", "patterns", "regex", "glob",
		"path", "paths", "filepath", "files", "url", "uri", "endpoint", "description", "name",
		"title", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "dir", "mode",
		"title", "server", "servername", "tool", "toolname", "resource", "resourceuri",
		"operation", "skill", "question", "questionnaire",
	}
	if v := firstScalarIn(norm, safeKeys...); v != "" {
		return v
	}
	for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
		if raw, ok := norm[container]; ok && raw != nil {
			if nested, _ := antigravityArgsValue(raw); len(nested) > 0 {
				if v := firstScalarIn(antigravityNormalizedArgs(nested), safeKeys...); v != "" {
					return v
				}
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

func tsFromAny(v any) string {
	const maxUnixMillis = int64(253402300799999)
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return ""
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return tsFromAny(f)
		}
	case float64:
		if t <= 0 || math.IsNaN(t) || math.IsInf(t, 0) {
			return ""
		}
		ms := int64(math.Round(t))
		if t < 1e12 {
			ms = int64(math.Round(t * 1000))
		}
		if ms <= 0 || ms > maxUnixMillis {
			return ""
		}
		return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			if t > maxUnixMillis {
				return ""
			}
			return time.UnixMilli(t).UTC().Format(time.RFC3339Nano)
		}
		if t > 253402300799 {
			return ""
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339Nano)
	case int:
		return tsFromAny(int64(t))
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return tsFromAny(i)
		}
		if f, err := t.Float64(); err == nil {
			return tsFromAny(f)
		}
	}
	return ""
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
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
