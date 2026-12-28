// Package factorydroid reads Factory Droid CLI session transcripts stored as
// JSONL under ~/.factory/sessions (or FACTORY_HOME / FACTORY_HOME_OVERRIDE):
//
//   - sessions/<projectKey>/<sessionId>.jsonl with sibling
//     <sessionId>.settings.json (also legacy flat sessions/<id>.jsonl and
//     sessions/btw/<id>.jsonl).
//
// Each transcript starts with a session_start header, followed by message
// records whose content blocks are Claude-style (text, thinking, tool_use,
// tool_result) plus bookkeeping records (compaction_state, todo_state,
// agent_turn_outcome). Token usage is not in the transcript; it lives in the
// sibling settings file as cumulative tokenUsage counters, emitted as one
// session rollup turn.
//
// Prompt-secret scanning is limited to genuine human user prompts: tool
// results, hidden visibility messages (user_only/llm_only/both), hidden view
// flags, hook records, inter-agent sender messages, non-human
// userMessageSource automation/wiki/readiness sources, system-reminder/XML
// injected blocks, subagent task prompts, assistant reasoning/text, and tool
// output are excluded. Tool calls become classified actions with native or
// synthesized deduped call IDs, artifact provenance, message TurnID, and safe
// scalar inputs only (commands/scripts, paths, patterns/queries/URLs,
// descriptions, safe MCP scalars, apply_patch header path; never file
// contents, edit old/new strings, prompts, metadata bodies, or outputs).
// Tool results pair by tool_use_id with structured exit/duration/outcome
// metadata, bash exit-code text fallback, foreground success 0,
// errors/denials 1, cancelled/timeout/background acknowledgements without
// invented exits, and explicit or timestamp-derived durations. Symlinked/
// non-regular artifacts are refused and failures emit content-free
// diagnostics.
package factorydroid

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
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "factory-droid"

const (
	maxTranscriptFiles = 2000
	maxActions         = 5000
	maxSettingsBytes   = 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
	maxWalkDepth       = 4
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	droidReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout", "local-command-stderr",
		"command-name", "command-message", "command-args", "environment_details",
		"environment-details", "user_info", "rules", "git_status", "attached_files",
		"memory", "context", "summary", "conversation_summary", "agent_skills",
		"custom_subagents", "mcp", "repository_info", "project_layout", "files",
		"folders", "external_links", "skill", "skills", "timestamp",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("factory-droid.sessions") {
		if realFactoryDir(root) {
			return true
		}
	}
	return false
}

func realFactoryDir(path string) bool {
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
	for _, root := range paths.ResolveAll("factory-droid.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "factory-droid sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-factory-artifact", 1, "symlinked or non-regular factory-droid sessions root refused")
			continue
		}
		files := listTranscriptFiles(root, diag)
		for _, fp := range files {
			sess := scanTranscriptFile(fp, opts)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if beforeSince(sess, opts.SinceMillis) || (key != "" && seen[key]) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	return out, nil
}

func listTranscriptFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "factory-droid sessions directory could not be read")
			return
		}
		for _, entry := range entries {
			if limitReported {
				return
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			fp := filepath.Join(dir, name)
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "factory-droid session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-factory-artifact", 1, "symlinked factory-droid session artifact refused")
				continue
			}
			if info.IsDir() {
				walk(fp, depth+1)
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-factory-artifact", 1, "non-regular factory-droid transcript refused")
				continue
			}
			if len(out) >= maxTranscriptFiles {
				limitReported = true
				diag.AddCount("transcript-file-limit-reached", 1, "additional factory-droid transcripts skipped")
				diag.AddCount("parse-limit-reached", 1, "additional factory-droid transcripts skipped")
				return
			}
			out = append(out, fp)
		}
	}
	walk(root, 0)
	return out
}

type droidUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

type droidSettings struct {
	modelProvider string
	modelSlug     string
	usage         *droidUsage
}

type callMeta struct {
	callID    string
	name      string
	kind      string
	class     string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type droidPending struct {
	block   map[string]any
	rec     map[string]any
	msg     map[string]any
	eventTS string
	msgID   string
}

type transcriptParser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sourcePath string
	fallbackID string
	fileTS     string

	headerSeen        bool
	unsupportedFormat bool
	extID             string
	startedTS         string
	lastTS            string
	parentID          string
	subAgent          bool
	scanPrompt        bool

	modelProvider string
	modelSlug     string
	calls         map[string]callMeta
	pending       map[string]droidPending
	seenCalls     map[string]bool
	seenResults   map[string]bool
	actions       []contract.ActionEvent
	prompts       *sources.PromptScanner
	seq           int
	callSeq       int
	toolCalls     int
	sawMessage    bool
	actionLimit   bool
}

func scanTranscriptFile(fp string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "factory-droid transcript could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-factory-artifact", 1, "symlinked or non-regular factory-droid transcript refused")
		return nil
	}
	stem := strings.TrimSuffix(filepath.Base(fp), ".jsonl")
	fileTS := ""
	if ms := info.ModTime().UnixMilli(); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	p := &transcriptParser{
		attr:        opts.Attribution,
		diag:        diag,
		sourcePath:  fp,
		fallbackID:  stem,
		fileTS:      fileTS,
		scanPrompt:  true,
		calls:       map[string]callMeta{},
		pending:     map[string]droidPending{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
		prompts:     sources.NewPromptScanner(),
	}
	readErr := sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	if p.unsupportedFormat {
		return nil
	}
	settings := readSettings(strings.TrimSuffix(fp, ".jsonl")+".settings.json", diag)
	if settings.modelProvider != "" {
		p.modelProvider = settings.modelProvider
	}
	if settings.modelSlug != "" {
		p.modelSlug = settings.modelSlug
	}
	if !p.headerSeen || strings.TrimSpace(p.extID) == "" {
		if readErr == nil {
			diag.AddCount("malformed-session-header", 1, "factory-droid session header missing or invalid")
		}
		return nil
	}
	if !p.sawMessage && settings.usage == nil {
		return nil
	}
	startedISO := firstNonEmpty(p.startedTS, p.lastTS, fileTS)
	endedISO := firstNonEmpty(p.lastTS, p.startedTS, fileTS, startedISO)
	if startedISO == "" {
		return nil
	}
	if endedISO == "" {
		endedISO = startedISO
	}
	provider := p.modelProvider
	if provider == "" {
		provider = inferDroidProvider(p.modelSlug)
	}
	usage := settings.usage
	var input, output, cacheRead, cacheWrite int64
	if usage != nil {
		input, output, cacheRead, cacheWrite = usage.input, usage.output, usage.cacheRead, usage.cacheWrite
	}
	toolCount := p.toolCalls
	sessionID := sources.SessionID(slug, p.extID)
	actions := p.actions
	for i := range actions {
		actions[i].SessionID = sessionID
		actions[i].Seq = i
		actions[i].EventID = sources.EventID(sessionID, "messages", i)
		if strings.TrimSpace(actions[i].TS) == "" {
			actions[i].TS = endedISO
		}
	}
	sess := contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         startedISO,
		EndedAt:           endedISO,
		Turns: []contract.Turn{{
			TurnID:           "session_rollup",
			TS:               endedISO,
			ModelProvider:    redact.Cap(redact.Text(provider), 200),
			ModelSlug:        redact.Cap(redact.Text(p.modelSlug), 200),
			InputTokens:      input,
			OutputTokens:     output,
			CacheReadTokens:  cacheRead,
			CacheWriteTokens: cacheWrite,
			ToolCallCount:    &toolCount,
		}},
		Actions:       actions,
		PromptSecrets: p.prompts.Hits(),
	}
	if p.parentID != "" && p.parentID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.parentID)
	}
	if p.subAgent {
		sess.SubAgentID = redact.Cap(p.extID, 200)
	}
	return &sess
}

func (p *transcriptParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *transcriptParser) reportActionLimit() {
	if p.actionLimit {
		return
	}
	p.actionLimit = true
	p.diag.AddCount("parse-limit-reached", 1, "additional factory-droid actions skipped")
}

func (p *transcriptParser) consume(rec map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	ts := tsFromAny(rec["timestamp"])
	if ts == "" {
		ts = tsFromAny(rec["time"])
	}
	if ts != "" {
		if p.startedTS == "" {
			p.startedTS = ts
		}
		p.lastTS = ts
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.startedTS, p.fileTS)
	switch typ {
	case "session_start":
		if p.headerSeen {
			return
		}
		p.headerSeen = true
		if rawVersion, exists := rec["version"]; exists && rawVersion != nil {
			if v, ok := intField(rawVersion); ok {
				if v > 2 {
					p.diag.AddCount("unsupported-session-format", 1, "factory-droid session format version unsupported")
					p.unsupportedFormat = true
					return
				}
				if v < 1 {
					p.diag.AddCount("malformed-session-header", 1, "factory-droid session header missing or invalid")
					p.headerSeen = false
					return
				}
			} else {
				p.diag.AddCount("malformed-session-header", 1, "factory-droid session header missing or invalid")
				p.headerSeen = false
				return
			}
		}
		id := strings.TrimSpace(sources.Str(rec, "id"))
		if id == "" {
			id = strings.TrimSpace(sources.Str(rec, "sessionId"))
		}
		if id == "" {
			id = strings.TrimSpace(p.fallbackID)
		}
		p.extID = id
		if p.startedTS == "" {
			if headerTS := tsFromAny(rec["createdAt"]); headerTS != "" {
				p.startedTS = headerTS
				p.lastTS = headerTS
			}
		}
		if calling := strings.TrimSpace(sources.Str(rec, "callingSessionId")); calling != "" {
			p.parentID = parentExternalID(calling)
			p.subAgent = true
			p.scanPrompt = false
		} else {
			for _, key := range []string{"parent", "parentSession", "parentSessionId", "parent_id"} {
				if parent := strings.TrimSpace(sources.Str(rec, key)); parent != "" {
					p.parentID = parentExternalID(parent)
					break
				}
			}
		}
	case "message":
		if !p.headerSeen || p.extID == "" {
			return
		}
		msg := sources.Sub(rec, "message")
		if msg == nil {
			p.diag.AddCount("malformed-session-entry", 1, "factory-droid message record missing message object")
			return
		}
		if eventTS == "" {
			return
		}
		p.sawMessage = true
		msgID := firstNonEmpty(sources.Str(rec, "id"), sources.Str(msg, "id"))
		p.handleMessage(rec, msg, msgID, eventTS)
	}
}

func (p *transcriptParser) handleMessage(rec, msg map[string]any, msgID, eventTS string) {
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	if model := firstNonEmpty(sources.Str(msg, "modelId"), sources.Str(msg, "model")); model != "" {
		p.modelSlug = model
	}
	if provider := firstNonEmpty(sources.Str(msg, "provider"), sources.Str(msg, "modelProvider"), sources.Str(msg, "model_provider")); provider != "" {
		p.modelProvider = provider
	}
	blocks := messageBlocks(msg["content"])
	if role == "user" && p.promptEligible(rec, msg) {
		p.maybeScanPrompt(blocks)
	}
	for _, block := range blocks {
		bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
		if bt == "" {
			bt = "text"
		}
		switch bt {
		case "tool_use":
			p.handleToolUse(block, eventTS, msgID)
		case "tool_result":
			p.handleToolResult(block, rec, msg, eventTS, msgID)
		}
	}
}

func (p *transcriptParser) promptEligible(rec, msg map[string]any) bool {
	if !p.scanPrompt {
		return false
	}
	if strings.TrimSpace(sources.Str(msg, "visibility")) != "" {
		return false
	}
	if truthyValue(rec["hiddenFromUserViews"]) || truthyValue(msg["hiddenFromUserViews"]) {
		return false
	}
	if v, exists := msg["isUserVisible"]; exists && v != nil && !truthyValue(v) {
		return false
	}
	if v, exists := msg["sender"]; exists && v != nil {
		return false
	}
	if strings.TrimSpace(sources.Str(msg, "hookEventName")) != "" ||
		strings.TrimSpace(sources.Str(msg, "hookStatus")) != "" ||
		strings.TrimSpace(sources.Str(rec, "hookEventName")) != "" ||
		strings.TrimSpace(sources.Str(rec, "hookStatus")) != "" {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(msg, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	return true
}

func (p *transcriptParser) maybeScanPrompt(blocks []map[string]any) {
	for _, block := range blocks {
		bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
		if bt != "" && bt != "text" {
			continue
		}
		text := sources.Str(block, "text")
		if text == "" {
			continue
		}
		cleaned := strings.TrimSpace(stripLeadingDroidReminders(text))
		if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) {
			continue
		}
		p.prompts.ScanText(cleaned)
	}
}

func (p *transcriptParser) handleToolUse(block map[string]any, eventTS, msgID string) {
	name := strings.TrimSpace(sources.Str(block, "name"))
	if name == "" {
		p.diag.AddCount("malformed-tool-call", 1, "factory-droid tool_use missing name skipped")
		return
	}
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	callID := strings.TrimSpace(sources.Str(block, "id"))
	if callID == "" {
		p.callSeq++
		callID = "factory:call:" + p.extID + ":" + strconv.Itoa(p.callSeq)
	}
	key := strings.ToLower(callID)
	if p.seenCalls[key] {
		return
	}
	p.seenCalls[key] = true
	kind, class, input, signals := sources.Classify(classifyToolName(name), droidToolInput(name, block["input"]))
	action := contract.ActionEvent{
		EventID:     "pending",
		SessionID:   p.sessionID(),
		TurnID:      redact.Cap(redact.Text(msgID), 200),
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
	if p.subAgent {
		action.SubAgentID = redact.Cap(p.extID, 200)
	}
	if kind == "fetch" {
		action.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		action.TargetPath = sources.TargetPath(input)
	}
	p.actions = append(p.actions, action)
	p.seq++
	p.toolCalls++
	started, _ := time.Parse(time.RFC3339Nano, eventTS)
	meta := callMeta{
		callID: callID, name: name, kind: kind, class: class, turnID: msgID,
		startedAt: started, hasStart: !started.IsZero(),
	}
	p.calls[key] = meta
	if pending, ok := p.pending[key]; ok {
		delete(p.pending, key)
		p.emitResult(meta, key, pending.block, pending.rec, pending.msg, pending.eventTS, pending.msgID)
	}
}

func (p *transcriptParser) handleToolResult(block, rec, msg map[string]any, eventTS, msgID string) {
	callID := firstNonEmpty(
		sources.Str(block, "tool_use_id"),
		sources.Str(block, "toolUseId"),
		sources.Str(block, "tool_call_id"),
		sources.Str(block, "toolCallId"),
	)
	if callID == "" {
		p.diag.AddCount("malformed-tool-result", 1, "factory-droid tool_result missing call id skipped")
		return
	}
	key := strings.ToLower(callID)
	if p.seenResults[key] {
		return
	}
	if meta, ok := p.calls[key]; ok {
		p.emitResult(meta, key, block, rec, msg, eventTS, msgID)
		return
	}
	if _, exists := p.pending[key]; !exists {
		p.pending[key] = droidPending{block: block, rec: rec, msg: msg, eventTS: eventTS, msgID: msgID}
	}
}

func (p *transcriptParser) emitResult(meta callMeta, key string, block, rec, msg map[string]any, eventTS, msgID string) {
	if p.seenResults[key] {
		return
	}
	p.seenResults[key] = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	outcome := inspectDroidToolResult(meta, block, rec, msg, eventTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    "pending",
		SessionID:  p.sessionID(),
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   outcome.decision,
	}
	if p.subAgent {
		a.SubAgentID = redact.Cap(p.extID, 200)
	}
	if outcome.exitCode != nil {
		v := *outcome.exitCode
		a.ExitCode = &v
	}
	if outcome.duration != nil {
		v := *outcome.duration
		a.DurationMS = &v
	}
	_ = msgID
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *transcriptParser) sessionID() string {
	if p.extID == "" {
		return ""
	}
	return sources.SessionID(slug, p.extID)
}

func messageBlocks(content any) []map[string]any {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": v}}
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func stripLeadingDroidReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		s = strings.TrimLeft(s, " \t\r\n")
		lower := strings.ToLower(s)
		if lower == "" {
			return ""
		}
		if strings.HasPrefix(lower, "[request interrupted") {
			return ""
		}
		matched := false
		for _, name := range droidReminderBlocks {
			open := "<" + name
			if !strings.HasPrefix(lower, open) {
				continue
			}
			after := len(open)
			if after < len(lower) && lower[after] != '>' && lower[after] != ' ' && lower[after] != '\t' && lower[after] != '\n' && lower[after] != '\r' {
				continue
			}
			gt := strings.Index(lower, ">")
			if gt < 0 {
				return ""
			}
			closeNeedle := "</" + name
			rel := strings.Index(lower[gt+1:], closeNeedle)
			if rel < 0 {
				return ""
			}
			closeAbs := gt + 1 + rel + len(closeNeedle)
			gt2 := strings.Index(lower[closeAbs:], ">")
			if gt2 < 0 {
				return ""
			}
			s = s[closeAbs+gt2+1:]
			matched = true
			break
		}
		if matched {
			continue
		}
		return s
	}
	return s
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

// ── tool classification and safe inputs ─────────────────────────────

func classifyToolName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") {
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
	case "execute", "script", "bash", "shell", "terminal":
		return "Bash"
	case "create", "write", "write_file":
		return "Write"
	case "applypatch", "apply_patch", "patch":
		return "apply_patch"
	case "edit", "multiedit", "multi_edit", "str_replace", "strreplace", "edit_file", "delete":
		return "Edit"
	case "ls", "glob", "list", "list_dir", "list_files", "find":
		return "Glob"
	case "grep", "search", "sourcegraph":
		return "Grep"
	case "websearch", "web_search", "x_search", "xsearch":
		return "web_fetch"
	case "fetchurl", "fetch_url", "fetch", "web_fetch", "webfetch":
		return "FetchURL"
	case "read", "read_file", "view", "readlints", "read_lints":
		return "Read"
	case "task", "agent", "subagent", "delegate":
		return "Task"
	}
	return name
}

var droidSafeInputKeys = []string{
	"command", "cmd", "script", "code", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "url", "uri", "query", "queries", "search_term",
	"searchTerm", "pattern", "patterns", "regex", "include", "glob", "filePattern",
	"description", "name", "title", "id", "target", "agent_type", "agentType",
	"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
	"toolName", "resource", "resource_uri", "skill", "skill_name", "mode",
	"operation", "task_id", "taskId", "script_id", "scriptId", "artifact_id",
	"questionnaire", "question",
}

var droidMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func droidArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				if m, ok := parsed.(map[string]any); ok {
					return m, ""
				}
				if s, ok := parsed.(string); ok {
					return nil, strings.TrimSpace(s)
				}
				return nil, ""
			}
			return nil, ""
		}
		return nil, trimmed
	}
	return nil, ""
}

func droidScalarValue(v any) string {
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
			if s := droidScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func droidCommandValue(v any) string {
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

func droidPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func droidToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyToolName(name))
	args, rawString := droidArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || norm == "apply_patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := droidScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := droidPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return droidPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch lower {
		case "execute", "script", "bash", "shell":
			return rawString
		case "read", "grep", "glob", "ls", "websearch", "fetchurl", "fetch":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := droidScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "execute", "script", "bash", "shell", "terminal":
		for _, key := range []string{"command", "cmd", "script", "code", "commandLine", "command_line"} {
			if s := droidCommandValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	case "read", "read_file", "view", "readlints", "read_lints":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "uri", "url")
	case "create", "write", "write_file", "edit", "multiedit", "multi_edit", "edit_file", "str_replace", "strreplace", "delete":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath")
	case "ls", "list", "list_dir", "list_files":
		return get("path", "directory", "dir")
	case "glob", "find":
		return get("pattern", "glob", "path", "directory")
	case "grep", "search", "sourcegraph":
		return get("patterns", "pattern", "query", "path", "glob", "include", "directory")
	case "websearch", "web_search", "x_search", "xsearch":
		return get("query", "queries", "search_term", "searchTerm")
	case "fetchurl", "fetch_url", "fetch", "web_fetch", "webfetch":
		return get("url", "uri", "query")
	case "task", "agent", "subagent", "delegate":
		return get("description", "name", "title", "subagent_type", "subagentType", "agent_type", "agentType")
	case "skill":
		return get("skill", "name", "skill_name", "title")
	case "askuser", "ask_user":
		return get("questionnaire", "question", "title", "name")
	case "generatedroid", "generate_droid":
		return get("description", "name", "title")
	case "exitspecmode", "exit_spec_mode":
		return get("title", "name")
	case "waitforscript", "wait_for_script":
		return get("id", "script_id", "scriptId", "name")
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool") {
		for _, key := range droidMCPSafeKeys {
			if s := droidScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input"} {
			if nested, _ := droidArgsMap(args[container]); nested != nil {
				for _, key := range droidMCPSafeKeys {
					if s := droidScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range droidSafeInputKeys {
		if s := droidScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type droidOutcome struct {
	exitCode *int
	duration *int64
	decision string
}

func inspectDroidToolResult(meta callMeta, block, rec, msg map[string]any, resultTS string) droidOutcome {
	var explicitExit *int
	var explicitDuration *int64
	hasError := truthyValue(block["is_error"]) || truthyValue(block["isError"]) || truthyValue(block["error"])
	denied := false
	timedOut := false
	cancelled := false
	background := false
	applyMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := intField(raw); ok {
					cv := v
					explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := crushInt64Optional(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := crushFloatOptional(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"isError", "is_error", "error"} {
			if truthyValue(m[key]) {
				hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok && !v {
			hasError = true
		}
		for _, key := range []string{"interrupted", "aborted"} {
			if truthyValue(m[key]) {
				cancelled = true
			}
		}
		for _, key := range []string{"cancelled", "canceled"} {
			if truthyValue(m[key]) {
				cancelled = true
			}
		}
		for _, key := range []string{"timedOut", "timed_out", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background"} {
			if truthyValue(m[key]) {
				background = true
			}
		}
		for _, key := range []string{"denied", "rejected", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				denied = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			switch strings.ToLower(strings.TrimSpace(sources.Str(m, key))) {
			case "denied", "rejected":
				denied = true
			case "cancelled", "canceled", "interrupted", "aborted":
				cancelled = true
			case "timeout", "timed_out", "timedout":
				timedOut = true
			case "background", "backgrounded":
				background = true
			case "error", "failed", "failure":
				hasError = true
			}
		}
	}
	applyMap(block)
	applyMap(sources.Sub(block, "metadata"))
	applyMap(sources.Sub(block, "toolUseResult"))
	applyMap(sources.Sub(rec, "toolUseResult"))
	applyMap(sources.Sub(msg, "toolUseResult"))
	applyMap(sources.Sub(rec, "metadata"))
	applyMap(sources.Sub(msg, "metadata"))
	text := droidResultText(block["content"])
	for _, key := range []string{"stderr", "stdout", "message", "error", "output"} {
		if s := sources.Str(sources.Sub(msg, "toolUseResult"), key); s != "" {
			text += "\n" + s
		}
		if s := sources.Str(block, key); s != "" {
			text += "\n" + s
		}
	}
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lower, marker) {
			denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lower, marker) {
			timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lower, marker) {
			cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lower, marker) {
			background = true
			break
		}
	}
	// Compute exit code.
	var exit *int
	if explicitExit != nil {
		v := clampInt32(*explicitExit)
		if v != nil {
			exit = v
		}
	} else if denied {
		v := 1
		exit = &v
	} else if timedOut || cancelled || background {
		exit = nil
	} else if meta.kind == "bash" {
		if code, ok := droidLastExitCode(text); ok {
			v := code
			exit = &v
		} else if droidNoExitAcknowledgement(lower) {
			exit = nil
		} else if hasError {
			v := 1
			exit = &v
		} else {
			v := 0
			exit = &v
		}
	} else if hasError {
		v := 1
		exit = &v
	}
	// Compute duration (explicit metadata wins over timestamp deltas).
	var duration *int64
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		duration = &v
	} else if meta.hasStart {
		if ended, err := time.Parse(time.RFC3339Nano, resultTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				duration = &v
			}
		}
	}
	decision := ""
	if denied {
		decision = "deny"
	}
	return droidOutcome{exitCode: exit, duration: duration, decision: decision}
}

func droidResultText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case map[string]any:
		return sources.Str(v, "text")
	case []any:
		var parts []string
		for _, raw := range v {
			if s := droidResultText(raw); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func droidLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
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

func droidNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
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

func crushInt64Optional(v any) (int64, bool) {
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
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}

func crushFloatOptional(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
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

func inferDroidProvider(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return ""
	}
	if idx := strings.Index(lower, "/"); idx > 0 {
		prefix := strings.TrimSpace(lower[:idx])
		if prefix != "" && prefix != "openrouter" && prefix != "factory" {
			return prefix
		}
		lower = lower[idx+1:]
	}
	if idx := strings.Index(lower, "-"); idx > 0 {
		prefix := lower[:idx]
		switch prefix {
		case "claude":
			return "anthropic"
		case "gpt", "o1", "o3", "o4", "o5":
			return "openai"
		case "gemini":
			return "google"
		case "grok":
			return "xai"
		case "qwen":
			return "alibaba"
		case "deepseek":
			return "deepseek"
		case "llama":
			return "meta"
		}
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"), strings.HasPrefix(lower, "o3"),
		strings.HasPrefix(lower, "o4"), strings.HasPrefix(lower, "o5"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	}
	return ""
}

func readSettings(fp string, diag *sources.Diagnostics) droidSettings {
	var out droidSettings
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("settings-file-unreadable", 1, "factory-droid settings file could not be read")
		}
		return out
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-factory-artifact", 1, "symlinked or non-regular factory-droid settings refused")
		return out
	}
	if info.Size() > maxSettingsBytes {
		diag.AddCount("parse-limit-reached", 1, "factory-droid settings file exceeds size limit")
		return out
	}
	data, err := sources.ReadFileBounded(fp, maxSettingsBytes)
	if err != nil {
		diag.AddCount("settings-file-unreadable", 1, "factory-droid settings file could not be read")
		return out
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-settings-json", 1, "factory-droid settings file is malformed")
		return out
	}
	out.modelSlug = strings.TrimSpace(sources.Str(raw, "model"))
	out.modelProvider = strings.TrimSpace(sources.Str(raw, "provider"))
	if out.modelProvider == "" {
		out.modelProvider = strings.TrimSpace(sources.Str(raw, "providerLock"))
	}
	usageMap := sources.Sub(raw, "tokenUsage")
	if usageMap == nil {
		if childMap := sources.Sub(raw, "childInclusiveTokenUsageBySessionId"); len(childMap) == 0 {
			usageMap = sources.Sub(raw, "inclusiveTokenUsage")
		}
	}
	if usageMap != nil {
		u := &droidUsage{
			input:      nonNeg(numField(usageMap, "inputTokens", "input_tokens")),
			output:     nonNeg(numField(usageMap, "outputTokens", "output_tokens")),
			cacheRead:  nonNeg(numField(usageMap, "cacheReadTokens", "cache_read_tokens")),
			cacheWrite: nonNeg(numField(usageMap, "cacheCreationTokens", "cache_creation_tokens")),
		}
		out.usage = u
	}
	return out
}

// droidInput retains the legacy bounded scalar extractor for compatibility.
func droidInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil {
			if primary := sources.PrimaryInput(obj); primary != "" {
				return primary
			}
			return raw
		}
		return raw
	case map[string]any:
		if primary := sources.PrimaryInput(t); primary != "" {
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

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if n, ok := crushInt64Optional(v); ok {
				return n
			}
		}
	}
	return 0
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func intField(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n < -2147483648 || n > 2147483647 {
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

func tsFromAny(v any) string {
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
		return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			return time.UnixMilli(t).UTC().Format(time.RFC3339Nano)
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339Nano)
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

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimSuffix(raw, ".jsonl")
	return raw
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
