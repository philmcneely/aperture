// Package auggie reads Auggie (Augment Code CLI) session stores:
//
//   - Auggie 1.x keeps Pi-format session tree JSONL files under
//     ~/.augment/sessions-v2 (or AUGGIE_CODING_AGENT_DIR / AUGMENT_HOME),
//     one .jsonl per session grouped by working folder. Those reuse the Pi
//     session parser with the auggie tool slug.
//   - Auggie 0.x keeps legacy conversation JSON files under
//     ~/.augment/sessions/<conversationId>.json with chatHistory exchanges,
//     response_nodes (tool_use/token_usage) and tool_result_node entries.
//
// Prompt-secret scanning applies to user prompts (1.x message text, legacy
// request_message); assistant text, thinking, tool results, and shell output
// are never scanned or emitted.
package auggie

import (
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
	"github.com/aperture-security/aperture/sensor/sources/pi"
)

const slug = "auggie"

const (
	maxLegacyFiles      = 1000
	maxV2Files          = 1000
	maxLegacyJSONBytes  = 16 * 1024 * 1024
	maxV2FileBytes      = 64 * 1024 * 1024
	maxLegacyExchanges  = 10_000
	maxActions          = 5000
	maxTurns            = 2000
	maxDurationMS       = 31_536_000_000
	maxResultText       = 256 * 1024
	maxWalkDepth        = 6
	maxSessionListLimit = 2000
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	auggieReminderBlocks = []string{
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
	for _, root := range paths.ResolveAll("auggie.sessions-v2") {
		if realSessionDir(root) {
			return true
		}
	}
	for _, root := range paths.ResolveAll("auggie.sessions") {
		if realSessionDir(root) {
			return true
		}
	}
	return false
}

func realSessionDir(path string) bool {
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
	for _, root := range paths.ResolveAll("auggie.sessions-v2") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "auggie sessions-v2 root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-auggie-artifact", 1, "symlinked or non-regular auggie sessions-v2 root refused")
			continue
		}
		for _, fp := range listAuggieV2Files(root, diag) {
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := pi.ParseSessionFile(fp, slug, opts.Attribution, diag)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
			if key != "" && seen[key] {
				continue
			}
			if len(out) >= maxSessionListLimit {
				diag.AddCount("session-limit-reached", 1, "additional auggie sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional auggie sessions skipped")
				return out, nil
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	for _, root := range paths.ResolveAll("auggie.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "auggie legacy sessions root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-auggie-artifact", 1, "symlinked or non-regular auggie legacy sessions root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "auggie legacy sessions root could not be read")
			continue
		}
		count := 0
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".json") {
				continue
			}
			fp := filepath.Join(root, name)
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("session-file-unreadable", 1, "auggie legacy session file could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-auggie-artifact", 1, "symlinked or non-regular auggie legacy session refused")
				continue
			}
			if count >= maxLegacyFiles {
				diag.AddCount("session-limit-reached", 1, "additional auggie legacy sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional auggie legacy sessions skipped")
				break
			}
			count++
			if len(out) >= maxSessionListLimit {
				diag.AddCount("session-limit-reached", 1, "additional auggie sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional auggie sessions skipped")
				return out, nil
			}
			sess := parseLegacyFile(fp, opts)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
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
	return out, nil
}

func listAuggieV2Files(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "auggie sessions-v2 directory could not be read")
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
				diag.AddCount("unreadable-file", 1, "auggie sessions-v2 artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-auggie-artifact", 1, "symlinked auggie session artifact refused")
				continue
			}
			if info.IsDir() {
				walk(fp, depth+1)
				continue
			}
			if !isAuggieV2SessionFile(name) {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-auggie-artifact", 1, "non-regular auggie session artifact refused")
				continue
			}
			if info.Size() > maxV2FileBytes {
				diag.AddCount("parse-limit-reached", 1, "auggie session transcript exceeds size limit")
				continue
			}
			if len(out) >= maxV2Files {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional auggie session files skipped")
				return
			}
			out = append(out, fp)
		}
	}
	walk(root, 0)
	return out
}

func isAuggieV2SessionFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

// ── legacy 0.x JSON sessions ────────────────────────────────────────

type callMeta struct {
	callID    string
	name      string
	kind      string
	class     string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type pendingLegacyResult struct {
	details map[string]any
	eventTS string
	turnID  string
}

type legacyParser struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	fallback    string
	fileTS      string
	sourcePath  string
	extID       string
	parentID    string
	subAgentID  string
	scanPrompts bool
	createdTS   string
	modified    string
	firstTS     string
	lastTS      string
	provider    string
	modelSlug   string
	turns       []contract.Turn
	actions     []contract.ActionEvent
	calls       map[string]callMeta
	seenCalls   map[string]bool
	seenRes     map[string]bool
	seenTurns   map[string]bool
	pending     map[string]pendingLegacyResult
	prompts     *sources.PromptScanner
	seq         int
	callSeq     int
	toolCalls   int
	actionLimit bool
	limitReport bool
}

func parseLegacyFile(fp string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("session-file-unreadable", 1, "auggie legacy session file could not be read")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-auggie-artifact", 1, "symlinked or non-regular auggie legacy session refused")
		return nil
	}
	if info.Size() > maxLegacyJSONBytes {
		diag.AddCount("parse-limit-reached", 1, "auggie legacy session exceeds size limit")
		diag.AddCount("session-file-unreadable", 1, "auggie legacy session file could not be read")
		return nil
	}
	stem := strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	fileTS := ""
	if ms := info.ModTime().UnixMilli(); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	data, err := sources.ReadFileBounded(fp, maxLegacyJSONBytes)
	if err != nil {
		diag.AddCount("session-file-unreadable", 1, "auggie legacy session file could not be read")
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-session-json", 1, "auggie legacy session JSON is malformed")
		return nil
	}
	p := &legacyParser{
		attr:        opts.Attribution,
		diag:        diag,
		fallback:    stem,
		fileTS:      fileTS,
		sourcePath:  fp,
		scanPrompts: true,
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		seenRes:     map[string]bool{},
		seenTurns:   map[string]bool{},
		pending:     map[string]pendingLegacyResult{},
		prompts:     sources.NewPromptScanner(),
	}
	p.extID = strings.TrimSpace(sources.Str(raw, "sessionId"))
	if p.extID == "" {
		p.extID = strings.TrimSpace(stem)
	}
	for _, key := range []string{"parentSessionId", "parent_session_id", "parentSession", "forkedFrom"} {
		if parent := strings.TrimSpace(sources.Str(raw, key)); parent != "" {
			p.parentID = parentExternalID(parent)
			break
		}
	}
	p.subAgentID = firstNonEmpty(
		strings.TrimSpace(sources.Str(raw, "subAgentId")),
		strings.TrimSpace(sources.Str(raw, "subagentId")),
		strings.TrimSpace(sources.Str(raw, "sub_agent_id")),
	)
	if p.subAgentID != "" {
		p.scanPrompts = false
	}
	p.createdTS = tsFromAny(raw["created"])
	p.modified = tsFromAny(raw["modified"])
	agentState := sources.Sub(raw, "agentState")
	if agentState != nil {
		p.modelSlug = strings.TrimSpace(sources.Str(agentState, "modelId"))
		p.provider = firstNonEmpty(
			strings.TrimSpace(sources.Str(agentState, "provider")),
			strings.TrimSpace(sources.Str(agentState, "modelProvider")),
		)
	}
	if p.modelSlug == "" {
		p.modelSlug = strings.TrimSpace(sources.Str(raw, "model"))
	}
	if p.provider == "" {
		p.provider = strings.TrimSpace(sources.Str(raw, "provider"))
	}
	if history, ok := raw["chatHistory"].([]any); ok {
		limit := len(history)
		if limit > maxLegacyExchanges {
			limit = maxLegacyExchanges
			p.reportLimit("additional auggie legacy exchanges skipped")
		}
		for _, item := range history[:limit] {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p.consumeExchange(entry)
		}
	}
	return p.finalize()
}

func (p *legacyParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *legacyParser) reportLimit(message string) {
	if p.limitReport {
		return
	}
	p.limitReport = true
	p.diag.AddCount("parse-limit-reached", 1, message)
}

func (p *legacyParser) reportActionLimit() {
	if p.actionLimit {
		return
	}
	p.actionLimit = true
	p.diag.AddCount("parse-limit-reached", 1, "additional auggie legacy actions skipped")
}

func (p *legacyParser) sessionID() string {
	if p.extID == "" {
		return ""
	}
	return sources.SessionID(slug, p.extID)
}

func auggieTargetPath(input string) string {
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

func (p *legacyParser) consumeExchange(item map[string]any) {
	ex := sources.Sub(item, "exchange")
	if ex == nil {
		return
	}
	ts := firstNonEmpty(
		tsFromAny(item["finishedAt"]),
		tsFromAny(ex["timestamp"]),
		p.lastTS,
		p.createdTS,
		p.fileTS,
	)
	if ts != "" {
		if p.firstTS == "" || earlierTS(ts, p.firstTS) {
			p.firstTS = ts
		}
		if p.lastTS == "" || earlierTS(p.lastTS, ts) {
			p.lastTS = ts
		}
	}
	if ts == "" {
		return
	}
	if p.scanPrompts && promptEligible(item, ex) {
		for _, part := range auggiePromptTexts(ex["request_message"]) {
			cleaned := stripAuggieReminders(part)
			if validPromptText(cleaned) {
				p.prompts.ScanText(cleaned)
			}
		}
	}
	model := strings.TrimSpace(sources.Str(ex, "model_id"))
	if model == "" {
		model = p.modelSlug
	}
	exchangeTurnID := strings.TrimSpace(sources.Str(ex, "request_id"))
	if exchangeTurnID == "" {
		exchangeTurnID = fmtTurnID(len(p.turns))
	}
	if reqNodes, ok := ex["request_nodes"].([]any); ok {
		for _, item := range reqNodes {
			node, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tr := sources.Sub(node, "tool_result_node")
			if tr == nil {
				if strings.EqualFold(strings.TrimSpace(sources.Str(node, "type")), "tool_result") {
					tr = node
				} else {
					continue
				}
			}
			callID := firstNonEmpty(
				strings.TrimSpace(sources.Str(tr, "tool_use_id")),
				strings.TrimSpace(sources.Str(tr, "toolUseId")),
				strings.TrimSpace(sources.Str(tr, "tool_call_id")),
				strings.TrimSpace(sources.Str(tr, "toolCallId")),
			)
			p.addResult(callID, tr, ts, exchangeTurnID)
		}
	}
	var input, output, cacheRead, cacheWrite int64
	hasUsage := false
	var toolCallsInExchange int
	if nodes, ok := ex["response_nodes"].([]any); ok {
		for _, item := range nodes {
			node, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if tu := sources.Sub(node, "tool_use"); tu != nil {
				name := firstNonEmpty(strings.TrimSpace(sources.Str(tu, "tool_name")), strings.TrimSpace(sources.Str(tu, "name")))
				callID := firstNonEmpty(strings.TrimSpace(sources.Str(tu, "tool_use_id")), strings.TrimSpace(sources.Str(tu, "id")))
				if name != "" {
					inputText := auggieLegacyInput(name, tu["input_json"], tu["input"])
					p.addCall(name, callID, inputText, ts, exchangeTurnID)
					toolCallsInExchange++
				}
			}
			if usage := sources.Sub(node, "token_usage"); usage != nil {
				hasUsage = true
				input += nonNeg(numField(usage, "input_tokens", "inputTokens", "input"))
				output += nonNeg(numField(usage, "output_tokens", "outputTokens", "output"))
				cacheRead += nonNeg(numField(usage, "cache_read_input_tokens", "cacheReadInputTokens", "cacheRead"))
				cacheWrite += nonNeg(numField(usage, "cache_creation_input_tokens", "cacheCreationInputTokens", "cacheWrite"))
			}
		}
	}
	if hasUsage || toolCallsInExchange > 0 || strings.TrimSpace(sources.Str(ex, "response_text")) != "" {
		turnID := strings.TrimSpace(sources.Str(ex, "request_id"))
		if turnID == "" {
			turnID = fmtTurnID(len(p.turns))
		}
		turnKey := strings.ToLower(redact.Cap(turnID, 200))
		if turnKey != "" && p.seenTurns[turnKey] {
			return
		}
		if turnKey != "" {
			p.seenTurns[turnKey] = true
		}
		turn := contract.Turn{
			TurnID:           redact.Cap(redact.Text(turnID), 200),
			TS:               ts,
			ModelProvider:    redact.Cap(p.provider, 200),
			ModelSlug:        redact.Cap(model, 200),
			InputTokens:      input,
			OutputTokens:     output,
			CacheReadTokens:  cacheRead,
			CacheWriteTokens: cacheWrite,
		}
		if len(p.turns) >= maxTurns {
			p.reportLimit("additional auggie turns skipped")
			last := &p.turns[len(p.turns)-1]
			last.InputTokens += input
			last.OutputTokens += output
			last.CacheReadTokens += cacheRead
			last.CacheWriteTokens += cacheWrite
			return
		}
		p.turns = append(p.turns, turn)
	}
}

func (p *legacyParser) addCall(name, callID, input, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for {
			p.callSeq++
			candidate := fmt.Sprintf("aug:call:%d", p.callSeq)
			if !p.seenCalls[strings.ToLower(candidate)] {
				callID = candidate
				break
			}
		}
	}
	key := strings.ToLower(callID)
	if p.seenCalls[key] {
		return
	}
	p.seenCalls[key] = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	kind, class, redacted, signals := sources.Classify(auggieToolClass(name), input)
	started, err := time.Parse(time.RFC3339Nano, eventTS)
	meta := callMeta{
		callID: callID, name: name, kind: kind, class: class, turnID: turnID,
		startedAt: started, hasStart: err == nil,
	}
	p.calls[key] = meta
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID(), "messages", p.seq),
		SessionID:   p.sessionID(),
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         p.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(redact.Text(name), 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       redacted,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(redact.Text(callID), 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   p.sourceRef(),
	}
	if p.subAgentID != "" {
		a.SubAgentID = redact.Cap(p.subAgentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(redacted)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = auggieTargetPath(redacted)
	}
	p.actions = append(p.actions, a)
	p.seq++
	p.toolCalls++
	if pending, ok := p.pending[key]; ok {
		delete(p.pending, key)
		p.emitResult(meta, key, pending)
	}
}

func (p *legacyParser) addResult(callID string, details map[string]any, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if p.seenRes[key] {
		return
	}
	if _, exists := p.pending[key]; exists {
		return
	}
	meta, ok := p.calls[key]
	if !ok {
		p.pending[key] = pendingLegacyResult{details: details, eventTS: eventTS, turnID: turnID}
		return
	}
	p.emitResult(meta, key, pendingLegacyResult{details: details, eventTS: eventTS, turnID: turnID})
}

func (p *legacyParser) emitResult(meta callMeta, key string, rr pendingLegacyResult) {
	if p.seenRes[key] {
		return
	}
	p.seenRes[key] = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	exit, duration, decision := inspectLegacyOutcome(rr.details, meta, rr.eventTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	resultTurn := firstNonEmpty(meta.turnID, rr.turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(p.sessionID(), "messages", p.seq),
		SessionID:  p.sessionID(),
		TurnID:     redact.Cap(redact.Text(resultTurn), 200),
		Seq:        p.seq,
		TS:         rr.eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   decision,
	}
	if p.subAgentID != "" {
		a.SubAgentID = redact.Cap(p.subAgentID, 200)
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *legacyParser) finalize() *contract.Session {
	if p.extID == "" {
		p.diag.AddCount("malformed-session-header", 1, "auggie legacy session id missing")
		return nil
	}
	started := firstNonEmpty(p.createdTS, p.firstTS, p.lastTS, p.fileTS)
	ended := firstNonEmpty(p.modified, p.lastTS, p.firstTS, p.fileTS, started)
	if p.lastTS != "" && (ended == "" || earlierTS(ended, p.lastTS)) {
		ended = p.lastTS
	}
	if started == "" {
		return nil
	}
	if ended == "" {
		ended = started
	}
	if earlierTS(ended, started) {
		ended = started
	}
	turns := p.turns
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: redact.Cap(p.provider, 200),
			ModelSlug:     redact.Cap(p.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         p.sessionID(),
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           p.actions,
		PromptSecrets:     p.prompts.Hits(),
	}
	if p.parentID != "" && p.parentID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.parentID)
	}
	if p.subAgentID != "" && p.subAgentID != p.extID {
		sess.SubAgentID = redact.Cap(p.subAgentID, 200)
	}
	return &sess
}

func auggieToolClass(name string) string {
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
	switch l {
	case "launch-process", "launch_process", "bash", "shell", "execute", "exec", "run",
		"terminal", "run_command", "run_terminal_cmd", "execute_command", "cmd":
		return "Bash"
	case "view", "read", "view_file", "read_file", "cat", "open_file":
		return "Read"
	case "str-replace-editor", "str_replace_editor", "str_replace", "str_replace_based_edit_tool", "edit", "edit_file", "multi_edit", "replace":
		return "Edit"
	case "apply_patch", "applypatch", "patch":
		return "Edit"
	case "save-file", "save_file", "create-file", "create_file", "write", "write_file", "create":
		return "Write"
	case "remove-files", "remove_files", "delete":
		return "Write"
	case "codebase-retrieval", "codebase_retrieval", "grep", "search", "search_files", "codebase_search":
		return "Grep"
	case "list_dir", "list_directory", "list_files", "glob", "find", "ls":
		return "Glob"
	case "web_fetch", "webfetch", "fetch", "fetch_url", "fetchurl", "web_search", "search_web", "read_url_content", "browser_navigate":
		return "FetchURL"
	case "task", "agent", "subagent", "delegate":
		return "Task"
	case "askuser", "ask_user", "ask_question", "questionnaire":
		return "AskUser"
	}
	switch {
	case strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case strings.Contains(l, "fetch") || strings.Contains(l, "http"):
		return "FetchURL"
	case strings.Contains(l, "grep") || strings.Contains(l, "search"):
		return "Grep"
	case strings.Contains(l, "list") || strings.Contains(l, "glob") || strings.Contains(l, "find"):
		return "Glob"
	case strings.Contains(l, "write") || strings.Contains(l, "save") || strings.Contains(l, "create_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch"):
		return "Edit"
	case strings.Contains(l, "read") || strings.Contains(l, "view") || strings.Contains(l, "cat"):
		return "Read"
	default:
		return name
	}
}

// auggieInput retains a safe generic wrapper for legacy callers.
func auggieInput(rawJSON, rawInput any) string {
	return auggieLegacyInput("", rawJSON, rawInput)
}

func auggieLegacyInput(toolName string, rawJSON, rawInput any) string {
	source := rawInput
	if rawJSON != nil {
		switch v := rawJSON.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				source = rawJSON
			}
		default:
			source = rawJSON
		}
	}
	args, raw := auggieArgsValue(source)
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(auggieToolClass(toolName))
	if len(args) == 0 {
		if raw == "" {
			return ""
		}
		if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
			return ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			return ""
		}
		if auggieRawScalarAllowed(lower, kind) {
			return raw
		}
		return ""
	}
	return auggieExtractArgs(args, toolName, 0)
}

func auggieArgsValue(v any) (map[string]any, string) {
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

func auggieRawScalarAllowed(lower, kind string) bool {
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		return false
	}
	switch kind {
	case "bash", "read", "write", "edit", "grep", "glob", "fetchurl", "task", "askuser":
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

func auggieNormalizeArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[auggieNormalizeKey(k)] = v
	}
	return out
}

func auggieNormalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func auggieExtractArgs(args map[string]any, toolName string, depth int) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(auggieToolClass(toolName))
	norm := auggieNormalizeArgs(args)
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		if lower == "mcp_tool" || lower == "mcp" || lower == "mcp_tool_use" || lower == "mcp_tool_call" {
			if tc := sources.Sub(args, "tool_call"); tc != nil {
				if nested, _ := auggieArgsValue(tc["arguments"]); len(nested) > 0 {
					if v := auggieMCPSafeInput(nested); v != "" {
						return v
					}
				}
				if v := auggieMCPSafeInput(tc); v != "" {
					return v
				}
			}
		}
		if v := auggieMCPSafeInput(args); v != "" {
			return v
		}
	}
	isPatch := lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch")
	if isPatch {
		if v := auggiePatchPath(norm); v != "" {
			return v
		}
	}
	switch {
	case kind == "bash" || strings.Contains(lower, "command") || strings.Contains(lower, "terminal") || strings.Contains(lower, "shell"):
		if v := auggieCommandInput(norm); v != "" {
			return v
		}
	case kind == "fetchurl" || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "web"):
		if v := auggieFirstScalar(norm, "url", "uri", "endpoint", "link", "targeturl"); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "query", "queries", "q", "searchquery", "searchterm", "description"); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir"); v != "" {
			return v
		}
	case kind == "grep" || strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "query"):
		if v := auggieFirstScalar(norm, "query", "queries", "pattern", "patterns", "regex", "regexpattern", "searchquery", "searchterm", "glob", "include", "filepattern", "description", "informationrequest"); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "searchpath", "searchdirectory", "targetdirectory"); v != "" {
			return v
		}
	case kind == "glob" || strings.Contains(lower, "list") || strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls":
		if strings.Contains(lower, "glob") || strings.Contains(lower, "find") {
			if v := auggieFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
				return v
			}
		}
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "targetdirectory", "directorypath", "searchpath", "searchdirectory", "absolutepath"); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
			return v
		}
	case kind == "read":
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "file_path", "filePath", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file", "resourceuri", "uri", "url"); v != "" {
			return v
		}
	case kind == "write" || strings.Contains(lower, "write") || strings.Contains(lower, "save") || strings.Contains(lower, "create_file"):
		if v := auggiePatchPath(norm); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "edit" || strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		if v := auggiePatchPath(norm); v != "" {
			return v
		}
		if v := auggieFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "task" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if v := auggieFirstScalar(norm, "description", "name", "title", "agenttype", "agent_type", "subagenttype", "subagent_type"); v != "" {
			return v
		}
	case kind == "askuser" || strings.Contains(lower, "askuser") || strings.Contains(lower, "ask_user") || strings.Contains(lower, "questionnaire"):
		if v := auggieFirstScalar(norm, "questionnaire", "question", "questions", "title", "name"); v != "" {
			return v
		}
	}
	if strings.Contains(lower, "skill") {
		if v := auggieFirstScalar(norm, "skill", "skillname", "name", "title"); v != "" {
			return v
		}
	}
	if v := auggieFirstScalar(norm,
		"command", "cmd", "path", "paths", "filepath", "targetfile", "absolutepath", "absolutepathuri",
		"directory", "dir", "cwd", "workdir", "workingdirectory", "url", "uri", "endpoint",
		"query", "pattern", "regex", "glob", "include", "description", "name", "title", "id", "target",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "skill", "mode",
		"operation", "agenttype", "subagenttype", "question", "questionnaire"); v != "" {
		return v
	}
	if depth < 2 {
		for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input"} {
			if raw, ok := norm[container]; ok && raw != nil {
				if nested, _ := auggieArgsValue(raw); len(nested) > 0 {
					if v := auggieExtractArgs(nested, toolName, depth+1); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func auggieFirstScalar(norm map[string]any, keys ...string) string {
	for _, key := range keys {
		k := auggieNormalizeKey(key)
		if v, ok := norm[k]; ok && v != nil {
			if s := auggieScalarValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func auggieScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return auggieUnwrapArgString(x)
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
			if s := auggieScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func auggieUnwrapArgString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var decoded string
		if err := json.Unmarshal([]byte(s), &decoded); err == nil {
			return strings.TrimSpace(decoded)
		}
	}
	return s
}

func auggieCommandInput(norm map[string]any) string {
	var extra []any
	for _, key := range []string{"args", "argv", "commandlineargs", "commandargs"} {
		if arr, ok := norm[key].([]any); ok && len(arr) > 0 {
			extra = arr
			break
		}
	}
	for _, key := range []string{"commandline", "command", "cmd", "shellcommand", "script", "commandtext"} {
		if v, ok := norm[key]; ok && v != nil {
			base := auggieCommandValue(v)
			if base == "" {
				continue
			}
			if len(extra) > 0 {
				tokens := []string{base}
				okAll := true
				for _, item := range extra {
					s := auggieScalarValue(item)
					if s == "" {
						okAll = false
						break
					}
					tokens = append(tokens, s)
				}
				if okAll {
					if reduced := auggieReduceShellInvocation(tokens); reduced != "" {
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

func auggieCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		raw := auggieUnwrapArgString(c)
		if strings.HasPrefix(raw, "[") {
			var arr []any
			if json.Unmarshal([]byte(raw), &arr) == nil {
				if s := auggieCommandValue(arr); s != "" {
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
				parts = append(parts, auggieUnwrapArgString(item))
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); strings.TrimSpace(s) != "" {
					parts = append(parts, auggieUnwrapArgString(s))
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
		if reduced := auggieReduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func auggieReduceShellInvocation(parts []string) string {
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

func auggiePatchPath(norm map[string]any) string {
	if v := auggieFirstScalar(norm, "path", "filepath", "filepath", "targetfile", "absolutepath", "filename", "file"); v != "" {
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

func auggieMCPSafeInput(args map[string]any) string {
	norm := auggieNormalizeArgs(args)
	safeKeys := []string{
		"query", "queries", "searchterm", "searchquery", "pattern", "patterns", "regex", "glob",
		"path", "paths", "filepath", "files", "url", "uri", "endpoint", "description", "name",
		"title", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "dir", "mode",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "operation",
		"skill", "question", "questionnaire",
	}
	if v := auggieFirstScalar(norm, safeKeys...); v != "" {
		return v
	}
	for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
		if raw, ok := norm[container]; ok && raw != nil {
			if nested, _ := auggieArgsValue(raw); len(nested) > 0 {
				if v := auggieFirstScalar(auggieNormalizeArgs(nested), safeKeys...); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func auggiePromptTexts(content any) []string {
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

func promptEligible(maps ...map[string]any) bool {
	var expanded []map[string]any
	for _, m := range maps {
		if m == nil {
			continue
		}
		expanded = append(expanded, m)
		for _, key := range []string{"metadata", "user_input", "userInput", "message", "content"} {
			if sub := sources.Sub(m, key); sub != nil {
				expanded = append(expanded, sub)
			}
		}
	}
	for _, m := range expanded {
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
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "assistant", "model":
				return false
			}
		}
	}
	return true
}

func stripAuggieReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range auggieReminderBlocks {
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

func validPromptText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasPrefix(trimmed, "<") || isSystemText(trimmed) {
		return false
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			return false
		}
	}
	return true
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

// ── legacy outcome inspection ───────────────────────────────────────

type legacyOutcome struct {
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

func inspectLegacyOutcome(details map[string]any, meta callMeta, resultTS string) (*int, *int64, string) {
	var out legacyOutcome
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
	applyMap(details)
	for _, key := range []string{"metadata", "result", "output", "action_result", "actionResult", "toolResult", "tool_result", "toolUseResult"} {
		if sub := sources.Sub(details, key); sub != nil {
			applyMap(sub)
		}
	}
	text := collectLegacyText(details)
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
	} else if meta.kind == "bash" {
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

func (o *legacyOutcome) applyStatusString(s string) {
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

func collectLegacyText(rec map[string]any) string {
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

func earlierTS(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	at, aerr := time.Parse(time.RFC3339Nano, a)
	bt, berr := time.Parse(time.RFC3339Nano, b)
	if aerr == nil && berr == nil {
		return at.Before(bt)
	}
	return a < b
}

func fmtTurnID(n int) string {
	return "turn_" + strconv.Itoa(n)
}

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if n, ok := nonNegInt(v); ok {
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
	return signedInt(v)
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

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimSuffix(raw, ".jsonl")
	raw = strings.TrimSuffix(raw, ".json")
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
