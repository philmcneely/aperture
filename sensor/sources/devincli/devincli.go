// Package devincli reads Devin CLI session stores:
//
//   - cli/sessions.db SQLite (sessions + message_nodes forest, optional
//     subagent_heads table and tool_call_state sidecars), read through
//     WAL-safe bounded snapshots; and
//   - cli/sessions/<session-id>/{meta.json,log.jsonl} file-backed stores
//     (DEVIN_SESSION_STORE=files) with node/tool_call_state/subagent_head
//     records.
//
// Sessions live under the Devin data root (~/.local/share/devin on Linux and
// macOS, legacy ~/Library/Application Support/devin on macOS,
// %APPDATA%/devin on Windows; DEVIN_DATA_DIR or DEVIN_SESSIONS_DIR override,
// with the CLI appending cli/ under the configured root). Each conversation's active
// chain is walked from main_chain_id (or all nodes when absent); subagent
// heads become child sessions with parent/subagent lineage. chat_message rows
// carry user/assistant/tool/system messages, assistant tool_calls, and
// metadata metrics token counts. Prompt-secret scanning is limited to
// human-authored user messages on the main chain (is_user_input != false);
// subagent prompts, system messages, thinking, and tool output are excluded.
package devincli

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "devin-cli"

const (
	maxSessionsPerDB = 2000
	maxNodesPerSess  = 5000
	maxFileSessions  = 2000
	maxMetaBytes     = 4 * 1024 * 1024
	maxLogBytes      = 64 * 1024 * 1024
	maxActions       = 5000
	maxTurns         = 2000
	maxDurationMS    = 31_536_000_000
	maxResultText    = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	devinReminderBlocks = []string{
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
	for _, root := range paths.ResolveAll("devin.cli") {
		if realDevinDir(root) {
			return true
		}
	}
	return false
}

func realDevinDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	for _, cliDir := range paths.ResolveAll("devin.cli") {
		info, err := os.Lstat(cliDir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "devin cli directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			opts.Diagnostics.AddCount("unsafe-devincli-artifact", 1, "symlinked or non-regular devin cli directory refused")
			continue
		}
		scanSQLiteStore(filepath.Join(cliDir, "sessions.db"), opts, seen, &out)
		scanFileStore(filepath.Join(cliDir, "sessions"), opts, seen, &out)
	}
	return out, nil
}

// ── shared chain model ──────────────────────────────────────────────

type chainNode struct {
	id       int64
	parentID int64
	hasParen bool
	ts       string
	msg      map[string]any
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

type pendingDevinResult struct {
	msg     map[string]any
	meta    map[string]any
	eventTS string
	turnID  string
}

type sessionInfo struct {
	id          string
	model       string
	provider    string
	createdTS   string
	updatedTS   string
	fileTS      string
	parentID    string
	mainHead    int64
	hasMainHead bool
	subagentIDs []subagentHead
}

type subagentHead struct {
	agentID string
	headID  int64
}

type chainBuilder struct {
	attr           contract.Attribution
	diag           *sources.Diagnostics
	extID          string
	sessionID      string
	sourcePath     string
	parentExternal string
	subAgentID     string
	scanPrompts    bool
	defaultModel   string
	defaultProv    string
	fallbackStart  string
	fallbackEnd    string

	firstTS     string
	lastTS      string
	modelSlug   string
	provider    string
	turns       []contract.Turn
	actions     []contract.ActionEvent
	prompts     *sources.PromptScanner
	calls       map[string]callMeta
	pendingRes  map[string]pendingDevinResult
	seenCalls   map[string]bool
	seenRes     map[string]bool
	seenMsgs    map[string]bool
	seenReqs    map[string]bool
	seq         int
	callSeq     int
	actionLimit bool
	limitReport bool
	sawMsg      bool
}

func buildChainSession(info sessionInfo, chain []chainNode, parentExternal, subAgentID string, scanPrompts bool, sourcePath string, opts sources.ScanOpts) *contract.Session {
	if len(chain) == 0 {
		return nil
	}
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	extID := info.id
	if subAgentID != "" {
		extID = info.id + ":" + subAgentID
	}
	b := &chainBuilder{
		attr:           opts.Attribution,
		diag:           diag,
		extID:          extID,
		sessionID:      sources.SessionID(slug, extID),
		sourcePath:     sourcePath,
		parentExternal: parentExternal,
		subAgentID:     subAgentID,
		scanPrompts:    scanPrompts,
		defaultModel:   info.model,
		defaultProv:    info.provider,
		fallbackStart:  firstNonEmpty(info.createdTS, info.fileTS),
		fallbackEnd:    firstNonEmpty(info.updatedTS, info.fileTS),
		modelSlug:      info.model,
		provider:       info.provider,
		prompts:        sources.NewPromptScanner(),
		calls:          map[string]callMeta{},
		pendingRes:     map[string]pendingDevinResult{},
		seenCalls:      map[string]bool{},
		seenRes:        map[string]bool{},
		seenMsgs:       map[string]bool{},
		seenReqs:       map[string]bool{},
	}
	for _, node := range chain {
		b.consume(node)
	}
	if !b.sawMsg && len(b.turns) == 0 && len(b.actions) == 0 && len(b.prompts.Hits()) == 0 {
		return nil
	}
	var started, ended string
	if subAgentID != "" {
		started = minTimestamp(b.firstTS, b.lastTS)
		if started == "" {
			started = firstNonEmpty(info.createdTS, info.updatedTS, info.fileTS)
		}
		ended = maxTimestamp(b.lastTS, b.firstTS)
		if ended == "" {
			ended = firstNonEmpty(info.updatedTS, info.createdTS, info.fileTS, started)
		}
	} else {
		started = minTimestamp(info.createdTS, b.firstTS, b.lastTS)
		if started == "" {
			started = firstNonEmpty(info.updatedTS, info.fileTS)
		}
		ended = maxTimestamp(info.updatedTS, b.lastTS, b.firstTS, started)
		if ended == "" {
			ended = firstNonEmpty(info.fileTS, started)
		}
	}
	if started == "" {
		return nil
	}
	if ended == "" {
		ended = started
	}
	if timestampEarlier(ended, started) {
		ended = started
	}
	turns := b.turns
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: redact.Cap(b.provider, 200),
			ModelSlug:     redact.Cap(b.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           b.actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	parent := firstNonEmpty(parentExternal, info.parentID)
	if parent != "" && parent != extID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return &sess
}

func (b *chainBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *chainBuilder) reportLimit(message string) {
	if b.limitReport {
		return
	}
	b.limitReport = true
	b.diag.AddCount("parse-limit-reached", 1, message)
}

func (b *chainBuilder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.diag.AddCount("parse-limit-reached", 1, "additional devin actions skipped")
}

func (b *chainBuilder) consume(node chainNode) {
	msg := node.msg
	if msg == nil {
		return
	}
	meta := sources.Sub(msg, "metadata")
	if meta == nil {
		meta = sources.Sub(msg, "meta")
	}
	ts := node.ts
	if ts == "" && meta != nil {
		ts = tsFromAny(meta["created_at"])
	}
	if ts != "" {
		if b.firstTS == "" || timestampEarlier(ts, b.firstTS) {
			b.firstTS = ts
		}
		if b.lastTS == "" || timestampEarlier(b.lastTS, ts) {
			b.lastTS = ts
		}
	}
	eventTS := firstNonEmpty(ts, b.lastTS, b.firstTS, b.fallbackStart, b.fallbackEnd)
	key := strings.TrimSpace(sources.Str(msg, "message_id"))
	if key == "" {
		key = fmt.Sprintf("node_%d", node.id)
	}
	if b.seenMsgs[key] {
		return
	}
	b.seenMsgs[key] = true
	b.sawMsg = true
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	switch role {
	case "user":
		if !b.scanPrompts {
			return
		}
		if meta != nil {
			if v, ok := meta["is_user_input"]; ok && v != nil && !truthyValue(v) {
				return
			}
		}
		if !promptEligible(msg, meta) {
			return
		}
		for _, part := range devinPromptTexts(msg["content"]) {
			cleaned := stripDevinReminders(part)
			if validPromptText(cleaned) {
				b.prompts.ScanText(cleaned)
			}
		}
	case "assistant":
		requestID := ""
		if meta != nil {
			requestID = strings.TrimSpace(sources.Str(meta, "request_id"))
		}
		if requestID != "" {
			if b.seenReqs[requestID] {
				return
			}
			b.seenReqs[requestID] = true
		}
		provider := ""
		model := ""
		if meta != nil {
			provider = firstNonEmpty(
				strings.TrimSpace(sources.Str(meta, "generation_provider")),
				strings.TrimSpace(sources.Str(meta, "provider")),
			)
			model = firstNonEmpty(
				strings.TrimSpace(sources.Str(meta, "generation_model")),
				strings.TrimSpace(sources.Str(meta, "model")),
			)
		}
		if provider == "" {
			provider = b.provider
		}
		if model == "" {
			model = b.modelSlug
		}
		if provider != "" {
			b.provider = provider
		}
		if model != "" {
			b.modelSlug = model
		}
		if meta != nil {
			if metrics := sources.Sub(meta, "metrics"); metrics != nil {
				hasUsage := false
				for _, k := range []string{"input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens"} {
					if _, ok := metrics[k]; ok {
						hasUsage = true
						break
					}
				}
				if hasUsage {
					inputs := nonNeg(numField(metrics, "input_tokens", "inputTokens"))
					outputs := nonNeg(numField(metrics, "output_tokens", "outputTokens"))
					cacheRead := nonNeg(numField(metrics, "cache_read_tokens", "cacheReadTokens"))
					cacheWrite := nonNeg(numField(metrics, "cache_creation_tokens", "cacheCreationTokens"))
					turnID := firstNonEmpty(requestID, key, fmt.Sprintf("node_%d", node.id))
					if len(b.turns) >= maxTurns {
						b.reportLimit("additional devin turns skipped")
						last := &b.turns[len(b.turns)-1]
						last.InputTokens += inputs
						last.OutputTokens += outputs
						last.CacheReadTokens += cacheRead
						last.CacheWriteTokens += cacheWrite
					} else {
						b.turns = append(b.turns, contract.Turn{
							TurnID:           redact.Cap(redact.Text(turnID), 200),
							TS:               eventTS,
							ModelProvider:    redact.Cap(provider, 200),
							ModelSlug:        redact.Cap(model, 200),
							InputTokens:      inputs,
							OutputTokens:     outputs,
							CacheReadTokens:  cacheRead,
							CacheWriteTokens: cacheWrite,
						})
					}
				}
			}
		}
		tcs, _ := msg["tool_calls"].([]any)
		for _, item := range tcs {
			tc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(sources.Str(tc, "name"))
			callID := firstNonEmpty(
				strings.TrimSpace(sources.Str(tc, "id")),
				strings.TrimSpace(sources.Str(tc, "tool_call_id")),
				strings.TrimSpace(sources.Str(tc, "toolCallId")),
				strings.TrimSpace(sources.Str(tc, "command_id")),
				strings.TrimSpace(sources.Str(tc, "commandId")),
			)
			args := tc["arguments"]
			if args == nil {
				args = tc["input"]
			}
			if fn := sources.Sub(tc, "function"); fn != nil {
				if name == "" {
					name = strings.TrimSpace(sources.Str(fn, "name"))
				}
				if args == nil {
					args = fn["arguments"]
				}
			}
			if name == "" {
				continue
			}
			b.addCall(name, callID, inputValue(name, args), eventTS, key)
		}
	case "tool":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(msg, "tool_call_id")),
			strings.TrimSpace(sources.Str(msg, "toolCallId")),
			strings.TrimSpace(sources.Str(msg, "call_id")),
			strings.TrimSpace(sources.Str(msg, "callId")),
			strings.TrimSpace(sources.Str(msg, "command_id")),
			strings.TrimSpace(sources.Str(msg, "commandId")),
		)
		if callID == "" && meta != nil {
			callID = firstNonEmpty(
				strings.TrimSpace(sources.Str(meta, "tool_call_id")),
				strings.TrimSpace(sources.Str(meta, "toolCallId")),
			)
		}
		if callID == "" {
			b.diag.AddCount("malformed-tool-result", 1, "devin tool message missing call id")
			return
		}
		b.addResult(callID, msg, meta, eventTS, key)
	}
}

func (b *chainBuilder) addCall(name, callID, input, eventTS, turnID string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for {
			b.callSeq++
			candidate := fmt.Sprintf("devin:call:%d", b.callSeq)
			if !b.seenCalls[strings.ToLower(candidate)] {
				callID = candidate
				break
			}
		}
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	kind, class, redacted, signals := sources.Classify(toolClass(name), input)
	started, err := time.Parse(time.RFC3339Nano, eventTS)
	meta := callMeta{
		callID: callID, name: name, kind: kind, class: class, turnID: turnID,
		startedAt: started, hasStart: err == nil,
	}
	b.calls[key] = meta
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "chain", b.seq),
		SessionID:   b.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         b.seq,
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
		SourceRef:   b.sourceRef(),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(redacted)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = devinTargetPath(redacted)
	}
	b.actions = append(b.actions, a)
	b.seq++
	if pending, ok := b.pendingRes[key]; ok {
		delete(b.pendingRes, key)
		b.emitResult(meta, key, pending)
	}
}

func devinTargetPath(input string) string {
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

func (b *chainBuilder) addResult(callID string, msg, meta map[string]any, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenRes[key] {
		return
	}
	if _, exists := b.pendingRes[key]; exists {
		return
	}
	metaCall, ok := b.calls[key]
	if !ok {
		b.pendingRes[key] = pendingDevinResult{msg: msg, meta: meta, eventTS: eventTS, turnID: turnID}
		return
	}
	b.emitResult(metaCall, key, pendingDevinResult{msg: msg, meta: meta, eventTS: eventTS, turnID: turnID})
}

func (b *chainBuilder) emitResult(meta callMeta, key string, rr pendingDevinResult) {
	if b.seenRes[key] {
		return
	}
	b.seenRes[key] = true
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	exit, duration, decision := inspectDevinOutcome(rr.msg, rr.meta, meta, rr.eventTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	resultTurn := firstNonEmpty(meta.turnID, rr.turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "chain", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(resultTurn), 200),
		Seq:        b.seq,
		TS:         rr.eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   decision,
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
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

// ── SQLite sessions.db ──────────────────────────────────────────────

func scanSQLiteStore(dbPath string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("sqlite-open-failed", 1, "devin sessions.db could not be inspected")
		}
		return
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		opts.Diagnostics.AddCount("unsafe-devincli-artifact", 1, "symlinked or non-regular devin sessions.db refused")
		return
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		side, err := os.Lstat(dbPath + suffix)
		if err == nil {
			if !side.Mode().IsRegular() || side.Mode()&os.ModeSymlink != 0 {
				opts.Diagnostics.AddCount("unsafe-devincli-artifact", 1, "symlinked or non-regular devin sqlite sidecar refused")
				return
			}
		} else if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("sqlite-open-failed", 1, "devin sqlite sidecar could not be inspected")
			return
		}
	}
	dbFileTS := ""
	if ms := info.ModTime().UnixMilli(); ms > 0 {
		dbFileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "devin sessions.db could not be opened")
		return
	}
	defer cleanup()
	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions table unavailable")
		return
	}
	nodeCols, err := tableColumns(db, "message_nodes")
	if err != nil || len(nodeCols) == 0 {
		nodeCols = nil
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin message_nodes table unavailable")
	}
	subCols := map[string]bool{}
	if cols, err := tableColumns(db, "subagent_heads"); err == nil {
		subCols = cols
	}

	query := buildSessionsQuery(sessionCols)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions query failed")
		return
	}
	defer rows.Close()
	malformedSessions, malformedNodes := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-row", malformedSessions, "devin session rows skipped")
		opts.Diagnostics.AddCount("malformed-chat-message", malformedNodes, "devin chat message nodes skipped")
	}()
	sessionRows := 0
	for rows.Next() {
		if sessionRows >= maxSessionsPerDB {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional devin sessions skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional devin sessions skipped")
			break
		}
		sessionRows++
		var id, cwd, model, title, metadataRaw string
		var createdRaw, updatedRaw, mainHeadRaw any
		if err := rows.Scan(&id, &cwd, &model, &createdRaw, &updatedRaw, &title, &mainHeadRaw, &metadataRaw); err != nil {
			malformedSessions++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformedSessions++
			continue
		}
		if seen[id] {
			continue
		}
		createdTS := sqlTime(createdRaw)
		updatedTS := sqlTime(updatedRaw)
		if updatedTS != "" && opts.SinceMillis > 0 {
			if t, err := time.Parse(time.RFC3339Nano, updatedTS); err == nil && t.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		_ = cwd
		_ = title
		info := sessionInfo{
			id:        id,
			model:     strings.TrimSpace(model),
			createdTS: createdTS,
			updatedTS: updatedTS,
			fileTS:    dbFileTS,
		}
		if head, ok := intFromAny(mainHeadRaw); ok && head > 0 {
			info.mainHead = head
			info.hasMainHead = true
		}
		if metadataRaw != "" {
			var rm map[string]any
			if json.Unmarshal([]byte(metadataRaw), &rm) == nil && rm != nil {
				for _, key := range []string{"parent_session_id", "parent_session", "parentSessionId", "parentSession"} {
					if parent := strings.TrimSpace(sources.Str(rm, key)); parent != "" {
						info.parentID = parentExternalID(parent)
						break
					}
				}
				if prov := firstNonEmpty(
					strings.TrimSpace(sources.Str(rm, "provider")),
					strings.TrimSpace(sources.Str(rm, "generation_provider")),
				); prov != "" && info.provider == "" {
					info.provider = prov
				}
			}
		}
		if len(subCols) > 0 && subCols["session_id"] && subCols["agent_id"] && subCols["chain_node_id"] {
			info.subagentIDs = loadSubagentHeads(db, id, subCols)
		}
		nodes := []chainNode{}
		if len(nodeCols) > 0 {
			nodes, malformedNodes = loadSQLiteNodes(db, id, nodeCols, malformedNodes, opts.Diagnostics)
		}
		if len(nodes) == 0 {
			continue
		}
		chain := activeChain(nodes, info.mainHead, info.hasMainHead)
		mainSess := buildChainSession(info, chain, "", "", true, dbPath, opts)
		if mainSess == nil || beforeSince(mainSess, opts.SinceMillis) || seen[mainSess.ExternalSessionID] {
			continue
		}
		seen[mainSess.ExternalSessionID] = true
		*out = append(*out, *mainSess)
		visited := map[int64]bool{}
		for _, n := range chain {
			visited[n.id] = true
		}
		for _, sub := range info.subagentIDs {
			if sub.agentID == "" || sub.headID <= 0 {
				continue
			}
			raw := activeChain(nodes, sub.headID, true)
			childChain := make([]chainNode, 0, len(raw))
			for _, n := range raw {
				if visited[n.id] {
					continue
				}
				childChain = append(childChain, n)
			}
			if len(childChain) == 0 {
				continue
			}
			for _, n := range childChain {
				visited[n.id] = true
			}
			child := buildChainSession(info, childChain, id, sub.agentID, false, dbPath, opts)
			if child == nil || beforeSince(child, opts.SinceMillis) || seen[child.ExternalSessionID] {
				continue
			}
			seen[child.ExternalSessionID] = true
			*out = append(*out, *child)
		}
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions scan ended early")
	}
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func pickCol(cols map[string]bool, names ...string) string {
	for _, n := range names {
		if cols[n] {
			return n
		}
	}
	return ""
}

func textExpr(cols map[string]bool, names ...string) string {
	if c := pickCol(cols, names...); c != "" {
		return "COALESCE(" + c + ",'')"
	}
	return "''"
}

func nullExpr(cols map[string]bool, names ...string) string {
	if c := pickCol(cols, names...); c != "" {
		return c
	}
	return "NULL"
}

func buildSessionsQuery(cols map[string]bool) string {
	orderCol := nullExpr(cols, "created_at", "last_activity_at")
	if orderCol == "NULL" {
		orderCol = "rowid"
	}
	return fmt.Sprintf(
		`SELECT CAST(id AS TEXT), %s, %s, %s, %s, %s, %s, %s FROM sessions ORDER BY %s ASC LIMIT %d`,
		textExpr(cols, "working_directory"),
		textExpr(cols, "model"),
		nullExpr(cols, "created_at"),
		nullExpr(cols, "last_activity_at"),
		textExpr(cols, "title"),
		nullExpr(cols, "main_chain_id"),
		textExpr(cols, "metadata"),
		orderCol,
		maxSessionsPerDB+1,
	)
}

func loadSQLiteNodes(db *sql.DB, sessionID string, cols map[string]bool, malformed int, diag *sources.Diagnostics) ([]chainNode, int) {
	if !cols["session_id"] || !cols["chat_message"] {
		return nil, malformed
	}
	nodeExpr := "rowid"
	orderExpr := "rowid ASC"
	if cols["node_id"] {
		nodeExpr = "node_id"
		orderExpr = "node_id ASC"
	} else if cols["row_id"] {
		nodeExpr = "row_id"
		orderExpr = "row_id ASC"
	}
	parentExpr := "NULL"
	if cols["parent_node_id"] {
		parentExpr = "parent_node_id"
	}
	tsExpr := "NULL"
	if cols["created_at"] {
		tsExpr = "created_at"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, COALESCE(chat_message,''), %s FROM message_nodes WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		nodeExpr, parentExpr, tsExpr, orderExpr, maxNodesPerSess+1,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		return nil, malformed
	}
	defer rows.Close()
	var out []chainNode
	limitReported := false
	for rows.Next() {
		if len(out) >= maxNodesPerSess {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional devin chat messages skipped")
			}
			break
		}
		var idRaw, parentRaw, chatRaw, tsRaw any
		if err := rows.Scan(&idRaw, &parentRaw, &chatRaw, &tsRaw); err != nil {
			malformed++
			continue
		}
		id, ok := intFromAny(idRaw)
		if !ok {
			malformed++
			continue
		}
		msg, ok := parseChatMessage(chatRaw)
		if !ok {
			malformed++
			continue
		}
		parent, hasParent := intFromAny(parentRaw)
		out = append(out, chainNode{
			id: id, parentID: parent, hasParen: hasParent,
			ts: sqlTime(tsRaw), msg: msg,
		})
	}
	return out, malformed
}

func loadSubagentHeads(db *sql.DB, sessionID string, cols map[string]bool) []subagentHead {
	orderExpr := "rowid ASC"
	if cols["updated_at"] {
		orderExpr = "updated_at ASC"
	}
	rows, err := db.Query(
		fmt.Sprintf(`SELECT CAST(agent_id AS TEXT), chain_node_id FROM subagent_heads WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT 200`, orderExpr),
		sessionID,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []subagentHead
	for rows.Next() {
		var agentID string
		var headRaw any
		if err := rows.Scan(&agentID, &headRaw); err != nil {
			continue
		}
		head, ok := intFromAny(headRaw)
		if !ok || strings.TrimSpace(agentID) == "" {
			continue
		}
		out = append(out, subagentHead{agentID: strings.TrimSpace(agentID), headID: head})
	}
	return out
}

// ── file-backed sessions/<id>/{meta.json,log.jsonl} ─────────────────

func scanFileStore(root string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "devin file-store root could not be inspected")
		}
		return
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		opts.Diagnostics.AddCount("unsafe-devincli-artifact", 1, "symlinked or non-regular devin file-store root refused")
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-file", 1, "devin file-store root could not be read")
		return
	}
	count := 0
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-devincli-artifact", 1, "symlinked devin file-store session entry refused")
			continue
		}
		if !entry.IsDir() {
			continue
		}
		if count >= maxFileSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional devin file-store sessions skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional devin file-store sessions skipped")
			break
		}
		count++
		dir := filepath.Join(root, entry.Name())
		metaPath := filepath.Join(dir, "meta.json")
		logPath := filepath.Join(dir, "log.jsonl")
		metaInfo, metaOK := probeDevinRegularFile(metaPath, opts.Diagnostics, "devin session meta.json")
		if !metaOK {
			continue
		}
		logInfo, logOK := probeDevinRegularFile(logPath, opts.Diagnostics, "devin session log.jsonl")
		if !logOK {
			continue
		}
		if metaInfo.Size() > maxMetaBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "devin session meta.json exceeds size limit")
			opts.Diagnostics.AddCount("malformed-session-meta", 1, "devin session meta.json could not be read")
			continue
		}
		if logInfo.Size() > maxLogBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "devin session log exceeds size limit")
			continue
		}
		metaData, err := sources.ReadFileBounded(metaPath, maxMetaBytes)
		if err != nil {
			opts.Diagnostics.AddCount("malformed-session-meta", 1, "devin session meta.json could not be read")
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(metaData, &raw); err != nil || raw == nil {
			opts.Diagnostics.AddCount("malformed-session-meta", 1, "devin session meta.json is malformed")
			continue
		}
		id := strings.TrimSpace(sources.Str(raw, "id"))
		if id == "" {
			id = strings.TrimSpace(entry.Name())
		}
		if id == "" || seen[id] {
			continue
		}
		fileTS := ""
		if ms := logInfo.ModTime().UnixMilli(); ms > 0 {
			fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
		} else if ms := metaInfo.ModTime().UnixMilli(); ms > 0 {
			fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
		}
		info := sessionInfo{
			id:        id,
			model:     strings.TrimSpace(sources.Str(raw, "model")),
			provider:  strings.TrimSpace(sources.Str(raw, "provider")),
			createdTS: tsFromAny(raw["created_at"]),
			updatedTS: tsFromAny(raw["last_activity_at"]),
			fileTS:    fileTS,
		}
		for _, key := range []string{"parent_session_id", "parent_session", "parentSessionId", "parentSession"} {
			if parent := strings.TrimSpace(sources.Str(raw, key)); parent != "" {
				info.parentID = parentExternalID(parent)
				break
			}
		}
		if head, ok := intFromAny(raw["main_chain_id"]); ok && head > 0 {
			info.mainHead = head
			info.hasMainHead = true
		}
		info.subagentIDs = metaSubagentHeads(raw)
		var nodes []chainNode
		var logSubagents []subagentHead
		malformed := 0
		nodeLimit := false
		_ = sources.EachLineWithDiagnostics(logPath, opts.Diagnostics, func(rec map[string]any) bool {
			kind := strings.ToLower(strings.TrimSpace(sources.Str(rec, "kind")))
			at := tsFromAny(rec["at"])
			switch kind {
			case "node":
				if len(nodes) >= maxNodesPerSess {
					if !nodeLimit {
						nodeLimit = true
						opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional devin log nodes skipped")
					}
					return false
				}
				node := sources.Sub(rec, "node")
				if node == nil {
					malformed++
					return true
				}
				nodeID, ok := intFromAny(node["id"])
				if !ok {
					malformed++
					return true
				}
				msg := sources.Sub(node, "message")
				if msg == nil {
					malformed++
					return true
				}
				parent, hasParent := intFromAny(node["parent_id"])
				ts := at
				if ts == "" {
					ts = tsFromAny(node["created_at"])
				}
				nodes = append(nodes, chainNode{id: nodeID, parentID: parent, hasParen: hasParent, ts: ts, msg: msg})
			case "subagent_head":
				agentID := strings.TrimSpace(sources.Str(rec, "agent_id"))
				head, ok := intFromAny(rec["chain_node_id"])
				if agentID != "" && ok {
					logSubagents = append(logSubagents, subagentHead{agentID: agentID, headID: head})
				}
			}
			return true
		})
		opts.Diagnostics.AddCount("malformed-chat-message", malformed, "devin log nodes skipped")
		if len(info.subagentIDs) == 0 {
			info.subagentIDs = logSubagents
		}
		if len(nodes) == 0 {
			continue
		}
		chain := activeChain(nodes, info.mainHead, info.hasMainHead)
		mainSess := buildChainSession(info, chain, "", "", true, logPath, opts)
		if mainSess == nil || beforeSince(mainSess, opts.SinceMillis) || seen[mainSess.ExternalSessionID] {
			continue
		}
		seen[mainSess.ExternalSessionID] = true
		*out = append(*out, *mainSess)
		visited := map[int64]bool{}
		for _, n := range chain {
			visited[n.id] = true
		}
		for _, sub := range info.subagentIDs {
			if sub.agentID == "" || sub.headID <= 0 {
				continue
			}
			raw := activeChain(nodes, sub.headID, true)
			childChain := make([]chainNode, 0, len(raw))
			for _, n := range raw {
				if visited[n.id] {
					continue
				}
				childChain = append(childChain, n)
			}
			if len(childChain) == 0 {
				continue
			}
			for _, n := range childChain {
				visited[n.id] = true
			}
			child := buildChainSession(info, childChain, id, sub.agentID, false, logPath, opts)
			if child == nil || beforeSince(child, opts.SinceMillis) || seen[child.ExternalSessionID] {
				continue
			}
			seen[child.ExternalSessionID] = true
			*out = append(*out, *child)
		}
	}
}

func probeDevinRegularFile(path string, diag *sources.Diagnostics, label string) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			if strings.Contains(label, "meta.json") {
				diag.AddCount("malformed-session-meta", 1, "devin session meta.json could not be inspected")
			} else {
				diag.AddCount("unreadable-file", 1, "devin session log.jsonl could not be inspected")
			}
		}
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-devincli-artifact", 1, "symlinked or non-regular "+label+" refused")
		return nil, false
	}
	return info, true
}

func metaSubagentHeads(raw map[string]any) []subagentHead {
	var out []subagentHead
	switch v := raw["subagent_heads"].(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, agentID := range keys {
			if head, ok := intFromAny(v[agentID]); ok {
				out = append(out, subagentHead{agentID: agentID, headID: head})
			} else if m, ok := v[agentID].(map[string]any); ok {
				if head, ok := intFromAny(firstPresent(m, "chain_node_id", "head")); ok {
					out = append(out, subagentHead{agentID: agentID, headID: head})
				}
			}
		}
	case []any:
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			agentID := strings.TrimSpace(sources.Str(m, "agent_id"))
			head, ok := intFromAny(firstPresent(m, "chain_node_id", "head"))
			if agentID != "" && ok {
				out = append(out, subagentHead{agentID: agentID, headID: head})
			}
		}
	}
	return out
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func parseChatMessage(raw any) (map[string]any, bool) {
	switch v := raw.(type) {
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) != nil || m == nil {
			return nil, false
		}
		return m, true
	case []byte:
		return parseChatMessage(string(v))
	case map[string]any:
		return v, true
	default:
		return nil, false
	}
}

// activeChain walks parent links from head (or all nodes sorted by id when no
// usable head exists), reversing into chronological root->head order.
func activeChain(nodes []chainNode, head int64, hasHead bool) []chainNode {
	if len(nodes) == 0 {
		return nil
	}
	byID := make(map[int64]chainNode, len(nodes))
	for _, n := range nodes {
		if _, exists := byID[n.id]; !exists {
			byID[n.id] = n
		}
	}
	if hasHead {
		if _, ok := byID[head]; ok {
			var chain []chainNode
			seen := map[int64]bool{}
			cursor := head
			for {
				if seen[cursor] {
					break
				}
				n, ok := byID[cursor]
				if !ok {
					break
				}
				seen[cursor] = true
				chain = append(chain, n)
				if !n.hasParen || n.parentID == 0 {
					break
				}
				cursor = n.parentID
			}
			for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
				chain[i], chain[j] = chain[j], chain[i]
			}
			return chain
		}
	}
	out := make([]chainNode, 0, len(nodes))
	seen := map[int64]bool{}
	for _, n := range nodes {
		if seen[n.id] {
			continue
		}
		seen[n.id] = true
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func toolClass(name string) string {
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
	case "terminal", "shell", "run_command", "execute_command", "run_terminal_cmd", "bash", "exec", "execute", "run", "cmd":
		return "Bash"
	case "read_file", "view_file", "read", "view", "cat", "open_file":
		return "Read"
	case "write_file", "create_file", "write", "save_file", "create":
		return "Write"
	case "edit_file", "str_replace", "str_replace_editor", "apply_patch", "applypatch", "patch", "edit", "multi_edit", "modify_file":
		return "Edit"
	case "list_dir", "list_files", "glob", "find", "ls":
		return "Glob"
	case "grep", "search", "search_files", "codebase_search", "semantic_search":
		return "Grep"
	case "web_fetch", "fetch_url", "fetch", "webfetch", "web_search", "search_web", "read_url_content", "browser_navigate":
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

// inputValue supports both the explicit tool-name form and the legacy
// single-argument form (generic safe extraction only).
func inputValue(args ...any) string {
	var toolName string
	var source any
	switch len(args) {
	case 0:
		return ""
	case 1:
		source = args[0]
	default:
		if s, ok := args[0].(string); ok {
			toolName = s
		}
		source = args[1]
	}
	m, raw := devinArgsValue(source)
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(toolClass(toolName))
	if len(m) == 0 {
		if raw == "" {
			return ""
		}
		if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
			return ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			return ""
		}
		if devinRawScalarAllowed(lower, kind) {
			return raw
		}
		return ""
	}
	return devinExtractArgs(m, toolName, 0)
}

func devinArgsValue(v any) (map[string]any, string) {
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

func devinRawScalarAllowed(lower, kind string) bool {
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

func devinNormalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func devinNormalizeArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[devinNormalizeKey(k)] = v
	}
	return out
}

func devinExtractArgs(args map[string]any, toolName string, depth int) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(toolClass(toolName))
	norm := devinNormalizeArgs(args)
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		if lower == "mcp_tool" || lower == "mcp" || lower == "mcp_tool_use" || lower == "mcp_tool_call" {
			if tc := sources.Sub(args, "tool_call"); tc != nil {
				if nested, _ := devinArgsValue(tc["arguments"]); len(nested) > 0 {
					if v := devinMCPSafeInput(nested); v != "" {
						return v
					}
				}
				if v := devinMCPSafeInput(tc); v != "" {
					return v
				}
			}
		}
		if v := devinMCPSafeInput(args); v != "" {
			return v
		}
	}
	isPatch := lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch")
	if isPatch {
		if v := devinPatchPath(norm); v != "" {
			return v
		}
	}
	switch {
	case kind == "bash" || strings.Contains(lower, "command") || strings.Contains(lower, "terminal") || strings.Contains(lower, "shell"):
		if v := devinCommandInput(norm); v != "" {
			return v
		}
	case kind == "fetchurl" || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "web"):
		if v := devinFirstScalar(norm, "url", "uri", "endpoint", "link", "targeturl"); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "query", "queries", "q", "searchterm", "searchquery", "description"); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir"); v != "" {
			return v
		}
	case kind == "grep" || strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "query"):
		if v := devinFirstScalar(norm, "query", "queries", "pattern", "patterns", "regex", "regexpattern", "searchterm", "searchquery", "glob", "include", "filepattern", "description"); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "searchpath", "searchdirectory", "targetdirectory"); v != "" {
			return v
		}
	case kind == "glob" || strings.Contains(lower, "list") || strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls":
		if strings.Contains(lower, "glob") || strings.Contains(lower, "find") {
			if v := devinFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
				return v
			}
		}
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "targetdirectory", "directorypath", "searchpath", "searchdirectory", "absolutepath"); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
			return v
		}
	case kind == "read":
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file", "resourceuri", "uri", "url"); v != "" {
			return v
		}
	case kind == "write" || strings.Contains(lower, "write") || strings.Contains(lower, "save") || strings.Contains(lower, "create_file"):
		if v := devinPatchPath(norm); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "edit" || strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		if v := devinPatchPath(norm); v != "" {
			return v
		}
		if v := devinFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "task" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if v := devinFirstScalar(norm, "description", "name", "title", "agenttype", "agent_type", "subagenttype", "subagent_type"); v != "" {
			return v
		}
	case kind == "askuser" || strings.Contains(lower, "askuser") || strings.Contains(lower, "ask_user") || strings.Contains(lower, "questionnaire"):
		if v := devinFirstScalar(norm, "questionnaire", "question", "questions", "title", "name"); v != "" {
			return v
		}
	}
	if strings.Contains(lower, "skill") {
		if v := devinFirstScalar(norm, "skill", "skillname", "name", "title"); v != "" {
			return v
		}
	}
	if v := devinFirstScalar(norm,
		"command", "cmd", "path", "paths", "filepath", "targetfile", "absolutepath", "absolutepathuri",
		"directory", "dir", "cwd", "workdir", "workingdirectory", "url", "uri", "endpoint",
		"query", "pattern", "regex", "glob", "include", "description", "name", "title", "id", "target",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "skill", "mode",
		"operation", "agenttype", "subagenttype", "question", "questionnaire"); v != "" {
		return v
	}
	if depth < 2 {
		for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
			if raw, ok := norm[container]; ok && raw != nil {
				if nested, _ := devinArgsValue(raw); len(nested) > 0 {
					if v := devinExtractArgs(nested, toolName, depth+1); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func devinFirstScalar(norm map[string]any, keys ...string) string {
	for _, key := range keys {
		k := devinNormalizeKey(key)
		if v, ok := norm[k]; ok && v != nil {
			if s := devinScalarValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func devinScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return devinUnwrapArgString(x)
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
			if s := devinScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func devinUnwrapArgString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var decoded string
		if err := json.Unmarshal([]byte(s), &decoded); err == nil {
			return strings.TrimSpace(decoded)
		}
	}
	return s
}

func devinCommandInput(norm map[string]any) string {
	var extra []any
	for _, key := range []string{"args", "argv", "commandlineargs", "commandargs"} {
		if arr, ok := norm[key].([]any); ok && len(arr) > 0 {
			extra = arr
			break
		}
	}
	for _, key := range []string{"commandline", "command", "cmd", "shellcommand", "script", "commandtext"} {
		if v, ok := norm[key]; ok && v != nil {
			base := devinCommandValue(v)
			if base == "" {
				continue
			}
			if len(extra) > 0 {
				tokens := []string{base}
				okAll := true
				for _, item := range extra {
					s := devinScalarValue(item)
					if s == "" {
						okAll = false
						break
					}
					tokens = append(tokens, s)
				}
				if okAll {
					if reduced := devinReduceShellInvocation(tokens); reduced != "" {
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

func devinCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		raw := devinUnwrapArgString(c)
		if strings.HasPrefix(raw, "[") {
			var arr []any
			if json.Unmarshal([]byte(raw), &arr) == nil {
				if s := devinCommandValue(arr); s != "" {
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
				parts = append(parts, devinUnwrapArgString(item))
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); strings.TrimSpace(s) != "" {
					parts = append(parts, devinUnwrapArgString(s))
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
		if reduced := devinReduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func devinReduceShellInvocation(parts []string) string {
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

func devinPatchPath(norm map[string]any) string {
	if v := devinFirstScalar(norm, "path", "filepath", "targetfile", "absolutepath", "filename", "file"); v != "" {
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

func devinMCPSafeInput(args map[string]any) string {
	norm := devinNormalizeArgs(args)
	safeKeys := []string{
		"query", "queries", "searchterm", "searchquery", "pattern", "patterns", "regex", "glob",
		"path", "paths", "filepath", "files", "url", "uri", "endpoint", "description", "name",
		"title", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "dir", "mode",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "operation",
		"skill", "question", "questionnaire",
	}
	if v := devinFirstScalar(norm, safeKeys...); v != "" {
		return v
	}
	for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
		if raw, ok := norm[container]; ok && raw != nil {
			if nested, _ := devinArgsValue(raw); len(nested) > 0 {
				if v := devinFirstScalar(devinNormalizeArgs(nested), safeKeys...); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func devinPromptTexts(content any) []string {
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
		for _, key := range []string{"metadata", "meta", "user_input", "userInput", "message", "content"} {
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

func stripDevinReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range devinReminderBlocks {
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

// ── outcome inspection ──────────────────────────────────────────────

type devinOutcome struct {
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

func inspectDevinOutcome(msg, meta map[string]any, call callMeta, resultTS string) (*int, *int64, string) {
	var out devinOutcome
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
	applyMap(msg)
	applyMap(meta)
	for _, key := range []string{"metadata", "result", "output", "action_result", "actionResult", "tool_result", "toolResult", "toolUseResult"} {
		if sub := sources.Sub(msg, key); sub != nil {
			applyMap(sub)
		}
		if sub := sources.Sub(meta, key); sub != nil {
			applyMap(sub)
		}
	}
	text := collectDevinText(msg, meta)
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
	} else if call.kind == "bash" {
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
	} else if call.hasStart && resultTS != "" {
		if ended, err := time.Parse(time.RFC3339Nano, resultTS); err == nil && !ended.Before(call.startedAt) {
			if d := ended.Sub(call.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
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

func (o *devinOutcome) applyStatusString(s string) {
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

func collectDevinText(maps ...map[string]any) string {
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
	for _, m := range maps {
		if m == nil {
			continue
		}
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil {
				appendValue(v)
			}
		}
		if sub := sources.Sub(m, "result"); sub != nil {
			for _, k := range keys {
				if v, ok := sub[k]; ok && v != nil {
					appendValue(v)
				}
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

func timestampEarlier(a, b string) bool {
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

func minTimestamp(vals ...string) string {
	var best string
	for _, v := range vals {
		if v == "" {
			continue
		}
		if best == "" || timestampEarlier(v, best) {
			best = v
		}
	}
	return best
}

func maxTimestamp(vals ...string) string {
	var best string
	for _, v := range vals {
		if v == "" {
			continue
		}
		if best == "" || timestampEarlier(best, v) {
			best = v
		}
	}
	return best
}

func intFromAny(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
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

func sqlTime(v any) string {
	switch t := v.(type) {
	case string:
		return parseSQLTimeString(t)
	case []byte:
		return parseSQLTimeString(string(t))
	case int64:
		return tsFromAny(t)
	case float64:
		return tsFromAny(t)
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano)
	default:
		return ""
	}
}

func parseSQLTimeString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339Nano)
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
