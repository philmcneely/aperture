// Package codewhale reads CodeWhale session transcripts stored as one pretty
// JSON document per session under ${CODEWHALE_HOME:-~/.codewhale}/sessions
// (with a read-only legacy fallback under ~/.deepseek/sessions when
// CODEWHALE_HOME is unset).
//
// Each file is {schema_version, metadata, messages}. Messages carry Anthropic
// style content blocks: text, thinking, tool_use, tool_result. Prompt-secret
// scanning is limited to genuine visible human root-session user text blocks;
// hidden/visibility/synthetic/auto/hook/inter-agent flags, injected
// <turn_meta>/<codewhale:runtime_event>/reminder wrappers, system/developer/
// latest_reminder messages, subagent sessions, assistant text, thinking, tool
// arguments/results/metadata, and raw JSON are never scanned or emitted. Tool
// calls become classified actions with native or synthesized deduped call IDs,
// artifact provenance, turn IDs and safe scalar inputs only (commands, paths,
// patterns, queries, URLs, descriptions, questions, patch header paths, safe
// MCP scalars; never file contents, edit old/new strings, prompts, metadata
// bodies, summaries, request bodies or outputs). Tool results pair by
// tool_use_id, skip duplicates and orphans, and preserve structured or
// text/JSON shell exit codes, foreground success, error/denial exits,
// cancellation/timeout/background acknowledgements without invented exits,
// and explicit or timestamp-derived durations. Session files carry no
// per-message timestamps in messages, but newer journals stamp active-branch
// entries with created_at; when the journal cannot be aligned, messages fall
// back to the session start plus one millisecond per record. Turns carry the
// session model and tool-call count as a zero-token rollup because only an
// aggregate total_tokens counter is persisted. Symlinked/non-regular artifacts
// are refused and malformed/oversized files emit content-free diagnostics.
package codewhale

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

const slug = "codewhale"

const (
	maxSessions        = 2000
	maxMessagesPerSes  = 10_000
	maxActions         = 5000
	maxSessionBytes    = 32 * 1024 * 1024
	maxTranscriptBytes = maxSessionBytes
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)

	patchFileRe    = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)
	patchPlusRe    = regexp.MustCompile(`(?m)^\+\+\+ (?:b/)?([^\t\r\n]+)`)
	patchMinusRe   = regexp.MustCompile(`(?m)^--- (?:a/)?([^\t\r\n]+)`)
	patchGitRe     = regexp.MustCompile(`(?m)^diff --git a/\S+ b/(\S+)`)
	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "memory", "memories", "memories_applied",
		"relevant_memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info",
		"project_layout", "files", "folders", "external_links", "skill", "skills",
		"timestamp", "user_rules", "workspace_layout", "active_file", "current_file",
		"teammate-message", "task-notification", "turn_meta", "codewhale:runtime_event",
	}
)

var cwSafeInputKeys = []string{
	"command", "cmd", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "search_term", "searchTerm", "pattern", "patterns",
	"regex", "include", "glob", "glob_pattern", "globPattern", "filePattern",
	"search", "description", "name", "title", "id", "target", "agent_type",
	"agentType", "subagent_type", "subagentType", "server", "serverName", "tool",
	"tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"skillName", "mode", "operation", "questionnaire", "question", "task_id",
	"taskId", "script_id", "scriptId", "artifact_id", "document_id", "documentId",
	"domain",
}

var cwMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "search", "document_id", "documentId", "domain",
}

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range codewhaleRootPaths() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	sessionLimit := false
	reportSessionLimit := func() {
		if sessionLimit {
			return
		}
		sessionLimit = true
		diag.AddCount("session-limit-reached", 1, "additional codewhale sessions skipped")
		diag.AddCount("parse-limit-reached", 1, "additional codewhale sessions skipped")
	}
	for _, root := range codewhaleRootPaths() {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "codewhale session directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-codewhale-artifact", 1, "symlinked or non-regular codewhale session root refused")
			continue
		}
		if count >= maxSessions {
			reportSessionLimit()
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "codewhale session directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				reportSessionLimit()
				break
			}
			name := entry.Name()
			if entry.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-codewhale-artifact", 1, "symlinked codewhale session artifact refused")
				continue
			}
			if entry.IsDir() {
				if strings.HasSuffix(strings.ToLower(name), ".json") && !isBookkeepingFile(name) {
					diag.AddCount("unsafe-codewhale-artifact", 1, "non-regular codewhale session artifact refused")
				}
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".json") || isBookkeepingFile(name) {
				continue
			}
			fp := filepath.Join(root, name)
			finfo, err := os.Lstat(fp)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-session", 1, "codewhale session artifact could not be inspected")
				}
				continue
			}
			if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
				diag.AddCount("unsafe-codewhale-artifact", 1, "non-regular codewhale session artifact refused")
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			fallbackID := strings.TrimSuffix(name, filepath.Ext(name))
			sess := parseFile(fp, fallbackID, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			count++
			out = append(out, *sess)
		}
	}
	return out, nil
}

func codewhaleRootPaths() []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	if configured := strings.TrimSpace(os.Getenv("CODEWHALE_HOME")); configured != "" {
		configured = expandHomePath(configured)
		// An explicit CodeWhale home is an isolation boundary: the legacy
		// ~/.deepseek store is not consulted (and invalid relative overrides
		// are rejected rather than escaped).
		if configured != "" && filepath.IsAbs(configured) {
			add(filepath.Join(configured, "sessions"))
		}
		return out
	}
	for _, root := range paths.ResolveAll("codewhale.sessions") {
		add(root)
	}
	return out
}

func codewhaleRoots() []string {
	var out []string
	for _, root := range codewhaleRootPaths() {
		if realDir(root) {
			out = append(out, root)
		}
	}
	return out
}

func expandHomePath(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func isBookkeepingFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(name, ".") ||
		lower == "offline_queue.json" ||
		lower == "session_boot_owners.json" ||
		strings.HasSuffix(lower, ".offline_queue.json")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

// ── session parsing ─────────────────────────────────────────────────

type callMeta struct {
	tool      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type cwPendingResult struct {
	outcome cbOutcome
	rawTS   time.Time
	eventTS string
	turnID  string
}

type cbOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	text             string
}

type builder struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	sessionID   string
	extID       string
	sourcePath  string
	subAgentID  string
	scanPrompts bool
	fileTS      string
	fileTime    time.Time
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	calls       map[string]callMeta
	pending     map[string]cwPendingResult
	seenCalls   map[string]bool
	seenResults map[string]bool
	seq         int
	callSeq     int
	toolCalls   int
	sawContent  bool
	actionLimit bool
}

func parseFile(fp, fallbackID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "codewhale session file could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-codewhale-artifact", 1, "symlinked or non-regular codewhale session transcript refused")
		return nil
	}
	if info.Size() > maxSessionBytes {
		diag.AddCount("parse-limit-reached", 1, "codewhale session transcript exceeds size limit")
		return nil
	}
	fileMS := sources.FileMTimeMS(fp)
	fileTm := timeFromMS(float64(fileMS))

	data, err := sources.ReadFileBounded(fp, maxSessionBytes)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "codewhale session file could not be read")
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-session-json", 1, "codewhale session JSON is malformed")
		return nil
	}
	metadata, ok := doc["metadata"].(map[string]any)
	if !ok || metadata == nil {
		diag.AddCount("malformed-session-header", 1, "codewhale session metadata missing")
		return nil
	}
	extID := strings.TrimSpace(sources.Str(metadata, "id"))
	if extID == "" {
		extID = strings.TrimSpace(fallbackID)
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "codewhale session id missing")
		return nil
	}
	messages, ok := doc["messages"].([]any)
	if !ok {
		diag.AddCount("malformed-session-messages", 1, "codewhale session messages missing or malformed")
		return nil
	}
	if len(messages) == 0 {
		return nil
	}

	createdTm, _ := parseTimeValue(metadata["created_at"])
	updatedTm, _ := parseTimeValue(metadata["updated_at"])
	stamps, journalIDs := journalStampsAndIDs(doc["journal"], len(messages))

	startTm := createdTm
	if startTm.IsZero() && len(stamps) > 0 {
		startTm = stamps[0]
	}
	if startTm.IsZero() && !updatedTm.IsZero() {
		startTm = updatedTm
	}
	if startTm.IsZero() {
		startTm = fileTm
	}
	if startTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "codewhale session timestamp missing")
		return nil
	}

	messageTime := func(index int) time.Time {
		if index >= 0 && index < len(stamps) && !stamps[index].IsZero() {
			return stamps[index]
		}
		return startTm.Add(time.Duration(index) * time.Millisecond)
	}
	messageTS := func(index int) string {
		return formatTS(messageTime(index))
	}

	endTm := updatedTm
	if endTm.IsZero() || endTm.Before(startTm) {
		if len(messages) > 0 {
			if len(stamps) == len(messages) && !stamps[len(stamps)-1].IsZero() {
				endTm = stamps[len(stamps)-1]
			} else {
				endTm = startTm.Add(time.Duration(len(messages)-1) * time.Millisecond)
			}
		}
	}
	if endTm.IsZero() || endTm.Before(startTm) {
		endTm = startTm
	}
	if len(stamps) == len(messages) && len(stamps) > 0 && stamps[len(stamps)-1].After(endTm) {
		endTm = stamps[len(stamps)-1]
	}

	subAgentID := codewhaleSubAgentID(metadata, extID)
	sessionID := sources.SessionID(slug, extID)
	b := &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sessionID,
		extID:       extID,
		sourcePath:  fp,
		subAgentID:  subAgentID,
		scanPrompts: subAgentID == "",
		fileTS:      formatTS(fileTm),
		fileTime:    fileTm,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		pending:     map[string]cwPendingResult{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
	}

	for i, raw := range messages {
		if i >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional codewhale messages skipped")
			diag.AddCount("parse-limit-reached", 1, "additional codewhale messages skipped")
			break
		}
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tm := messageTime(i)
		ts := messageTS(i)
		turnID := codewhaleMessageTurnID(msg)
		if turnID == "" && i < len(journalIDs) {
			turnID = journalIDs[i]
		}
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		switch role {
		case "user":
			b.processUser(msg, tm, ts, turnID)
		case "assistant":
			b.processAssistant(msg, tm, ts, turnID)
		default:
			// system/developer/latest_reminder/assistant_interrupted and any
			// unknown role are harness context or non-human output: never
			// prompt-scanned and never emitted as actions.
		}
	}
	if !b.sawContent && len(b.actions) == 0 {
		return nil
	}

	provider := strings.TrimSpace(sources.Str(metadata, "model_provider"))
	if provider == "" {
		provider = "codewhale"
	}
	model := strings.TrimSpace(sources.Str(metadata, "model"))
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            formatTS(endTm),
		ModelProvider: redact.Cap(redact.Text(provider), 200),
		ModelSlug:     redact.Cap(redact.Text(model), 200),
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
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         formatTS(startTm),
		EndedAt:           formatTS(endTm),
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if parent := strings.TrimSpace(sources.Str(metadata, "parent_session_id")); parent != "" && parent != extID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func codewhaleSubAgentID(metadata map[string]any, extID string) string {
	for _, key := range []string{"subagent_id", "subAgentId", "agent_id", "agentId", "subagent", "agent"} {
		if s := strings.TrimSpace(sources.Str(metadata, key)); s != "" {
			return s
		}
	}
	for _, key := range []string{"is_subagent", "isSubagent", "subagent", "isSidechain", "is_sidechain"} {
		if truthy(metadata[key]) {
			return extID
		}
	}
	for _, key := range []string{"session_type", "sessionType", "kind"} {
		if strings.EqualFold(strings.TrimSpace(sources.Str(metadata, key)), "subagent") {
			return extID
		}
	}
	return ""
}

func codewhaleMessageTurnID(msg map[string]any) string {
	for _, key := range []string{
		"turnId", "turn_id", "messageId", "message_id", "requestId", "request_id",
		"stepId", "step_id", "uuid", "id",
	} {
		if s := strings.TrimSpace(sources.Str(msg, key)); s != "" {
			return s
		}
	}
	return ""
}

func (b *builder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *builder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.diag.AddCount("parse-limit-reached", 1, "additional codewhale actions skipped")
}

func (b *builder) processUser(msg map[string]any, tm time.Time, ts, turnID string) {
	eligible := codewhalePromptEligible(msg)
	content := msg["content"]
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return
		}
		if eligible {
			if cleaned := cleanPromptText(c); cleaned != "" {
				b.sawContent = true
				if b.scanPrompts {
					b.prompts.ScanText(cleaned)
				}
			}
		}
	case []any:
		for _, raw := range c {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok {
					if strings.TrimSpace(s) == "" {
						continue
					}
					b.sawContent = true
					if eligible {
						if cleaned := cleanPromptText(s); cleaned != "" && b.scanPrompts {
							b.prompts.ScanText(cleaned)
						}
					}
				}
				continue
			}
			switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
			case "text":
				text := sources.Str(block, "text")
				if strings.TrimSpace(text) == "" {
					continue
				}
				b.sawContent = true
				if eligible && codewhalePromptEligible(block) {
					if cleaned := cleanPromptText(text); cleaned != "" && b.scanPrompts {
						b.prompts.ScanText(cleaned)
					}
				}
			case "tool_result":
				b.sawContent = true
				id := strings.TrimSpace(codewhaleResultCallID(block))
				if id == "" {
					b.diag.AddCount("malformed-tool-result", 1, "codewhale tool_result missing call id skipped")
					continue
				}
				key := strings.ToLower(id)
				if b.seenResults[key] {
					continue
				}
				if _, exists := b.pending[key]; exists {
					continue
				}
				outcome := inspectCWOutcome(block, msg)
				if meta, ok := b.calls[id]; ok {
					b.emitResult(meta, outcome, tm, ts, turnID)
				} else if meta, ok := b.calls[key]; ok {
					b.emitResult(meta, outcome, tm, ts, turnID)
				} else {
					b.pending[key] = cwPendingResult{outcome: outcome, rawTS: tm, eventTS: ts, turnID: turnID}
				}
			}
		}
	}
}

func (b *builder) processAssistant(msg map[string]any, tm time.Time, ts, turnID string) {
	blocks, ok := msg["content"].([]any)
	if !ok {
		return
	}
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
		case "tool_use":
			name := strings.TrimSpace(sources.Str(block, "name"))
			if name == "" {
				b.diag.AddCount("malformed-tool-calls", 1, "codewhale tool_use missing name skipped")
				continue
			}
			b.sawContent = true
			id := strings.TrimSpace(codewhaleCallID(block))
			b.emitCall(name, id, cwToolInput(name, block["input"]), tm, ts, turnID)
		case "text":
			if strings.TrimSpace(sources.Str(block, "text")) != "" {
				b.sawContent = true
			}
		}
		// thinking blocks are dropped and never scanned or emitted.
	}
}

func codewhaleResultCallID(m map[string]any) string {
	for _, key := range []string{
		"tool_use_id", "toolUseId", "tool_call_id", "toolCallId",
		"callId", "call_id", "commandId", "command_id", "id",
	} {
		if s := strings.TrimSpace(sources.Str(m, key)); s != "" {
			return s
		}
	}
	return ""
}

func codewhaleCallID(m map[string]any) string {
	for _, key := range []string{
		"id", "tool_use_id", "toolUseId", "tool_call_id", "toolCallId",
		"callId", "call_id", "commandId", "command_id",
	} {
		if s := strings.TrimSpace(sources.Str(m, key)); s != "" {
			return s
		}
	}
	return ""
}

func (b *builder) emitCall(name, callID, rawInput string, tm time.Time, ts, turnID string) {
	b.callSeq++
	if callID == "" {
		callID = "codewhale:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	b.sawContent = true
	kind, class, input, signals := sources.Classify(classifyCWName(name), rawInput)
	meta := callMeta{
		tool: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: tm, hasStart: !tm.IsZero(),
	}
	b.calls[callID] = meta
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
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
			SourceRef:   b.sourceRef(),
		}
		if b.subAgentID != "" {
			a.SubAgentID = redact.Cap(b.subAgentID, 200)
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		b.actions = append(b.actions, a)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, pending.outcome, pending.rawTS, pending.eventTS, pending.turnID)
	}
}

func (b *builder) emitResult(meta callMeta, outcome cbOutcome, rawTS time.Time, eventTS, resultTurnID string) {
	key := strings.ToLower(meta.callID)
	if b.seenResults[key] {
		return
	}
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	b.seenResults[key] = true
	exitCode, duration, decision := finalizeCWOutcome(outcome, meta, rawTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	turnID := meta.turnID
	if turnID == "" {
		turnID = resultTurnID
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        b.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(meta.tool, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   decision,
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── prompt gating and safe inputs ───────────────────────────────────

func codewhalePromptEligible(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{
		"isMeta", "isCompactSummary", "isCompacted", "isSummary", "isSidechain",
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"isAuto", "is_auto", "is_automated", "isAutomated", "injected",
		"isSubagent", "is_subagent", "isAgentMessage", "is_agent_message",
		"is_inter_agent", "isInterAgent", "fromAgent",
	} {
		if truthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible", "visible"} {
		if v, exists := m[key]; exists && v != nil && !truthy(v) {
			return false
		}
	}
	if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "compactType")) != "" {
		return false
	}
	if _, has := m["teammateMessage"]; has && m["teammateMessage"] != nil {
		if s, ok := m["teammateMessage"].(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	if v, exists := m["sender"]; exists && v != nil {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "hookEventName")) != "" ||
		strings.TrimSpace(sources.Str(m, "hookStatus")) != "" ||
		strings.TrimSpace(sources.Str(m, "hook_event_name")) != "" ||
		strings.TrimSpace(sources.Str(m, "hook_status")) != "" {
		return false
	}
	for _, key := range []string{"agentId", "agent_id", "subagentId", "subagent_id", "agent", "subagent"} {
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
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
			"context", "wiki", "readiness", "injected":
			return false
		}
	}
	return true
}

func isInjectedUserText(text string) bool {
	return cleanPromptText(text) == ""
}

func cleanPromptText(text string) string {
	cleaned := strings.TrimSpace(stripReminderBlocks(text))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) {
		return ""
	}
	if looksLikeRawJSON(cleaned) {
		return ""
	}
	return cleaned
}

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	return json.Valid([]byte(trimmed))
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

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<command-name>", "<system-reminder", "<system_reminder", "<local-command",
		"<teammate-message>", "<task-notification", "<turn_meta", "<codewhale:runtime_event",
		"[request interrupted", "[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func classifyCWName(name string) string {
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
	switch {
	case lower == "applypatch" || lower == "apply_patch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch"):
		return "apply_patch"
	case lower == "execute" || lower == "exec" || lower == "script" || lower == "bash" ||
		lower == "shell" || lower == "terminal" || lower == "run" || lower == "run_command" ||
		lower == "run_terminal_cmd" || strings.Contains(lower, "bash") ||
		strings.Contains(lower, "shell") || strings.Contains(lower, "terminal"):
		return "Bash"
	case lower == "create" || lower == "write" || lower == "write_file" || lower == "write_to_file" ||
		strings.Contains(lower, "write") || strings.Contains(lower, "create_file"):
		return "Write"
	case lower == "edit" || lower == "multiedit" || lower == "multi_edit" || lower == "str_replace" ||
		lower == "strreplace" || lower == "edit_file" || lower == "delete" || lower == "replace" ||
		strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		return "Edit"
	case lower == "ls" || lower == "list" || lower == "list_dir" || lower == "list_files" ||
		lower == "glob" || lower == "find":
		return "Glob"
	case lower == "grep" || lower == "search" || lower == "sourcegraph" ||
		strings.Contains(lower, "grep") || strings.Contains(lower, "find"):
		return "Grep"
	case lower == "websearch" || lower == "web_search" || lower == "x_search" || lower == "xsearch":
		return "web_fetch"
	case lower == "fetchurl" || lower == "fetch_url" || lower == "fetch" || lower == "web_fetch" ||
		lower == "webfetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "web") || strings.Contains(lower, "curl") || strings.Contains(lower, "browser"):
		return "FetchURL"
	case lower == "read" || lower == "read_file" || lower == "view" || lower == "cat" ||
		lower == "readlints" || lower == "read_lints" || strings.Contains(lower, "read"):
		return "Read"
	case lower == "task" || lower == "agent" || lower == "subagent" || lower == "delegate" ||
		strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent"):
		return "Task"
	case strings.Contains(lower, "ask") || strings.Contains(lower, "question"):
		return "AskUser"
	case strings.Contains(lower, "skill"):
		return "Skill"
	}
	return trimmed
}

func cwArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "\"") {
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

func cwScalarValue(v any) string {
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
			if s := cwScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func cwBashCommand(args map[string]any) string {
	for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "shellCommand", "argv"} {
		val, ok := args[key]
		if !ok {
			continue
		}
		base := cwCommandValue(val)
		if base == "" {
			continue
		}
		if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
			tokens := []string{base}
			all := true
			for _, raw := range arr {
				if s := cwScalarValue(raw); s != "" {
					tokens = append(tokens, s)
				} else {
					all = false
					break
				}
			}
			if all {
				if reduced := cwReduceShellInvocation(tokens); reduced != "" {
					return reduced
				}
				return strings.Join(tokens, " ")
			}
		}
		return base
	}
	return ""
}

func cwCommandValue(v any) string {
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
				if s := cwFirstNonEmpty(
					sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command"),
				); s != "" {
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
		if reduced := cwReduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func cwReduceShellInvocation(parts []string) string {
	if len(parts) < 3 {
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

func cwPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	if m := patchPlusRe.FindStringSubmatch(text); len(m) == 2 {
		p := strings.TrimSpace(m[1])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	if m := patchMinusRe.FindStringSubmatch(text); len(m) == 2 {
		p := strings.TrimSpace(m[1])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	if m := patchGitRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func cwToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyCWName(name))
	args, rawString := cwArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || norm == "apply_patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := cwScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := cwPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return cwPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if p := cwPatchHeaderPath(rawString); p != "" {
			return p
		}
		if cwRawScalarAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := cwScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if isCWMCPToolName(lower, norm) {
		for _, key := range cwMCPSafeKeys {
			if s := cwScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
			if nested, _ := cwArgsMap(args[container]); nested != nil {
				for _, key := range cwMCPSafeKeys {
					if s := cwScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	switch norm {
	case "bash":
		return cwBashCommand(args)
	case "read", "write", "edit":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath", "uri", "url")
	case "glob":
		return get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path", "directory", "dir")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "search", "search_term", "searchTerm", "path", "glob", "include", "directory")
	case "fetchurl":
		return get("url", "uri", "query", "queries", "search_term", "searchTerm")
	case "task":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType")
	case "askuser":
		for _, key := range []string{"questionnaire", "question", "questions", "title", "name", "description"} {
			if s := cwScalarValue(args[key]); s != "" {
				return s
			}
			if arr, ok := args[key].([]any); ok {
				for _, raw := range arr {
					if m, ok := raw.(map[string]any); ok {
						if s := cwFirstNonEmpty(cwScalarValue(m["question"]), cwScalarValue(m["text"]), cwScalarValue(m["title"]), cwScalarValue(m["label"])); s != "" {
							return s
						}
					}
				}
			}
		}
		return ""
	case "skill":
		return get("skill", "skills", "name", "skill_name", "skillName", "title")
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "diff", "input"} {
		if s, ok := args[key].(string); ok {
			if p := cwPatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
		if nested, _ := cwArgsMap(args[container]); nested != nil {
			for _, key := range cwSafeInputKeys {
				if key == "command" || key == "cmd" || key == "argv" {
					if s := cwCommandValue(nested[key]); s != "" {
						return s
					}
				}
				if s := cwScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range cwSafeInputKeys {
		if key == "command" || key == "cmd" || key == "argv" {
			if s := cwCommandValue(args[key]); s != "" {
				return s
			}
		}
		if s := cwScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func isCWMCPToolName(lower, norm string) bool {
	return lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(norm, "mcp__") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
}

func cwRawScalarAllowed(lower, norm string) bool {
	if isCWMCPToolName(lower, norm) {
		return false
	}
	switch norm {
	case "bash", "read", "apply_patch", "glob", "grep", "fetchurl", "task", "askuser":
		return true
	}
	return false
}

// ── tool result outcomes ────────────────────────────────────────────

func inspectCWOutcome(block, msg map[string]any) cbOutcome {
	var out cbOutcome
	apply := func(mm map[string]any) {
		if mm == nil {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "exitstatus", "returncode", "returnCode", "return_code", "exit"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if v, ok := cwSignedInt(raw); ok {
					if cv := cwClampInt32(v); cv != nil {
						out.explicitExit = cv
					}
				}
			}
		}
		for _, key := range []string{
			"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "elapsed",
			"totalDurationMs", "total_duration_ms", "latencyMs", "latency_ms", "duration",
		} {
			if raw, ok := mm[key]; ok && raw != nil {
				if n, ok := cwDurationMSValue(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "elapsedSeconds", "elapsed_seconds"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if f, ok := cwFloatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthy(mm[key]) {
				out.hasError = true
			}
		}
		if v, exists := mm["success"]; exists && v != nil && !truthy(v) {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "declined"} {
			if truthy(mm[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthy(mm[key]) || cwMapValue(mm[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthy(mm[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthy(mm[key]) || cwMapValue(mm[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthy(mm[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := cwStatusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := cwStatusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
	}
	apply(block)
	for _, key := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
		if sub := sources.Sub(block, key); sub != nil {
			apply(sub)
			for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result", "output"} {
				if inner := sources.Sub(sub, nested); inner != nil {
					apply(inner)
				}
			}
		}
	}
	if msg != nil {
		for _, key := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
			if sub := sources.Sub(msg, key); sub != nil {
				apply(sub)
				for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result", "output"} {
					if inner := sources.Sub(sub, nested); inner != nil {
						apply(inner)
					}
				}
			}
		}
	}
	if outMap, ok := block["output"].(map[string]any); ok {
		apply(outMap)
	}
	out.text = cwOutcomeText(block)
	lower := strings.ToLower(out.text)
	for _, marker := range []string{
		"the user has declined", "the user declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied", "user denied permission",
		"request was rejected",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{
		"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:",
		"timed_out", "timed out",
	} {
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
	for _, marker := range []string{
		"background shell started", "command running in background", "moved to background",
		"running in background", "backgrounded", "started in background",
	} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	return out
}

func (o *cbOutcome) applyStatusString(s string) {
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
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "acknowledg"),
		strings.Contains(l, "started"), strings.Contains(l, "submitted"),
		strings.Contains(l, "received"), strings.Contains(l, "scheduled"):
		o.inProgress = true
		o.ack = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
	}
}

func cwStatusString(m map[string]any, key string) string {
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

func cwOutcomeText(block map[string]any) string {
	var b strings.Builder
	appendString := func(s string) {
		if s == "" || b.Len() >= maxResultText {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		remaining := maxResultText - b.Len()
		if len(s) > remaining {
			s = s[:remaining]
		}
		b.WriteString(s)
	}
	var appendValue func(v any, depth int)
	appendValue = func(v any, depth int) {
		if v == nil || depth > 3 || b.Len() >= maxResultText {
			return
		}
		switch x := v.(type) {
		case string:
			appendString(x)
		case []any:
			for _, item := range x {
				appendValue(item, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		case map[string]any:
			for _, key := range []string{
				"text", "content", "stdout", "stderr", "message", "error",
				"error_message", "errorMessage", "combined", "combined_output",
				"output", "result",
			} {
				if sub, ok := x[key]; ok && sub != nil {
					appendValue(sub, depth+1)
					if b.Len() >= maxResultText {
						return
					}
				}
			}
		}
	}
	if content, ok := block["content"]; ok && content != nil {
		appendValue(content, 0)
	}
	if blocks, ok := block["content_blocks"]; ok && blocks != nil {
		appendValue(blocks, 0)
	}
	if out, ok := block["output"]; ok && out != nil {
		appendValue(out, 0)
	}
	for _, key := range []string{"stdout", "stderr", "error", "error_message", "errorMessage", "message"} {
		if s, ok := block[key].(string); ok && s != "" {
			appendString(s)
		}
	}
	if tr := sources.Sub(block, "tool_result"); tr != nil {
		for _, key := range []string{"text", "content", "stdout", "stderr", "message", "error", "output"} {
			if sub, ok := tr[key]; ok && sub != nil {
				appendValue(sub, 0)
			}
		}
	}
	return b.String()
}

func finalizeCWOutcome(out cbOutcome, meta callMeta, rawResultTS time.Time) (*int, *int64, string) {
	var exit *int
	if out.explicitExit != nil {
		exit = cwClampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.ack {
		exit = nil
	} else if meta.kind == "bash" {
		if code, ok := exitCodeFromText(out.text); ok {
			exit = cwClampInt32(code)
		} else if cwNoExitAcknowledgement(strings.ToLower(out.text)) {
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
	} else if meta.hasStart && !rawResultTS.IsZero() && !rawResultTS.Before(meta.startedAt) {
		if d := rawResultTS.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
			v := d
			duration = &v
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return exit, duration, decision
}

func exitCodeFromText(text string) (int, bool) {
	if strings.TrimSpace(text) == "" {
		return 0, false
	}
	if matches := exitCodeRe.FindAllStringSubmatch(text, -1); len(matches) > 0 {
		last := matches[len(matches)-1]
		if len(last) == 2 {
			code, err := strconv.Atoi(strings.TrimSpace(last[1]))
			if err == nil && code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	raw := strings.TrimSpace(text)
	if strings.HasPrefix(raw, "{") && json.Valid([]byte(raw)) {
		if code, ok := exitCodeFromJSON(raw); ok {
			return code, true
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") && json.Valid([]byte(line)) {
			if code, ok := exitCodeFromJSON(line); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func exitCodeFromJSON(raw string) (int, bool) {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return 0, false
	}
	return exitCodeFromJSONValue(v, 0)
}

func exitCodeFromJSONValue(v any, depth int) (int, bool) {
	if depth > 4 {
		return 0, false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode", "exit"} {
		if raw, ok := m[key]; ok && raw != nil {
			if code, ok := cwSignedInt(raw); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	for _, key := range []string{"output", "result", "tool_result", "toolUseResult"} {
		if sub, ok := m[key]; ok && sub != nil {
			if code, ok := exitCodeFromJSONValue(sub, depth+1); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func cwNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "backgrounded", "started in background",
		"took longer than expected", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "terminated without an exit code",
		"command was aborted before completion", "command aborted", "operation aborted",
		"interrupted", "canceled", "cancelled", "deadline exceeded",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
		"still running", "in progress", "acknowledg",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ── content, args, timestamps, and journal helpers ──────────────────

func codewhaleArgsInput(v any) string {
	return cwToolInput("", v)
}

func exitCodeFromContent(block map[string]any) (int, bool) {
	text := toolResultText(block)
	if text == "" {
		return 0, false
	}
	return exitCodeFromText(text)
}

func toolResultText(block map[string]any) string {
	text := anyContentText(block["content"])
	if strings.TrimSpace(text) == "" {
		if blocks, ok := block["content_blocks"].([]any); ok {
			text = anyContentText(blocks)
		}
	}
	return text
}

func anyContentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, raw := range t {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := sources.Str(item, "text"); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := sources.Str(t, "text"); s != "" {
			return s
		}
		if s := sources.Str(t, "content"); s != "" {
			return s
		}
	}
	return ""
}

func journalStamps(v any, expected int) []time.Time {
	stamps, _ := journalStampsAndIDs(v, expected)
	return stamps
}

func journalStampsAndIDs(v any, expected int) ([]time.Time, []string) {
	if expected <= 0 {
		return nil, nil
	}
	journal, ok := v.(map[string]any)
	if !ok || journal == nil {
		return nil, nil
	}
	leaf := strings.TrimSpace(sources.Str(journal, "leaf_id"))
	if leaf == "" {
		return nil, nil
	}
	entries, ok := journal["entries"].([]any)
	if !ok {
		return nil, nil
	}
	byID := map[string]map[string]any{}
	for _, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if id := strings.TrimSpace(sources.Str(entry, "id")); id != "" {
			byID[id] = entry
		}
	}
	var branch []map[string]any
	seen := map[string]bool{}
	for cur := leaf; cur != ""; {
		if seen[cur] {
			return nil, nil
		}
		seen[cur] = true
		entry := byID[cur]
		if entry == nil {
			return nil, nil
		}
		branch = append(branch, entry)
		cur = strings.TrimSpace(sources.Str(entry, "parent_id"))
	}
	if len(branch) != expected {
		return nil, nil
	}
	stamps := make([]time.Time, expected)
	ids := make([]string, expected)
	for i := range branch {
		entry := branch[len(branch)-1-i]
		tm, ok := parseTimeValue(entry["created_at"])
		if !ok || tm.IsZero() {
			return nil, nil
		}
		stamps[i] = tm
		ids[i] = strings.TrimSpace(sources.Str(entry, "id"))
	}
	return stamps, ids
}

func parseTimeValue(v any) (time.Time, bool) {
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
	case int:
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
	if v >= 1e17 {
		return time.Unix(0, int64(math.Round(v))).UTC()
	}
	if v >= 1e14 {
		return time.Unix(0, int64(math.Round(v*1000))).UTC()
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC()
	}
	sec := int64(math.Floor(v))
	nsec := int64(math.Round((v - float64(sec)) * 1e9))
	return time.Unix(sec, nsec).UTC()
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func truthy(v any) bool {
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

func cwMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func cwSignedInt(v any) (int, bool) {
	switch n := v.(type) {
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
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func cwClampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func cwDurationMSValue(v any) (int64, bool) {
	if f, ok := cwFloatValue(v); ok && f >= 0 && f <= maxDurationMS && math.Trunc(f) == f {
		return int64(f), true
	}
	return 0, false
}

func cwFloatValue(v any) (float64, bool) {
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

func cwFirstNonEmpty(vals ...string) string {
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
