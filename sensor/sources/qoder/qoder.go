// Package qoder reads Qoder CLI per-project session JSONL transcripts under
// ${QODER_CONFIG_DIR:-~/.qoder}/projects/<encoded-project>/<session-uuid>.jsonl.
//
// Records are user/assistant/progress lines with message content blocks.
// Prompt-secret scanning is limited to genuine visible human root-session user
// text blocks (hidden/visibility/synthetic/auto/sidechain/meta/compaction/hook/
// inter-agent flags and injected reminder/XML wrappers, reasoning, assistant
// text, tool output and raw JSON excluded). Assistant tool_use blocks become
// classified actions with native or synthesized deduped call IDs, artifact
// provenance, turn IDs and safe scalar inputs only; following tool_result
// blocks pair by tool ID, skip duplicates/orphans, and preserve structured or
// text/JSON outcomes, foreground success, error/denial exits,
// cancellation/timeout/background acknowledgements without invented exits,
// explicit or timestamp-derived durations, and per-turn usage/model counters.
// Symlinked/non-regular artifacts are refused and malformed/oversized files
// emit content-free diagnostics. The parser is slug-scoped to qoder and does
// not alter other transcript ingestion.
package qoder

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

const (
	slug               = "qoder"
	maxTurns           = 2000
	maxActions         = 5000
	maxDurationMS      = 31_536_000_000
	maxCallsPerTurn    = 40
	maxSessions        = 2000
	maxFiles           = 2000
	maxWalkDepth       = 4
	maxMessagesPerSes  = 20_000
	maxTranscriptBytes = 32 * 1024 * 1024
	maxSessionBytes    = maxTranscriptBytes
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
		"teammate-message", "task-notification",
	}
)

var qoderSafeInputKeys = []string{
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

var qoderMCPSafeKeys = []string{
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
	for _, root := range paths.ResolveAll("qoder.projects") {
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
		diag.AddCount("session-limit-reached", 1, "additional qoder sessions skipped")
		diag.AddCount("parse-limit-reached", 1, "additional qoder sessions skipped")
	}
	for _, root := range paths.ResolveAll("qoder.projects") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "qoder projects directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-qoder-artifact", 1, "symlinked or non-regular qoder projects root refused")
			continue
		}
		for _, fp := range walkQoderFiles(root, diag) {
			if count >= maxSessions {
				reportSessionLimit()
				break
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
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

func walkQoderFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "qoder projects directory could not be read")
			return
		}
		for _, entry := range entries {
			if limitReported {
				return
			}
			name := entry.Name()
			fp := filepath.Join(dir, name)
			info, err := os.Lstat(fp)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "qoder session artifact could not be inspected")
				}
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-qoder-artifact", 1, "symlinked qoder session artifact refused")
				continue
			}
			if info.IsDir() {
				if strings.HasSuffix(strings.ToLower(name), ".jsonl") {
					diag.AddCount("unsafe-qoder-artifact", 1, "non-regular qoder session artifact refused")
					continue
				}
				walk(fp, depth+1)
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-qoder-artifact", 1, "non-regular qoder session artifact refused")
				continue
			}
			if len(out) >= maxFiles {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional qoder transcript files skipped")
				return
			}
			out = append(out, fp)
		}
	}
	walk(root, 0)
	return out
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type rawCall struct {
	id         string
	name       string
	input      string
	ts         time.Time
	tsText     string
	subAgentID string
}

type callMeta struct {
	name       string
	kind       string
	class      string
	callID     string
	turnID     string
	subAgentID string
}

type qdOutcome struct {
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

type resultMeta struct {
	ts      time.Time
	tsText  string
	outcome qdOutcome
}

type turnAgg struct {
	turn       contract.Turn
	calls      []rawCall
	provider   string
	callTime   time.Time
	subAgentID string
}

type builder struct {
	attr         contract.Attribution
	diag         *sources.Diagnostics
	sessionID    string
	extID        string
	parentID     string
	subAgentID   string
	sourcePath   string
	turns        map[string]*turnAgg
	turnOrder    []string
	results      map[string]resultMeta
	seenResults  map[string]bool
	emittedCalls map[string]bool
	turnCounts   map[string]int
	prompts      *sources.PromptScanner
	actions      []contract.ActionEvent
	seq          int
	callSeq      int
	startTime    time.Time
	endTime      time.Time
	hasTime      bool
	fileTime     time.Time
	fileTS       string
	gitBranch    string
	lastTS       time.Time
	sawContent   bool
	actionLimit  bool
	messageLimit bool
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "qoder session file could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-qoder-artifact", 1, "symlinked or non-regular qoder session transcript refused")
		return nil
	}
	if info.Size() > maxTranscriptBytes {
		diag.AddCount("parse-limit-reached", 1, "qoder session transcript exceeds size limit")
		return nil
	}
	fileMS := sources.FileMTimeMS(fp)
	if fileMS <= 0 {
		fileMS = info.ModTime().UnixMilli()
	}
	fileTime := time.UnixMilli(fileMS).UTC()
	b := &builder{
		attr:         attr,
		diag:         diag,
		sourcePath:   fp,
		turns:        map[string]*turnAgg{},
		results:      map[string]resultMeta{},
		seenResults:  map[string]bool{},
		emittedCalls: map[string]bool{},
		turnCounts:   map[string]int{},
		prompts:      sources.NewPromptScanner(),
		fileTime:     fileTime,
		fileTS:       formatTime(fileTime),
	}
	lines := 0
	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		if lines >= maxMessagesPerSes {
			if !b.messageLimit {
				b.messageLimit = true
				diag.AddCount("parse-limit-reached", 1, "additional qoder session records skipped")
			}
			return false
		}
		lines++
		b.processRecord(m)
		return true
	})
	if b.extID == "" {
		b.extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}
	if b.extID == "" {
		return nil
	}
	b.sessionID = sources.SessionID(slug, b.extID)
	b.emitActions()
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	turns := make([]contract.Turn, 0, len(b.turnOrder))
	for _, key := range b.turnOrder {
		if len(turns) >= maxTurns {
			if !b.messageLimit {
				b.messageLimit = true
				diag.AddCount("parse-limit-reached", 1, "additional qoder turns skipped")
			}
			break
		}
		agg := b.turns[key]
		if agg == nil {
			continue
		}
		tc := b.turnCounts[key]
		t := agg.turn
		t.ToolCallCount = &tc
		turns = append(turns, t)
	}
	if len(turns) == 0 {
		diag.AddCount("malformed-session-header", 1, "qoder session timestamp or usage turns missing")
		return nil
	}
	startedTm, endedTm := b.startTime, b.endTime
	if !b.hasTime {
		startedTm, endedTm = b.fileTime, b.fileTime
	}
	if startedTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "qoder session timestamp or usage turns missing")
		return nil
	}
	if endedTm.IsZero() || endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	sess := &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         formatTime(startedTm),
		EndedAt:           formatTime(endedTm),
		GitBranch:         redact.Cap(b.gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	if b.subAgentID != "" {
		sess.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	return sess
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
	b.diag.AddCount("parse-limit-reached", 1, "additional qoder actions skipped")
}

func (b *builder) observeTime(tm time.Time) {
	if tm.IsZero() {
		return
	}
	if !b.hasTime || tm.Before(b.startTime) {
		b.startTime = tm
	}
	if !b.hasTime || tm.After(b.endTime) {
		b.endTime = tm
	}
	b.hasTime = true
}

func (b *builder) processRecord(m map[string]any) {
	if b.extID == "" {
		b.extID = strings.TrimSpace(sources.Str(m, "sessionId"))
	}
	if b.gitBranch == "" {
		b.gitBranch = strings.TrimSpace(sources.Str(m, "gitBranch"))
	}
	if b.parentID == "" {
		b.parentID = strings.TrimSpace(firstNonEmpty(
			sources.Str(m, "parentSessionId"), sources.Str(m, "parent_session_id"),
			sources.Str(m, "parentSession"), sources.Str(m, "parent_session"),
		))
	}
	if agent := qoderRecordAgent(m); agent != "" && sourceIsAgentRecord(m) {
		if b.subAgentID == "" {
			b.subAgentID = agent
		}
	}
	ts, ok := parseTimeValue(m["timestamp"])
	tsText := ""
	if ok && !ts.IsZero() {
		tsText = formatTime(ts)
		b.lastTS = ts
		b.observeTime(ts)
	}
	typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	switch typ {
	case "user":
		b.processUser(m, ts, tsText)
	case "assistant":
		b.processAssistant(m, tsText, ts)
	default:
		// progress/system/queue-operation/other record types carry no transcript prompt.
	}
}

func qoderRecordAgent(m map[string]any) string {
	for _, key := range []string{
		"subagentId", "subagent_id", "subAgentId", "agentId", "agent_id",
		"subagent", "agent",
	} {
		if s := strings.TrimSpace(sources.Str(m, key)); s != "" {
			return s
		}
	}
	return ""
}

func sourceIsAgentRecord(m map[string]any) bool {
	if truthy(m["isSidechain"]) || truthy(m["is_sidechain"]) {
		return true
	}
	return qoderRecordAgent(m) != ""
}

func (b *builder) processUser(m map[string]any, ts time.Time, tsText string) {
	msg := sources.Sub(m, "message")
	if msg == nil {
		return
	}
	content := msg["content"]
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	if (role == "" || role == "user") && qoderPromptEligible(m, msg) {
		texts := userPromptTexts(content)
		text := strings.TrimSpace(strings.Join(texts, "\n"))
		if text != "" {
			b.sawContent = true
			b.prompts.ScanText(text)
		}
	}
	if blocks, ok := content.([]any); ok {
		for _, raw := range blocks {
			block, ok := raw.(map[string]any)
			if !ok || strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) != "tool_result" {
				continue
			}
			id := strings.TrimSpace(firstNonEmpty(
				sources.Str(block, "tool_use_id"), sources.Str(block, "toolUseId"),
				sources.Str(block, "tool_call_id"), sources.Str(block, "toolCallId"),
				sources.Str(block, "callId"), sources.Str(block, "call_id"),
				sources.Str(block, "commandId"), sources.Str(block, "command_id"),
			))
			if id == "" {
				b.diag.AddCount("malformed-tool-result", 1, "qoder tool_result missing call id skipped")
				continue
			}
			key := strings.ToLower(id)
			if _, exists := b.results[key]; exists {
				continue
			}
			result := resultMeta{
				ts:      ts,
				tsText:  tsText,
				outcome: inspectQdOutcome(m, block),
			}
			b.results[key] = result
		}
	}
	b.sawContent = true
}

func (b *builder) processAssistant(m map[string]any, tsText string, ts time.Time) {
	msg := sources.Sub(m, "message")
	if msg == nil {
		return
	}
	calls, truncated, malformed := collectCalls(msg["content"], ts, tsText)
	if malformed > 0 {
		b.diag.AddCount("malformed-tool-calls", malformed, "qoder tool_use missing name skipped")
	}
	if truncated {
		b.diag.AddCount("parse-limit-reached", 1, "additional qoder tool calls skipped")
	}
	usage := sources.Sub(msg, "usage")
	if usage == nil {
		if len(calls) == 0 {
			return
		}
	}
	key := strings.TrimSpace(sources.Str(m, "requestId"))
	if key == "" {
		key = strings.TrimSpace(sources.Str(m, "uuid"))
	}
	if key == "" {
		key = strings.TrimSpace(firstNonEmpty(sources.Str(m, "id"), sources.Str(msg, "id")))
	}
	if key == "" || tsText == "" {
		return
	}
	provider := "anthropic"
	if strings.HasPrefix(sources.Str(msg, "id"), "msg_bdrk_") {
		provider = "anthropic-bedrock"
	}
	agg, ok := b.turns[key]
	if !ok {
		agg = &turnAgg{callTime: ts, turn: contract.Turn{TurnID: redact.Cap(key, 200), TS: tsText}}
		b.turns[key] = agg
		b.turnOrder = append(b.turnOrder, key)
	}
	if agg.turn.TurnID == "" {
		agg.turn.TurnID = redact.Cap(key, 200)
	}
	if tsText != "" && (agg.turn.TS == "" || (!ts.IsZero() && ts.Before(agg.callTime))) {
		agg.turn.TS = tsText
		agg.callTime = ts
	}
	agg.provider = provider
	if agent := qoderRecordAgent(m); agent != "" {
		agg.subAgentID = agent
	}
	if usage != nil {
		agg.turn = contract.Turn{
			TurnID:           redact.Cap(key, 200),
			TS:               agg.turn.TS,
			ModelProvider:    provider,
			ModelSlug:        sources.Str(msg, "model"),
			InputTokens:      sources.Num(usage, "input_tokens"),
			OutputTokens:     sources.Num(usage, "output_tokens"),
			CacheReadTokens:  sources.Num(usage, "cache_read_input_tokens"),
			CacheWriteTokens: sources.Num(usage, "cache_creation_input_tokens"),
		}
	}
	if len(calls) > len(agg.calls) {
		agg.calls = calls
	}
	b.sawContent = true
}

func (b *builder) emitActions() {
	for _, key := range b.turnOrder {
		agg := b.turns[key]
		if agg == nil {
			continue
		}
		for _, rc := range agg.calls {
			if len(b.actions) >= maxActions {
				b.reportActionLimit()
				return
			}
			callID := strings.TrimSpace(rc.id)
			if callID == "" {
				callID = fmtCallID(b.seq)
			}
			seenKey := strings.ToLower(callID)
			if b.emittedCalls[seenKey] {
				continue
			}
			b.emittedCalls[seenKey] = true
			b.turnCounts[key]++
			kind, class, input, signals := sources.Classify(classifyQoderName(rc.name), rc.input)
			callTS := rc.tsText
			if callTS == "" {
				callTS = agg.turn.TS
			}
			callTime := rc.ts
			if callTime.IsZero() {
				callTime = agg.callTime
			}
			turnID := agg.turn.TurnID
			if turnID == "" {
				turnID = key
			}
			turnID = redact.Cap(redact.Text(turnID), 200)
			subAgentID := firstNonEmpty(rc.subAgentID, agg.subAgentID, b.subAgentID)
			a := contract.ActionEvent{
				EventID:     sources.EventID(b.sessionID, "messages", b.seq),
				SessionID:   b.sessionID,
				TurnID:      turnID,
				Seq:         b.seq,
				TS:          callTS,
				ToolName:    redact.Cap(rc.name, 200),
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
			if subAgentID != "" {
				a.SubAgentID = redact.Cap(subAgentID, 200)
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
			b.actions = append(b.actions, a)
			b.seq++
			res, ok := b.results[seenKey]
			if !ok || b.seenResults[seenKey] {
				continue
			}
			if len(b.actions) >= maxActions {
				b.reportActionLimit()
				return
			}
			b.seenResults[seenKey] = true
			eventType := "tool.result"
			if kind == "bash" {
				eventType = "command.result"
			}
			resultTS := agg.turn.TS
			if res.tsText != "" {
				resultTS = res.tsText
			} else if ts := formatTime(res.ts); ts != "" {
				resultTS = ts
			}
			exitCode, duration, decision := finalizeQdOutcome(res.outcome, kind, callTime, res.ts)
			r := contract.ActionEvent{
				EventID:    sources.EventID(b.sessionID, "messages", b.seq),
				SessionID:  b.sessionID,
				TurnID:     turnID,
				Seq:        b.seq,
				TS:         resultTS,
				ToolName:   redact.Cap(rc.name, 200),
				Kind:       kind,
				ToolClass:  class,
				EventType:  eventType,
				ToolCallID: redact.Cap(callID, 200),
				SourceType: "artifact",
				Confidence: "high",
				SourceRef:  b.sourceRef(),
				Decision:   decision,
			}
			if subAgentID != "" {
				r.SubAgentID = redact.Cap(subAgentID, 200)
			}
			if exitCode != nil {
				v := *exitCode
				r.ExitCode = &v
			}
			if duration != nil {
				v := *duration
				r.DurationMS = &v
			}
			b.actions = append(b.actions, r)
			b.seq++
		}
	}
}

// ── content and prompt gating ───────────────────────────────────────

func qoderPromptEligible(m, msg map[string]any) bool {
	for _, record := range []map[string]any{m, msg} {
		if record == nil {
			continue
		}
		for _, key := range []string{
			"isSidechain", "is_sidechain", "isMeta", "isCompactSummary", "isCompacted",
			"isSummary", "hiddenFromUserViews", "hidden_from_user_views", "hidden",
			"is_hidden", "isHidden", "synthetic", "is_synthetic", "isSynthetic",
			"auto_generated", "autoGenerated", "isAuto", "is_auto", "is_automated",
			"isAutomated", "injected", "isSubagent", "is_subagent",
			"isAgentMessage", "is_agent_message",
		} {
			if truthy(record[key]) {
				return false
			}
		}
		for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible", "visible"} {
			if v, exists := record[key]; exists && v != nil && !truthy(v) {
				return false
			}
		}
		if strings.TrimSpace(sources.Str(record, "visibility")) != "" {
			return false
		}
		if strings.TrimSpace(sources.Str(record, "compactType")) != "" {
			return false
		}
		if _, has := record["teammateMessage"]; has && record["teammateMessage"] != nil {
			if s, ok := record["teammateMessage"].(string); !ok || strings.TrimSpace(s) != "" {
				return false
			}
		}
		if v, exists := record["sender"]; exists && v != nil {
			return false
		}
		if strings.TrimSpace(sources.Str(record, "hookEventName")) != "" ||
			strings.TrimSpace(sources.Str(record, "hookStatus")) != "" ||
			strings.TrimSpace(sources.Str(record, "hook_event_name")) != "" ||
			strings.TrimSpace(sources.Str(record, "hook_status")) != "" {
			return false
		}
		for _, key := range []string{"agentId", "agent_id", "subagentId", "subagent_id", "agent", "subagent"} {
			if strings.TrimSpace(sources.Str(record, key)) != "" {
				return false
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(record, "userMessageSource"))); source != "" {
			switch source {
			case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
				"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
			default:
				return false
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(record, "source"))); source != "" {
			switch source {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected":
				return false
			}
		}
	}
	return true
}

func isRealUserRecord(m map[string]any) bool {
	return qoderPromptEligible(m, nil)
}

func userPromptTexts(content any) []string {
	var out []string
	add := func(text string) {
		if cleaned := cleanPromptText(text); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	switch c := content.(type) {
	case string:
		add(c)
	case []any:
		for _, raw := range c {
			item, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok {
					add(s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
			if typ != "" && typ != "text" && typ != "input_text" {
				continue
			}
			if !qoderPromptEligible(nil, item) {
				continue
			}
			add(sources.Str(item, "text"))
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(c, "type")))
		if typ != "" && typ != "text" && typ != "input_text" {
			return nil
		}
		if !qoderPromptEligible(nil, c) {
			return nil
		}
		add(sources.Str(c, "text"))
	}
	return out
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

func isInjectedText(text string) bool {
	return cleanPromptText(text) == ""
}

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<command-name>", "<system-reminder", "<system_reminder", "<local-command",
		"<teammate-message>", "<task-notification", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func collectCalls(content any, ts time.Time, tsText string) ([]rawCall, bool, int) {
	arr, ok := content.([]any)
	if !ok {
		return nil, false, 0
	}
	var out []rawCall
	truncated := false
	malformed := 0
	for _, raw := range arr {
		block, ok := raw.(map[string]any)
		if !ok || strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) != "tool_use" {
			continue
		}
		name := strings.TrimSpace(sources.Str(block, "name"))
		if name == "" {
			malformed++
			continue
		}
		if len(out) >= maxCallsPerTurn {
			truncated = true
			break
		}
		id := strings.TrimSpace(firstNonEmpty(
			sources.Str(block, "id"), sources.Str(block, "tool_use_id"),
			sources.Str(block, "tool_call_id"), sources.Str(block, "callId"), sources.Str(block, "call_id"),
		))
		out = append(out, rawCall{
			id: id, name: name, input: qoderToolInput(name, block["input"]),
			ts: ts, tsText: tsText,
		})
	}
	return out, truncated, malformed
}

// ── tool names and safe inputs ──────────────────────────────────────

func classifyQoderName(name string) string {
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

func qoderArgsMap(v any) (map[string]any, string) {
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

func qoderScalarValue(v any) string {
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
			if s := qoderScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func qdBashCommand(args map[string]any) string {
	for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "shellCommand", "argv"} {
		val, ok := args[key]
		if !ok {
			continue
		}
		base := qoderCommandValue(val)
		if base == "" {
			continue
		}
		if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
			tokens := []string{base}
			all := true
			for _, raw := range arr {
				if s := qoderScalarValue(raw); s != "" {
					tokens = append(tokens, s)
				} else {
					all = false
					break
				}
			}
			if all {
				if reduced := reduceShellInvocation(tokens); reduced != "" {
					return reduced
				}
				return strings.Join(tokens, " ")
			}
		}
		return base
	}
	return ""
}

func qoderCommandValue(v any) string {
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
				if s := firstNonEmpty(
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
		if reduced := reduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func reduceShellInvocation(parts []string) string {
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

func qoderPatchHeaderPath(text string) string {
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

func qoderToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyQoderName(name))
	args, rawString := qoderArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || norm == "apply_patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := qoderScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := qoderPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return qoderPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if p := qoderPatchHeaderPath(rawString); p != "" {
			return p
		}
		if qoderRawScalarAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := qoderScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if isQoderMCPToolName(lower, norm) {
		for _, key := range qoderMCPSafeKeys {
			if s := qoderScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
			if nested, _ := qoderArgsMap(args[container]); nested != nil {
				for _, key := range qoderMCPSafeKeys {
					if s := qoderScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	switch norm {
	case "bash":
		return qdBashCommand(args)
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
			if s := qoderScalarValue(args[key]); s != "" {
				return s
			}
			if arr, ok := args[key].([]any); ok {
				for _, raw := range arr {
					if m, ok := raw.(map[string]any); ok {
						if s := firstNonEmpty(qoderScalarValue(m["question"]), qoderScalarValue(m["text"]), qoderScalarValue(m["title"]), qoderScalarValue(m["label"])); s != "" {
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
			if p := qoderPatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
		if nested, _ := qoderArgsMap(args[container]); nested != nil {
			for _, key := range qoderSafeInputKeys {
				if key == "command" || key == "cmd" || key == "argv" {
					if s := qoderCommandValue(nested[key]); s != "" {
						return s
					}
				}
				if s := qoderScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range qoderSafeInputKeys {
		if key == "command" || key == "cmd" || key == "argv" {
			if s := qoderCommandValue(args[key]); s != "" {
				return s
			}
		}
		if s := qoderScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func isQoderMCPToolName(lower, norm string) bool {
	return lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(norm, "mcp__") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
}

func qoderRawScalarAllowed(lower, norm string) bool {
	if isQoderMCPToolName(lower, norm) {
		return false
	}
	switch norm {
	case "bash", "read", "apply_patch", "glob", "grep", "fetchurl", "task", "askuser":
		return true
	}
	return false
}

func qoderArgsInput(v any) string {
	return qoderToolInput("", v)
}

// ── tool result outcomes ────────────────────────────────────────────

func inspectQdOutcome(m, block map[string]any) qdOutcome {
	var out qdOutcome
	apply := func(mm map[string]any) {
		if mm == nil {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "exitstatus", "returncode", "returnCode", "return_code", "exit"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					if cv := clampInt32(v); cv != nil {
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
				if n, ok := durationMSValue(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "elapsedSeconds", "elapsed_seconds"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if f, ok := anyFloatOK(raw); ok && f >= 0 {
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
			if truthy(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthy(mm[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthy(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthy(mm[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
	}
	apply(block)
	apply(m)
	for _, key := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
		if sub := sources.Sub(block, key); sub != nil {
			apply(sub)
			for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result", "output"} {
				if inner := sources.Sub(sub, nested); inner != nil {
					apply(inner)
				}
			}
		}
		if sub := sources.Sub(m, key); sub != nil {
			apply(sub)
			for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result", "output"} {
				if inner := sources.Sub(sub, nested); inner != nil {
					apply(inner)
				}
			}
		}
	}
	if outMap, ok := block["output"].(map[string]any); ok {
		apply(outMap)
	}
	out.text = qdOutcomeText(m, block)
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

func (o *qdOutcome) applyStatusString(s string) {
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

func qdOutcomeText(m, block map[string]any) string {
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
	if out, ok := block["output"]; ok && out != nil {
		appendValue(out, 0)
	}
	for _, key := range []string{"text", "stdout", "stderr", "error", "error_message", "errorMessage", "message"} {
		if s, ok := block[key].(string); ok && s != "" {
			appendString(s)
		}
	}
	if m != nil {
		for _, key := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
			if sub := sources.Sub(m, key); sub != nil {
				for _, k := range []string{"text", "content", "stdout", "stderr", "message", "error", "error_message", "errorMessage", "output"} {
					if v, ok := sub[k]; ok && v != nil {
						appendValue(v, 0)
					}
				}
			}
		}
	}
	return b.String()
}

func finalizeQdOutcome(out qdOutcome, kind string, callTime, resultTime time.Time) (*int, *int64, string) {
	var exit *int
	if out.explicitExit != nil {
		exit = clampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.ack {
		exit = nil
	} else if kind == "bash" {
		if code, ok := exitCodeFromText(out.text); ok {
			exit = clampInt32(code)
		} else if qoderNoExitAcknowledgement(strings.ToLower(out.text)) {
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
	} else if !callTime.IsZero() && !resultTime.IsZero() && !resultTime.Before(callTime) {
		if d := resultTime.Sub(callTime).Milliseconds(); d > 0 && d <= maxDurationMS {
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
			if code, ok := signedInt(raw); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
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

func qoderNoExitAcknowledgement(lower string) bool {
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

func exitCodeFromContent(content any) (int, bool) {
	text := contentText(content)
	if text == "" {
		return 0, false
	}
	return exitCodeFromText(text)
}

func contentText(v any) string {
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

func fmtCallID(seq int) string {
	return "qoder:call:" + strconv.Itoa(seq)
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

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func anyFloatOK(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func durationMSValue(v any) (int64, bool) {
	if f, ok := anyFloatOK(v); ok && f >= 0 && f <= maxDurationMS && math.Trunc(f) == f {
		return int64(f), true
	}
	return 0, false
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

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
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

func mapValueOptional(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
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
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
