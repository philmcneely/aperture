// Package freehand reads Freehand session history under
// ${FREEHAND_HOME:-~/.freehand}/sessions/<session-id>/.
//
// Each session directory stores session.json (identity, created bound, cwd,
// worktree branch), config.json (provider/model metadata), optional task.md
// (the initial headless task with a leading <context> block), and
// log/journal.jsonl (append-only user/assistant/model_call/tool_call/
// tool_result/tool_error/reasoning/... events). This adapter parses the
// journal plus task.md so actions and usage reflect what actually ran,
// including events later cut from the model's self-editable transcript.
//
// Prompt-secret scanning is limited to genuine human user text: journal user
// entries with context_only=true (shared shell/context content) are skipped,
// a leading <context>...</context> block is stripped from user text and
// task.md, and assistant text, reasoning, tool arguments' file contents,
// tool results/output files, summaries, and synthetic/internal events are
// never scanned or emitted. Tool calls are bash-only in current hosts (other
// future tool names are classified generically); journal entries have no tool
// call IDs, so synthesized stable call IDs pair tool_call with the next
// matching tool_result/tool_error event, preserving exit_code and duration_s
// fields. Model calls become usage turns with cache read/write split out of
// input_tokens and tool-call counts attached to the requesting response;
// sessions without usage emit a zero-token session_rollup with model and
// tool-call metadata.
//
// Symlinked/non-regular artifacts are refused and malformed metadata/JSONL
// emits content-free diagnostics.
package freehand

import (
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
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "freehand"

const (
	maxSessions       = 2000
	maxDiscoveredDirs = 20_000
	maxJournalRecords = 50_000
	maxTurns          = 2000
	maxActions        = 5000
	maxMetadataBytes  = 1024 * 1024
	maxTaskBytes      = 2 * 1024 * 1024
	maxJournalBytes   = 64 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
	maxResultText     = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code is|Exit status is|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	freehandReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "memory", "memories", "memories_applied",
		"relevant_memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info",
		"project_layout", "files", "folders", "external_links", "skill", "skills",
		"timestamp", "user_rules", "workspace_layout", "active_file", "current_file",
		"cascade_rules", "cursor_rules", "additional_data", "ide_state",
		"open_files", "workspace", "warnings", "task-notification",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range freehandRoots() {
		if parent, err := os.Lstat(filepath.Dir(root)); err == nil {
			if parent.Mode()&os.ModeSymlink != 0 || !parent.IsDir() {
				continue
			}
		}
		if realDir(root) {
			return true
		}
	}
	return false
}

func freehandHomeDir() string {
	if configured := strings.TrimSpace(os.Getenv("FREEHAND_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".freehand")
}

func freehandRoots() []string {
	dir := freehandHomeDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "sessions")}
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
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	discovered := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, root := range freehandRoots() {
		if count >= maxSessions {
			reportLimit("additional Freehand sessions skipped")
			break
		}
		if parentInfo, perr := os.Lstat(filepath.Dir(root)); perr == nil {
			if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand data root refused")
				continue
			}
		}
		rootInfo, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "Freehand sessions directory could not be inspected")
			}
			continue
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand sessions root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Freehand sessions directory could not be read")
			continue
		}
		stop := false
		for _, entry := range entries {
			if stop {
				break
			}
			if count >= maxSessions {
				reportLimit("additional Freehand sessions skipped")
				break
			}
			extID := strings.TrimSpace(entry.Name())
			if extID == "" || strings.HasPrefix(extID, ".") {
				continue
			}
			discovered++
			if discovered > maxDiscoveredDirs {
				reportLimit("additional Freehand session directories skipped")
				stop = true
				break
			}
			if entry.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked Freehand session directory refused")
				continue
			}
			if !entry.IsDir() {
				if !entry.Type().IsRegular() {
					diag.AddCount("unsafe-session-artifact", 1, "non-regular Freehand session artifact refused")
				}
				continue
			}
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			sessionDir := filepath.Join(root, extID)
			if !realDir(sessionDir) {
				continue
			}
			journalPath := filepath.Join(sessionDir, "log", "journal.jsonl")
			info, err := os.Lstat(journalPath)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Freehand session journal could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand journal refused")
				continue
			}
			if info.Size() > maxJournalBytes {
				reportLimit("Freehand session journal exceeds size limit")
				continue
			}
			if sources.FileMTimeMS(journalPath) < opts.SinceMillis {
				continue
			}
			sess := parseSessionDir(sessionDir, extID, opts.Attribution, diag)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[key] = true
			count++
			out = append(out, *sess)
		}
		if stop {
			continue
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
	turnID     string
	sourcePath string
	ts         time.Time
}

type freehandResultInfo struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	success          bool
	text             string
}

type actionBuilder struct {
	sessionID     string
	subAgentID    string
	sourcePath    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	pending       map[string][]callMeta
	pendingByID   map[string]callMeta
	seenCalls     map[string]bool
	resultSeen    map[string]bool
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
}

func newActionBuilder(sessionID, sourcePath, subAgentID string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:   sessionID,
		sourcePath:  sourcePath,
		subAgentID:  subAgentID,
		diag:        diag,
		pending:     map[string][]callMeta{},
		pendingByID: map[string]callMeta{},
		seenCalls:   map[string]bool{},
		resultSeen:  map[string]bool{},
	}
}

func (b *actionBuilder) reportLimit() {
	if b == nil || b.limitReported {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional Freehand actions skipped")
}

func parseSessionDir(sessionDir, extID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	infoDoc, exists, ok := readOptionalJSON(filepath.Join(sessionDir, "session.json"), maxMetadataBytes, diag, "malformed-session-json", "Freehand session.json is malformed")
	if exists && !ok {
		return nil
	}
	if infoDoc == nil {
		infoDoc = map[string]any{}
	}
	cfgDoc, cfgExists, cfgOK := readOptionalJSON(filepath.Join(sessionDir, "config.json"), maxMetadataBytes, diag, "malformed-config-json", "Freehand config.json is malformed")
	if cfgExists && !cfgOK {
		cfgDoc = nil
	}
	createdTm, _ := parseTime(infoDoc["created"])
	worktreeBranch := ""
	if wt := sources.Sub(infoDoc, "worktree"); wt != nil {
		worktreeBranch = strings.TrimSpace(sources.Str(wt, "branch"))
	}
	parentID := firstNonEmptyTrim(
		sources.Str(infoDoc, "parent_session_id"), sources.Str(infoDoc, "parentSessionId"),
		sources.Str(infoDoc, "parent_session"), sources.Str(infoDoc, "parentSession"),
		sources.Str(infoDoc, "parent_id"), sources.Str(infoDoc, "parentId"),
		sources.Str(infoDoc, "parent"),
	)
	subagentSession := parentID != "" && parentID != extID
	for _, key := range []string{"subagent", "is_subagent", "isSubagent", "is_worker", "isWorker"} {
		if truthyFreehand(infoDoc[key]) {
			subagentSession = true
		}
	}
	for _, key := range []string{"session_kind", "sessionKind", "session_type", "sessionType", "agent_type", "agentType", "type", "role"} {
		switch strings.ToLower(strings.TrimSpace(sources.Str(infoDoc, key))) {
		case "task", "subagent", "sub_agent", "child", "worker", "agent", "background":
			subagentSession = true
		}
	}
	provider := "freehand"
	model := ""
	if cfgDoc != nil {
		if p := strings.ToLower(strings.TrimSpace(sources.Str(cfgDoc, "provider"))); p != "" {
			provider = freehandProvider(p)
		}
		model = strings.TrimSpace(sources.Str(cfgDoc, "model"))
	}

	journalPath := filepath.Join(sessionDir, "log", "journal.jsonl")
	jinfo, jerr := os.Lstat(journalPath)
	if jerr != nil {
		if !os.IsNotExist(jerr) {
			diag.AddCount("unreadable-file", 1, "Freehand session journal could not be inspected")
		}
		return nil
	}
	if jinfo.Mode()&os.ModeSymlink != 0 || !jinfo.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand journal refused")
		return nil
	}
	if jinfo.Size() > maxJournalBytes {
		diag.AddCount("parse-limit-reached", 1, "Freehand session journal exceeds size limit")
		return nil
	}
	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(journalPath); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	if fileTm.IsZero() {
		if ms := sources.FileMTimeMS(filepath.Join(sessionDir, "session.json")); ms > 0 {
			fileTm = time.UnixMilli(ms).UTC()
		}
	}

	sessionID := sources.SessionID(slug, extID)
	subAgentID := ""
	if subagentSession {
		subAgentID = extID
	}
	b := newActionBuilder(sessionID, journalPath, subAgentID, diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	var turnToolCounts []int
	currentTurn := -1
	startedTm := createdTm
	endedTm := createdTm
	recordCount := 0
	sawContent := false
	lastEventTm := time.Time{}
	turnLimitReported := false

	updateBounds := func(tm time.Time) {
		if tm.IsZero() {
			return
		}
		if startedTm.IsZero() || tm.Before(startedTm) {
			startedTm = tm
		}
		if endedTm.IsZero() || tm.After(endedTm) {
			endedTm = tm
		}
		lastEventTm = tm
	}

	journalErr := sources.EachLineWithDiagnostics(journalPath, diag, func(rec map[string]any) bool {
		if recordCount >= maxJournalRecords {
			diag.AddCount("parse-limit-reached", 1, "additional Freehand journal records skipped")
			return false
		}
		if rec == nil {
			diag.AddCount("malformed-session-line", 1, "Freehand journal record is not a JSON object")
			return true
		}
		idx := recordCount
		recordCount++
		tm, hasTm := parseTime(rec["ts"])
		if !hasTm || tm.IsZero() {
			if !lastEventTm.IsZero() {
				tm = lastEventTm.Add(time.Millisecond)
			} else if !fileTm.IsZero() {
				tm = fileTm.Add(time.Duration(idx) * time.Millisecond)
			} else if !createdTm.IsZero() {
				tm = createdTm.Add(time.Duration(idx) * time.Millisecond)
			} else {
				tm = time.UnixMilli(int64(idx)).UTC()
			}
		}
		updateBounds(tm)
		ts := formatTS(tm)
		kind := strings.ToLower(strings.TrimSpace(sources.Str(rec, "kind")))
		switch kind {
		case "user":
			contextOnly := truthyFreehand(rec["context_only"])
			if !contextOnly && !subagentSession && freehandPromptEligible(rec) {
				text := freehandCleanPromptText(freehandVisibleText(sources.Str(rec, "text")))
				images, _ := intValue(rec["images"])
				if text != "" {
					prompts.ScanText(text)
					sawContent = true
				}
				if images > 0 {
					sawContent = true
				}
			}
		case "assistant":
			if strings.TrimSpace(sources.Str(rec, "text")) != "" {
				sawContent = true
			}
		case "tool_call":
			tool := strings.TrimSpace(sources.Str(rec, "tool"))
			if tool == "" || strings.EqualFold(tool, "finish") {
				return true
			}
			sawContent = true
			callID := freehandRecordCallID(rec)
			turnID := freehandTurnID(extID, rec, idx)
			rawInput := freehandArgsInput(rec["args"], tool)
			if b.addCall(tool, callID, rawInput, tm, ts, turnID) && currentTurn >= 0 && currentTurn < len(turnToolCounts) {
				turnToolCounts[currentTurn]++
			}
		case "tool_result":
			sawContent = true
			tool := strings.TrimSpace(sources.Str(rec, "tool"))
			b.addResult(tool, freehandRecordCallID(rec), inspectFreehandOutcome(rec, false), tm, ts)
		case "tool_error":
			sawContent = true
			tool := strings.TrimSpace(sources.Str(rec, "tool"))
			b.addResult(tool, freehandRecordCallID(rec), inspectFreehandOutcome(rec, true), tm, ts)
		case "model_call":
			counts, ok := parseUsage(rec)
			if !ok {
				currentTurn = -1
				return true
			}
			if len(turns) >= maxTurns {
				currentTurn = -1
				if !turnLimitReported {
					turnLimitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional Freehand usage turns skipped")
				}
				return true
			}
			msgModel := strings.TrimSpace(sources.Str(rec, "model"))
			if msgModel == "" {
				msgModel = strings.TrimSpace(sources.Str(rec, "request_model"))
			}
			if msgModel == "" {
				msgModel = model
			}
			if msgModel != "" {
				model = msgModel
			}
			turn := contract.Turn{
				TurnID:           redact.Cap(fmt.Sprintf("%s:model_call:%d", extID, idx), 200),
				TS:               ts,
				ModelProvider:    redact.Cap(redact.Text(provider), 200),
				ModelSlug:        redact.Cap(redact.Text(msgModel), 200),
				InputTokens:      counts.input,
				OutputTokens:     counts.output,
				CacheReadTokens:  counts.cacheRead,
				CacheWriteTokens: counts.cacheWrite,
			}
			turns = append(turns, turn)
			turnToolCounts = append(turnToolCounts, 0)
			currentTurn = len(turns) - 1
			sawContent = true
		}
		return true
	})
	_ = journalErr

	// Headless sessions work from task.md without journaling a user event.
	if !subagentSession {
		if taskText := readTaskFile(filepath.Join(sessionDir, "task.md"), diag); taskText != "" {
			if visible := freehandCleanPromptText(freehandVisibleText(taskText)); visible != "" {
				prompts.ScanText(visible)
				sawContent = true
			}
		}
	}

	if recordCount == 0 && startedTm.IsZero() && fileTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "Freehand session timestamp missing")
		return nil
	}
	if startedTm.IsZero() {
		startedTm = fileTm
	}
	if endedTm.IsZero() || endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	if startedTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "Freehand session timestamp missing")
		return nil
	}
	startedAt := formatTS(startedTm)
	endedAt := formatTS(endedTm)

	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	for i := range turns {
		if i < len(turnToolCounts) && turnToolCounts[i] > 0 {
			tc := turnToolCounts[i]
			turns[i].ToolCallCount = &tc
		}
	}
	if len(turns) == 0 {
		if !sawContent && len(actions) == 0 {
			return nil
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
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
		GitBranch:         redact.Cap(worktreeBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	if parentID != "" && parentID != extID {
		sess.ParentSessionID = sources.SessionID(slug, parentID)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func freehandProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "openai-responses", "openai-chat", "openai":
		return "openai"
	case "anthropic":
		return "anthropic"
	case "copilot":
		return "copilot"
	}
	return "freehand"
}

func (b *actionBuilder) addCall(tool, callID, rawInput string, tm time.Time, ts, turnID string) bool {
	if b == nil {
		return false
	}
	name := strings.TrimSpace(tool)
	if name == "" {
		return false
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		b.callSeq++
		callID = "freehand:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	kind, class, input, signals := sources.Classify(freehandClassifyName(name), rawInput)
	meta := callMeta{
		tool: name, kind: kind, class: class, callID: callID, turnID: turnID,
		sourcePath: b.sourcePath, ts: tm,
	}
	toolKey := strings.ToLower(name)
	b.pending[toolKey] = append(b.pending[toolKey], meta)
	if callID != "" {
		b.pendingByID[strings.ToLower(callID)] = meta
	}
	if len(b.actions) >= maxActions {
		b.reportLimit()
		return true
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "journal", b.seq),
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
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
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
	return true
}

func (b *actionBuilder) removePendingByCallID(toolKey, callID string) {
	if callID == "" {
		return
	}
	queue := b.pending[toolKey]
	for i := range queue {
		if strings.EqualFold(queue[i].callID, callID) {
			b.pending[toolKey] = append(queue[:i], queue[i+1:]...)
			return
		}
	}
}

func (b *actionBuilder) addResult(tool, callID string, outcome freehandResultInfo, tm time.Time, ts string) {
	if b == nil {
		return
	}
	toolKey := strings.ToLower(strings.TrimSpace(tool))
	callID = strings.TrimSpace(callID)
	if callID != "" {
		idKey := strings.ToLower(callID)
		if b.resultSeen[idKey] {
			return
		}
		b.resultSeen[idKey] = true
		meta, ok := b.pendingByID[idKey]
		if !ok {
			return
		}
		delete(b.pendingByID, idKey)
		b.removePendingByCallID(strings.ToLower(meta.tool), meta.callID)
		b.emitResult(meta, outcome, tm, ts)
		return
	}
	if toolKey == "" {
		return
	}
	queue := b.pending[toolKey]
	if len(queue) == 0 {
		return
	}
	meta := queue[0]
	b.pending[toolKey] = queue[1:]
	if meta.callID != "" {
		delete(b.pendingByID, strings.ToLower(meta.callID))
	}
	b.emitResult(meta, outcome, tm, ts)
}

func (b *actionBuilder) emitResult(meta callMeta, outcome freehandResultInfo, tm time.Time, ts string) {
	if len(b.actions) >= maxActions {
		b.reportLimit()
		return
	}
	exit, decision := finalizeFreehandOutcome(meta.kind, outcome)
	duration := outcome.explicitDuration
	if duration == nil && !meta.ts.IsZero() && !tm.IsZero() {
		if ms := tm.Sub(meta.ts).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "journal", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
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

// ── prompt gating, args, content, and metadata helpers ──────────────

func firstNonEmptyTrim(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func freehandHiddenFlags(m map[string]any) bool {
	if m == nil {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
		return true
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "is_auto_generated",
	} {
		if truthyFreehand(m[key]) {
			return true
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyFreehand(v) {
			return true
		}
	}
	return false
}

func freehandPromptEligible(rec map[string]any) bool {
	if rec == nil || freehandHiddenFlags(rec) {
		return false
	}
	if strings.TrimSpace(sources.Str(rec, "customType")) != "" || strings.TrimSpace(sources.Str(rec, "custom_type")) != "" {
		return false
	}
	if v, exists := rec["sender"]; exists && v != nil {
		return false
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hookEvent"} {
		if strings.TrimSpace(sources.Str(rec, key)) != "" {
			return false
		}
	}
	if truthyFreehand(rec["hook"]) {
		return false
	}
	for _, key := range []string{"isSubagent", "is_subagent", "subagent", "isInterAgent", "is_inter_agent"} {
		if truthyFreehand(rec[key]) {
			return false
		}
	}
	for _, key := range []string{"parent_session_id", "parentSessionId", "parentId", "parent_id", "parentSession", "parent_session", "parent"} {
		if strings.TrimSpace(sources.Str(rec, key)) != "" {
			return false
		}
	}
	for _, key := range []string{"sessionKind", "session_kind", "sessionType", "session_type", "agentType", "agent_type"} {
		switch strings.ToLower(strings.TrimSpace(sources.Str(rec, key))) {
		case "task", "subagent", "sub_agent", "child", "worker", "agent", "background":
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(rec, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(rec, "source"))); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "context", "rules", "wiki",
			"readiness", "injected", "task", "memory", "compaction", "summary":
			return false
		}
	}
	if ut := strings.ToLower(strings.TrimSpace(sources.Str(rec, "userType"))); ut != "" {
		switch ut {
		case "external", "human", "user", "web", "desktop", "cli", "local":
		default:
			return false
		}
	}
	if role := strings.ToLower(strings.TrimSpace(sources.Str(rec, "role"))); role != "" {
		switch role {
		case "user", "human", "external":
		default:
			return false
		}
	}
	return true
}

func freehandStripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "<wake") {
			gt := strings.Index(low, ">")
			if gt < 0 {
				return ""
			}
			s = s[gt+1:]
			continue
		}
		bestIdx := -1
		bestName := ""
		for _, name := range freehandReminderBlocks {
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

func freehandVisibleText(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return freehandStripReminderBlocks(raw)
}

func freehandCleanPromptText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "<questionnaire-response") ||
		strings.Contains(lower, "<permission-response") ||
		strings.Contains(lower, "<task-report") {
		return ""
	}
	cleaned := strings.TrimSpace(freehandStripReminderBlocks(raw))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || freehandLooksRawJSON(cleaned) {
		return ""
	}
	return cleaned
}

func freehandLooksRawJSON(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var parsed any
	return json.Unmarshal([]byte(t), &parsed) == nil
}

func freehandRecordCallID(rec map[string]any) string {
	if rec == nil {
		return ""
	}
	return firstNonEmptyTrim(
		sources.Str(rec, "call_id"), sources.Str(rec, "callId"),
		sources.Str(rec, "tool_call_id"), sources.Str(rec, "toolCallId"),
		sources.Str(rec, "command_id"), sources.Str(rec, "commandId"),
		sources.Str(rec, "id"),
	)
}

func freehandTurnID(extID string, rec map[string]any, idx int) string {
	if rec != nil {
		if id := firstNonEmptyTrim(
			sources.Str(rec, "event_id"), sources.Str(rec, "eventId"),
			sources.Str(rec, "message_id"), sources.Str(rec, "messageId"),
			sources.Str(rec, "step_id"), sources.Str(rec, "stepId"),
			sources.Str(rec, "id"),
		); id != "" {
			return id
		}
		if raw, ok := rec["turn"]; ok && raw != nil {
			if n, ok := int64Value(raw); ok {
				return extID + ":turn:" + strconv.FormatInt(n, 10)
			}
			if s := strings.TrimSpace(sources.Str(rec, "turn")); s != "" {
				return extID + ":turn:" + s
			}
		}
	}
	return fmt.Sprintf("%s:event:%d", extID, idx)
}

func freehandClassifyName(name string) string {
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
	switch lower {
	case "bash", "shell", "terminal", "execute", "exec", "run", "run_command", "run_shell_command", "shell_command":
		return "bash"
	case "write", "write_file", "write_to_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace", "replace", "delete":
		return "edit"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "glob", "find", "grep", "search", "ls", "list", "list_dir", "list_directory", "list_files":
		return "search"
	case "fetch", "webfetch", "web_fetch", "fetch_url", "fetchurl", "http_request", "websearch", "web_search", "read_url_content":
		return "fetch"
	case "task", "agent", "subagent", "delegate", "spawn_agent", "create_agent":
		return "agent"
	case "askuser", "ask_user", "question", "ask_question":
		return "askuser"
	}
	return trimmed
}

var freehandSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"file_path", "filePath", "absolute_path", "absolutePath", "path", "paths", "notebook_path",
	"notebookPath", "target_file", "targetFile", "url", "uri", "query", "queries", "search_term",
	"searchTerm", "pattern", "patterns", "regex", "include", "glob", "filePattern", "description",
	"name", "title", "id", "target", "agent_type", "agentType", "subagent_type", "subagentType",
	"server", "serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
	"skill", "skill_name", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "questionnaire", "question", "questions",
}

var freehandMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func freehandArgsMap(v any) (map[string]any, string) {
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

func freehandScalarValue(v any) string {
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
	case map[string]any:
		return firstNonEmptyTrim(sources.Str(x, "question"), sources.Str(x, "text"), sources.Str(x, "value"))
	case []any:
		for _, item := range x {
			if s := freehandScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func freehandScalarList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var parts []string
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil
		}
		parts = append(parts, s)
	}
	return parts
}

func freehandJoinCommandParts(parts []string) string {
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

func freehandCommandValue(v any) string {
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
				if s := firstNonEmptyTrim(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		return freehandJoinCommandParts(parts)
	case map[string]any:
		return freehandCommandFromArgs(c)
	}
	return ""
}

func freehandCommandFromArgs(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
		raw, ok := args[key]
		if !ok {
			continue
		}
		base := freehandCommandValue(raw)
		if base == "" {
			continue
		}
		if extra := freehandScalarList(args["args"]); len(extra) > 0 {
			return freehandJoinCommandParts(append([]string{base}, extra...))
		}
		if extra := freehandScalarList(args["argv"]); len(extra) > 0 {
			return freehandJoinCommandParts(append([]string{base}, extra...))
		}
		return base
	}
	for _, key := range []string{"argv", "script", "code"} {
		if raw, ok := args[key]; ok {
			if s := freehandCommandValue(raw); s != "" {
				return s
			}
		}
	}
	return ""
}

func freehandPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func freehandArgsInput(v any, tool string) string {
	lower := strings.ToLower(strings.TrimSpace(tool))
	cls := strings.ToLower(freehandClassifyName(tool))
	args, rawString := freehandArgsMap(v)
	if lower == "apply_patch" || lower == "applypatch" || lower == "patch" || cls == "apply_patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := freehandScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := freehandPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return freehandPatchHeaderPath(rawString)
	}
	if cls == "bash" {
		if args != nil {
			return freehandCommandFromArgs(args)
		}
		return strings.TrimSpace(rawString)
	}
	if args == nil {
		if rawString == "" || cls == "" {
			return ""
		}
		switch cls {
		case "read", "search", "fetch":
			return strings.TrimSpace(rawString)
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := freehandScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch {
	case lower == "ls" || lower == "list" || lower == "list_dir" || lower == "list_directory" || lower == "list_files":
		return get("path", "directory", "dir")
	case lower == "glob" || lower == "find":
		return get("pattern", "glob", "path", "directory")
	case lower == "grep" || lower == "search" || lower == "sourcegraph" || lower == "search_file_content":
		return get("patterns", "pattern", "query", "regex", "path", "glob", "include", "directory")
	case lower == "websearch" || lower == "web_search" || lower == "web_search_tool" || lower == "x_search" || lower == "xsearch" ||
		strings.Contains(lower, "search") && cls == "fetch":
		return get("query", "queries", "search_term", "searchTerm", "url", "uri")
	case cls == "read" || cls == "write" || cls == "edit":
		return get("file_path", "filePath", "absolute_path", "absolutePath", "path", "paths", "notebook_path", "notebookPath", "target_file", "targetFile", "uri", "url")
	case cls == "fetch":
		return get("url", "uri", "query", "queries")
	case cls == "agent":
		return get("description", "name", "title", "subagent_type", "subagentType", "agent_type", "agentType")
	case cls == "askuser" || strings.Contains(lower, "question") || strings.Contains(lower, "ask"):
		return get("questionnaire", "question", "questions", "title", "name")
	case lower == "skill":
		return get("skill", "name", "skill_name", "title")
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp:") || strings.Contains(lower, "mcptool") || cls == "mcp" {
		for _, key := range freehandMCPSafeKeys {
			if s := freehandScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input", "mcp_tool_arguments", "mcpToolArguments", "tool_arguments", "toolArguments"} {
			if nested, _ := freehandArgsMap(args[container]); nested != nil {
				for _, key := range freehandMCPSafeKeys {
					if s := freehandScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range freehandSafeInputKeys {
		if s := freehandScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// ── outcomes ────────────────────────────────────────────────────────

func truthyFreehand(v any) bool {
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

func freehandMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func clampInt32Freehand(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func freehandStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstNonEmptyTrim(sources.Str(x, "status"), sources.Str(x, "state"), sources.Str(x, "value"), sources.Str(x, "name"), sources.Str(x, "type"))
	}
	return ""
}

func applyFreehandStatus(info *freehandResultInfo, raw string) {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || info == nil {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		info.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		info.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		info.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		info.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		info.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
		strings.Contains(l, "acknowledg"):
		info.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		info.success = true
	}
}

func applyFreehandAcknowledgement(info *freehandResultInfo, raw string) {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || info == nil {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		info.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		info.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		info.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		info.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		info.hasError = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"), strings.Contains(l, "finished"):
		info.success = true
	default:
		info.inProgress = true
	}
}

func scanFreehandOutcome(v any, info *freehandResultInfo, depth int, nodes *int) {
	if v == nil || info == nil || depth > 8 || *nodes > 4000 {
		return
	}
	*nodes++
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lk := strings.ToLower(strings.TrimSpace(key))
			if lk == "messages" || lk == "pihistory" {
				continue
			}
			raw := t[key]
			switch lk {
			case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
				if n, ok := intValue(raw); ok && info.explicitExit == nil {
					cv := n
					info.explicitExit = &cv
				}
			case "durationms", "duration_ms", "elapsedms", "elapsed_ms", "totaldurationms", "total_duration_ms", "walltimems", "wall_time_ms":
				if n, ok := int64Value(raw); ok && n >= 0 && n <= maxDurationMS && info.explicitDuration == nil {
					dv := n
					info.explicitDuration = &dv
				}
			case "durationseconds", "duration_seconds", "duration_s", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
				if f, ok := floatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS && info.explicitDuration == nil {
						dv := ms
						info.explicitDuration = &dv
					}
				}
			case "iserror", "is_error", "haserror", "has_error":
				if truthyFreehand(raw) {
					info.hasError = true
				}
			case "error", "failure", "spawnerror", "spawn_error":
				if truthyFreehand(raw) || freehandMapValue(raw) != nil {
					info.hasError = true
				}
			case "success":
				if b, ok := raw.(bool); ok {
					if !b {
						info.hasError = true
					} else {
						info.success = true
					}
				}
			case "userrejected", "user_rejected", "denied", "rejected", "permissiondenied", "permission_denied", "declined":
				if truthyFreehand(raw) || freehandMapValue(raw) != nil {
					info.denied = true
				}
			case "decision", "permissiondecision", "permission_decision":
				l := strings.ToLower(freehandStatusString(raw))
				if strings.Contains(l, "deny") || strings.Contains(l, "denied") || strings.Contains(l, "reject") || strings.Contains(l, "decline") {
					info.denied = true
				}
			case "cancelled", "canceled", "killed", "aborted", "interrupted":
				if truthyFreehand(raw) || freehandMapValue(raw) != nil {
					info.cancelled = true
				}
			case "timedout", "timed_out", "timeout":
				if truthyFreehand(raw) || freehandMapValue(raw) != nil {
					info.timedOut = true
				}
			case "background", "isbackground", "is_background", "runinbackground", "run_in_background", "backgrounded":
				if truthyFreehand(raw) || freehandMapValue(raw) != nil {
					info.background = true
				}
			case "status", "outcome", "state":
				if s := freehandStatusString(raw); s != "" {
					applyFreehandStatus(info, s)
				}
			case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
				if s := freehandStatusString(raw); s != "" {
					applyFreehandAcknowledgement(info, s)
				}
			}
			switch raw.(type) {
			case map[string]any, []any:
				scanFreehandOutcome(raw, info, depth+1, nodes)
			}
		}
	case []any:
		for _, item := range t {
			scanFreehandOutcome(item, info, depth+1, nodes)
		}
	}
}

func freehandAppendText(b *strings.Builder, v any, depth int) {
	if b == nil || v == nil || depth > 6 || b.Len() >= maxResultText {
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
	case []any:
		for _, item := range x {
			freehandAppendText(b, item, depth+1)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "resultDisplay", "output", "message", "error", "stdout", "stderr", "result"} {
			if raw, ok := x[key]; ok {
				freehandAppendText(b, raw, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
}

func applyFreehandTextMarkers(info *freehandResultInfo, text string) {
	if info == nil {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lower, marker) {
			info.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lower, marker) {
			info.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lower, marker) {
			info.cancelled = true
			break
		}
	}
	for _, marker := range []string{
		"background shell started", "command running in background", "moved to background",
		"running in background", "backgrounded", "still running",
	} {
		if strings.Contains(lower, marker) {
			info.background = true
			break
		}
	}
}

func inspectFreehandOutcome(rec map[string]any, forceError bool) freehandResultInfo {
	info := freehandResultInfo{}
	nodes := 0
	scanFreehandOutcome(rec, &info, 0, &nodes)
	var b strings.Builder
	for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay", "result"} {
		freehandAppendText(&b, rec[key], 0)
	}
	info.text = b.String()
	if len(info.text) > maxResultText {
		info.text = info.text[:maxResultText]
	}
	applyFreehandTextMarkers(&info, info.text)
	if forceError {
		info.hasError = true
	}
	return info
}

func freehandLastExitCode(text string) (int, bool) {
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

func freehandNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "killed", "deadline exceeded",
		"in progress", "still running", "acknowledgement", "acknowledgment", "killed",
		"terminated without an exit code", "exit code: <undefined",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func finalizeFreehandOutcome(kind string, info freehandResultInfo) (*int, string) {
	decision := ""
	if info.denied {
		decision = "deny"
	}
	var exit *int
	if info.explicitExit != nil {
		exit = clampInt32Freehand(*info.explicitExit)
	}
	if exit == nil {
		if info.denied {
			v := 1
			exit = &v
		} else if info.timedOut || info.cancelled || info.background || info.inProgress {
			exit = nil
		} else if kind == "bash" {
			if code, ok := freehandLastExitCode(info.text); ok {
				exit = clampInt32Freehand(code)
			} else if freehandNoExitAcknowledgement(strings.ToLower(info.text)) {
				exit = nil
			} else if info.hasError {
				v := 1
				exit = &v
			} else {
				v := 0
				exit = &v
			}
		} else if info.hasError {
			v := 1
			exit = &v
		}
	}
	return exit, decision
}

type usageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func parseUsage(rec map[string]any) (usageCounts, bool) {
	readNum := func(key string) int64 {
		n, _ := int64Value(rec[key])
		if n < 0 {
			return 0
		}
		return n
	}
	in := readNum("input_tokens")
	cached := readNum("cached_tokens")
	written := readNum("cache_write_tokens")
	out := readNum("output_tokens")
	input := in - cached - written
	if input < 0 {
		input = 0
	}
	if input == 0 && out == 0 && cached == 0 && written == 0 {
		return usageCounts{}, false
	}
	return usageCounts{input: input, output: out, cacheRead: cached, cacheWrite: written}, true
}

func readOptionalJSON(path string, maxBytes int64, diag *sources.Diagnostics, malformedKind, malformedMsg string) (map[string]any, bool, bool) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, true
	}
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Freehand session metadata could not be inspected")
		return nil, true, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand session metadata refused")
		return nil, true, false
	}
	if info.Size() > maxBytes {
		diag.AddCount("parse-limit-reached", 1, "Freehand session metadata exceeds size limit")
		return nil, true, false
	}
	data, err := sources.ReadFileBounded(path, maxBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Freehand session metadata could not be read")
		return nil, true, false
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount(malformedKind, 1, malformedMsg)
		return nil, true, false
	}
	return doc, true, true
}

func readTaskFile(path string, diag *sources.Diagnostics) string {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Freehand task.md could not be inspected")
		return ""
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand task.md refused")
		return ""
	}
	if info.Size() > maxTaskBytes {
		diag.AddCount("parse-limit-reached", 1, "Freehand task.md exceeds size limit")
		return ""
	}
	data, err := sources.ReadFileBounded(path, maxTaskBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Freehand task.md could not be read")
		return ""
	}
	return string(data)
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

func intValue(v any) (int, bool) {
	n, ok := int64Value(v)
	if !ok || n < -2147483648 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

func floatValue(v any) (float64, bool) {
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
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func parseTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{
			time.RFC3339Nano, time.RFC3339,
			"2006-01-02T15:04:05-0700",
			"2006-01-02T15:04:05.999999999-0700",
			"2006-01-02T15:04:05",
		} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	case float64:
		if tm := timeFromEpoch(t); !tm.IsZero() {
			return tm, true
		}
	case int64:
		if tm := timeFromEpoch(float64(t)); !tm.IsZero() {
			return tm, true
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func timeFromEpoch(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC()
	}
	sec := int64(math.Floor(v))
	us := int64(math.Round((v - float64(sec)) * 1e6))
	if us >= 1e6 {
		sec++
		us -= 1e6
	}
	if us < 0 {
		us = 0
	}
	return time.Unix(sec, us*1000).UTC()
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
