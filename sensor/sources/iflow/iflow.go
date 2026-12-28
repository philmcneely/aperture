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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "iflow-cli"

const (
	maxSessions        = 2000
	maxDiscoveredFiles = 20_000
	maxMessagesPerSes  = 10_000
	maxTurns           = 2000
	maxActions         = 5000
	maxTranscriptBytes = 64 * 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code is|Exit status is|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	iflowReminderBlocks = []string{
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
	for _, root := range iflowRoots() {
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
	for _, root := range iflowRoots() {
		if count >= maxSessions {
			reportLimit("additional iFlow sessions skipped")
			break
		}
		if parentInfo, perr := os.Lstat(filepath.Dir(root)); perr == nil {
			if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular iFlow data root refused")
				continue
			}
		}
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "iFlow projects directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular iFlow projects root refused")
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "iFlow projects directory could not be read")
			continue
		}
		stop := false
		for _, project := range projects {
			if stop {
				break
			}
			if count >= maxSessions {
				reportLimit("additional iFlow sessions skipped")
				stop = true
				break
			}
			if project.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked iFlow project directory refused")
				continue
			}
			if !project.IsDir() {
				continue
			}
			projectDir := filepath.Join(root, project.Name())
			if !realDir(projectDir) {
				continue
			}
			entries, err := os.ReadDir(projectDir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "iFlow project session directory could not be read")
				continue
			}
			for _, entry := range entries {
				if count >= maxSessions {
					reportLimit("additional iFlow sessions skipped")
					stop = true
					break
				}
				name := entry.Name()
				if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".jsonl") {
					continue
				}
				discovered++
				if discovered > maxDiscoveredFiles {
					reportLimit("additional iFlow session files skipped")
					stop = true
					break
				}
				fp := filepath.Join(projectDir, name)
				finfo, err := os.Lstat(fp)
				if err != nil {
					if !os.IsNotExist(err) {
						diag.AddCount("unreadable-file", 1, "iFlow session transcript could not be inspected")
					}
					continue
				}
				if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
					diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular iFlow session artifact refused")
					continue
				}
				if finfo.Size() > maxTranscriptBytes {
					reportLimit("iFlow session transcript exceeds size limit")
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
				sess := parseSessionFile(fp, extID, opts.Attribution, diag)
				if sess == nil || beforeSince(sess, opts.SinceMillis) {
					continue
				}
				seen[key] = true
				count++
				out = append(out, *sess)
			}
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

type iflowResultInfo struct {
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

type rawResult struct {
	callID     string
	outcome    iflowResultInfo
	sourcePath string
	ts         time.Time
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	startedAt     string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	seenCalls     map[string]bool
	resultSeen    map[string]bool
	pending       map[string]rawResult
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
}

func newActionBuilder(sessionID, sourcePath, startedAt string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		startedAt:  startedAt,
		diag:       diag,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]rawResult{},
	}
}

func (b *actionBuilder) reportLimit() {
	if b == nil || b.limitReported {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional iFlow actions skipped")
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
	b := newActionBuilder(sessionID, fp, "", diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	model := ""
	gitBranch := ""
	sawContent := false
	recordCount := 0
	turnLimitHit := false
	parentID := ""
	sessionKind := ""
	sessionType := ""
	subagentSession := false

	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		if recordCount >= maxMessagesPerSes {
			diag.AddCount("parse-limit-reached", 1, "additional iFlow session records skipped")
			return false
		}
		if rec == nil {
			diag.AddCount("malformed-session-line", 1, "iFlow session record is not a JSON object")
			return true
		}
		idx := recordCount
		recordCount++
		if pid := firstNonEmptyTrim(
			iflowString(rec["parentSessionId"]), iflowString(rec["parent_session_id"]),
			iflowString(rec["parentId"]), iflowString(rec["parent_id"]),
			iflowString(rec["parentSession"]), iflowString(rec["parent_session"]),
		); pid != "" && pid != extID && parentID == "" {
			parentID = pid
		}
		if parentID != "" {
			subagentSession = true
		}
		for _, key := range []string{"sessionKind", "session_kind", "sessionType", "session_type", "agentType", "agent_type"} {
			if val := strings.TrimSpace(iflowString(rec[key])); val != "" {
				switch key {
				case "sessionKind", "session_kind":
					if sessionKind == "" {
						sessionKind = val
					}
				case "sessionType", "session_type":
					if sessionType == "" {
						sessionType = val
					}
				}
				if iflowSubagentKind(val) {
					subagentSession = true
				}
			}
		}
		if truthyIflow(rec["isSubagent"]) || truthyIflow(rec["is_subagent"]) || truthyIflow(rec["subagent"]) {
			subagentSession = true
		}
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
		hasToolResult := contentHasToolResult(msg["content"])

		if role == "user" && !hasToolResult && !subagentSession && iflowPromptEligible(rec, msg) {
			for _, rawText := range visibleUserTexts(msg["content"]) {
				cleaned := iflowCleanPromptText(rawText)
				if cleaned == "" {
					continue
				}
				prompts.ScanText(cleaned)
				sawContent = true
			}
		}

		switch role {
		case "assistant":
			msgCalls := 0
			msgTurnID := firstNonEmptyTrim(
				iflowString(msg["id"]),
				iflowString(rec["uuid"]),
				extID+":msg:"+strconv.Itoa(idx),
			)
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
							diag.AddCount("malformed-tool-result", 1, "iFlow tool_use missing name skipped")
							continue
						}
						sawContent = true
						msgCalls++
						b.addCall(name, iflowString(block["id"]), iflowToolInput(name, block["input"]), msgTm, ts, msgTurnID)
					}
				}
			}
			if usage := sources.Sub(msg, "usage"); usage != nil {
				counts, ok := parseUsage(usage)
				if ok {
					if len(turns) >= maxTurns {
						if !turnLimitHit {
							turnLimitHit = true
							diag.AddCount("parse-limit-reached", 1, "additional iFlow usage turns skipped")
						}
					} else {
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
				callID := firstNonEmptyTrim(
					iflowString(block["tool_use_id"]), iflowString(block["toolUseId"]),
					iflowString(block["tool_call_id"]), iflowString(block["toolCallId"]),
					iflowString(block["call_id"]), iflowString(block["callId"]),
					iflowString(block["command_id"]), iflowString(block["commandId"]),
				)
				if callID == "" {
					diag.AddCount("malformed-tool-result", 1, "iFlow tool_result missing call id skipped")
					continue
				}
				b.addResult(rawResult{
					callID:     callID,
					outcome:    inspectIflowToolResult(block, rec, msg),
					sourcePath: fp,
					ts:         msgTm,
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
	if parentID != "" && parentID != extID {
		sess.ParentSessionID = sources.SessionID(slug, parentID)
	}
	isSubAgent := subagentSession && parentID != "" && parentID != extID
	if !isSubAgent && subagentSession && (iflowSubagentKind(sessionKind) || iflowSubagentKind(sessionType)) {
		isSubAgent = true
	}
	if isSubAgent {
		sess.SubAgentID = redact.Cap(extID, 200)
		if redacted := redact.Cap(extID, 200); redacted != "" {
			for i := range sess.Actions {
				if sess.Actions[i].SubAgentID == "" {
					sess.Actions[i].SubAgentID = redacted
				}
			}
		}
	}
	return sess
}

func (b *actionBuilder) addCall(name, callID, rawInput string, tm time.Time, ts, turnID string) bool {
	if b == nil {
		return false
	}
	b.callSeq++
	if ts == "" {
		ts = b.startedAt
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "iflow:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	kind, class, input, signals := sources.Classify(iflowClassifyName(name), rawInput)
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, sourcePath: b.sourcePath, ts: tm}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportLimit()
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
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return true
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
		b.reportLimit()
		return
	}
	exit, decision := finalizeIflowOutcome(meta.kind, rr.outcome)
	duration := rr.outcome.explicitDuration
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
	sourcePath := rr.sourcePath
	if sourcePath == "" {
		sourcePath = b.sourcePath
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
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
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(sourcePath, 1024)},
		Decision:   decision,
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
	case "run_shell_command", "shell", "bash", "execute", "exec", "run", "run_command", "run_terminal_cmd", "shell_command", "terminal":
		return "bash"
	case "write_file", "write", "write_to_file", "create_file", "create":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "replace", "edit", "multi_edit", "multiedit", "edit_file", "str_replace", "strreplace", "delete":
		return "edit"
	case "read_file", "read", "read_many_files", "view", "cat", "readlints", "read_lints":
		return "read"
	case "list_directory", "ls", "glob", "search_file_content", "grep", "find", "search", "list", "list_dir", "list_files":
		return "search"
	case "web_fetch", "webfetch", "web_fetch_tool", "webfetch_tool", "http_request", "fetch", "fetchurl", "fetch_url", "read_url_content":
		return "fetch"
	case "websearch", "web_search", "web_search_tool", "x_search", "xsearch":
		return "fetch"
	case "task", "subagent", "agent", "delegate", "spawn_agent", "create_agent":
		return "agent"
	case "askuser", "ask_user", "question", "ask_question":
		return "askuser"
	}
	return trimmed
}

func iflowSubagentKind(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "task", "subagent", "sub_agent", "child", "worker", "agent", "background":
		return true
	}
	return false
}

func iflowHiddenFlags(m map[string]any) bool {
	if m == nil {
		return false
	}
	if strings.TrimSpace(iflowString(m["visibility"])) != "" {
		return true
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "is_auto_generated",
	} {
		if truthyIflow(m[key]) {
			return true
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyIflow(v) {
			return true
		}
	}
	return false
}

func iflowPromptEligible(rec, msg map[string]any) bool {
	if rec == nil || msg == nil || contentHasToolResult(msg["content"]) {
		return false
	}
	for _, m := range []map[string]any{rec, msg} {
		if m == nil {
			continue
		}
		for _, key := range []string{"isSidechain", "isCompactSummary", "isMeta"} {
			if truthyIflow(m[key]) {
				return false
			}
		}
		if iflowHiddenFlags(m) {
			return false
		}
		if strings.TrimSpace(iflowString(m["customType"])) != "" || strings.TrimSpace(iflowString(m["custom_type"])) != "" {
			return false
		}
		if v, exists := m["sender"]; exists && v != nil {
			return false
		}
		for _, key := range []string{"hookEventName", "hookStatus", "hookEvent"} {
			if strings.TrimSpace(iflowString(m[key])) != "" {
				return false
			}
		}
		if truthyIflow(m["hook"]) {
			return false
		}
		for _, key := range []string{
			"parentSessionId", "parent_session_id", "parentId", "parent_id",
			"parentSession", "parent_session",
		} {
			if strings.TrimSpace(iflowString(m[key])) != "" {
				return false
			}
		}
		for _, key := range []string{"isSubagent", "is_subagent", "subagent", "isInterAgent", "is_inter_agent"} {
			if truthyIflow(m[key]) {
				return false
			}
		}
		for _, key := range []string{"sessionKind", "session_kind", "sessionType", "session_type", "agentType", "agent_type"} {
			if iflowSubagentKind(iflowString(m[key])) {
				return false
			}
		}
		if source := strings.ToLower(strings.TrimSpace(iflowString(m["userMessageSource"]))); source != "" {
			switch source {
			case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
				"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
			default:
				return false
			}
		}
		if source := strings.ToLower(strings.TrimSpace(iflowString(m["source"]))); source != "" {
			switch source {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "context", "rules", "wiki",
				"readiness", "injected", "task", "memory", "compaction", "summary":
				return false
			}
		}
		for _, key := range []string{"userType", "user_type"} {
			if ut := strings.ToLower(strings.TrimSpace(iflowString(m[key]))); ut != "" {
				switch ut {
				case "external", "human", "user", "web", "desktop", "cli", "local":
				default:
					return false
				}
			}
		}
	}
	return true
}

func iflowCleanPromptText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "<questionnaire-response") ||
		strings.Contains(lower, "<permission-response") ||
		strings.Contains(lower, "<task-report") {
		return ""
	}
	cleaned := iflowStripReminderBlocks(raw)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || iflowLooksRawJSON(cleaned) {
		return ""
	}
	return cleaned
}

func iflowStripReminderBlocks(text string) string {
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
		for _, name := range iflowReminderBlocks {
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

func iflowLooksRawJSON(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var parsed any
	return json.Unmarshal([]byte(t), &parsed) == nil
}

func visibleUserTexts(content any) []string {
	switch t := content.(type) {
	case string:
		return []string{t}
	case map[string]any:
		if iflowHiddenFlags(t) {
			return nil
		}
		typ := strings.ToLower(strings.TrimSpace(iflowString(t["type"])))
		if typ != "" && typ != "text" && typ != "input_text" {
			return nil
		}
		if text := iflowString(t["text"]); text != "" {
			return []string{text}
		}
		return nil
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
			if iflowHiddenFlags(block) {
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

var iflowSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"absolute_path", "file_path", "filePath", "path", "paths", "notebook_path", "notebookPath",
	"target_file", "targetFile", "url", "uri", "query", "queries", "search_term", "searchTerm",
	"pattern", "patterns", "regex", "include", "glob", "filePattern", "description", "name",
	"title", "id", "target", "agent_type", "agentType", "subagent_type", "subagentType",
	"server", "serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
	"skill", "skill_name", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "questionnaire", "question", "questions",
}

var iflowMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "absolute_path", "url", "uri", "pattern", "patterns", "regex", "glob",
	"description", "name", "id", "target", "command", "cmd", "cwd", "workdir", "directory",
	"mode", "title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func iflowArgsMap(v any) (map[string]any, string) {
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

func iflowScalarValue(v any) string {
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
		return firstNonEmptyTrim(iflowString(x["question"]), iflowString(x["text"]), iflowString(x["value"]))
	case []any:
		for _, item := range x {
			if s := iflowScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func iflowScalarList(v any) []string {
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

func iflowJoinCommandParts(parts []string) string {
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
				if s := firstNonEmptyTrim(iflowString(item["value"]), iflowString(item["text"]), iflowString(item["command"])); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		return iflowJoinCommandParts(parts)
	case map[string]any:
		return iflowCommandFromArgs(c)
	}
	return ""
}

func iflowCommandFromArgs(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
		raw, ok := args[key]
		if !ok {
			continue
		}
		base := iflowCommandValue(raw)
		if base == "" {
			continue
		}
		if extra := iflowScalarList(args["args"]); len(extra) > 0 {
			return iflowJoinCommandParts(append([]string{base}, extra...))
		}
		if extra := iflowScalarList(args["argv"]); len(extra) > 0 {
			return iflowJoinCommandParts(append([]string{base}, extra...))
		}
		return base
	}
	for _, key := range []string{"argv", "script", "code"} {
		if raw, ok := args[key]; ok {
			if s := iflowCommandValue(raw); s != "" {
				return s
			}
		}
	}
	return ""
}

func iflowPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func iflowToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	cls := strings.ToLower(iflowClassifyName(name))
	args, rawString := iflowArgsMap(raw)
	if lower == "apply_patch" || lower == "applypatch" || lower == "patch" || cls == "apply_patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := iflowScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := iflowPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return iflowPatchHeaderPath(rawString)
	}
	if cls == "bash" {
		if args != nil {
			return iflowCommandFromArgs(args)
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
			if s := iflowScalarValue(args[key]); s != "" {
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
		return get("absolute_path", "file_path", "filePath", "path", "paths", "notebook_path", "notebookPath", "target_file", "targetFile", "uri", "url")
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
		for _, key := range iflowMCPSafeKeys {
			if s := iflowScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input", "mcp_tool_arguments", "mcpToolArguments", "tool_arguments", "toolArguments"} {
			if nested, _ := iflowArgsMap(args[container]); nested != nil {
				for _, key := range iflowMCPSafeKeys {
					if s := iflowScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range iflowSafeInputKeys {
		if s := iflowScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func iflowArgsInput(v any) string {
	return iflowToolInput("", v)
}

// ── outcomes ────────────────────────────────────────────────────────

func firstNonEmptyTrim(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truthyIflow(v any) bool {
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

func iflowMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func iflowFloatValue(v any) (float64, bool) {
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

func clampInt32Iflow(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func iflowStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstNonEmptyTrim(
			iflowString(x["status"]), iflowString(x["state"]), iflowString(x["value"]),
			iflowString(x["name"]), iflowString(x["type"]),
		)
	}
	return ""
}

func applyIflowStatus(info *iflowResultInfo, raw string) {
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

func applyIflowAcknowledgement(info *iflowResultInfo, raw string) {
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

func scanIflowOutcome(v any, info *iflowResultInfo, depth int, nodes *int) {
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
				if f, ok := iflowFloatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS && info.explicitDuration == nil {
						dv := ms
						info.explicitDuration = &dv
					}
				}
			case "iserror", "is_error", "haserror", "has_error":
				if truthyIflow(raw) {
					info.hasError = true
				}
			case "error", "failure", "spawnerror", "spawn_error":
				if truthyIflow(raw) || iflowMapValue(raw) != nil {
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
				if truthyIflow(raw) || iflowMapValue(raw) != nil {
					info.denied = true
				}
			case "decision", "permissiondecision", "permission_decision":
				l := strings.ToLower(iflowStatusString(raw))
				if strings.Contains(l, "deny") || strings.Contains(l, "denied") || strings.Contains(l, "reject") || strings.Contains(l, "decline") {
					info.denied = true
				}
			case "cancelled", "canceled", "aborted", "interrupted":
				if truthyIflow(raw) || iflowMapValue(raw) != nil {
					info.cancelled = true
				}
			case "timedout", "timed_out", "timeout":
				if truthyIflow(raw) || iflowMapValue(raw) != nil {
					info.timedOut = true
				}
			case "background", "isbackground", "is_background", "runinbackground", "run_in_background", "backgrounded":
				if truthyIflow(raw) || iflowMapValue(raw) != nil {
					info.background = true
				}
			case "status", "outcome", "state":
				if s := iflowStatusString(raw); s != "" {
					applyIflowStatus(info, s)
				}
			case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
				if s := iflowStatusString(raw); s != "" {
					applyIflowAcknowledgement(info, s)
				}
			}
			switch raw.(type) {
			case map[string]any, []any:
				scanIflowOutcome(raw, info, depth+1, nodes)
			}
		}
	case []any:
		for _, item := range t {
			scanIflowOutcome(item, info, depth+1, nodes)
		}
	}
}

func iflowAppendText(b *strings.Builder, v any, depth int) {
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
			iflowAppendText(b, item, depth+1)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "resultDisplay", "output", "message", "error", "stdout", "stderr", "result"} {
			if raw, ok := x[key]; ok {
				iflowAppendText(b, raw, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
}

func iflowResultText(block, rec, msg map[string]any) string {
	var b strings.Builder
	if block != nil {
		iflowAppendText(&b, block["content"], 0)
		for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay"} {
			iflowAppendText(&b, block[key], 0)
		}
	}
	if rec != nil {
		if tur := sources.Sub(rec, "toolUseResult"); tur != nil {
			for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay", "result"} {
				iflowAppendText(&b, tur[key], 0)
			}
		}
	}
	if msg != nil {
		for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay"} {
			iflowAppendText(&b, msg[key], 0)
		}
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func applyIflowTextMarkers(info *iflowResultInfo, text string) {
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

func inspectIflowToolResult(block, rec, msg map[string]any) iflowResultInfo {
	info := iflowResultInfo{}
	nodes := 0
	scanIflowOutcome(block, &info, 0, &nodes)
	scanIflowOutcome(rec, &info, 0, &nodes)
	if msg != nil {
		scanIflowOutcome(msg, &info, 0, &nodes)
	}
	info.text = iflowResultText(block, rec, msg)
	applyIflowTextMarkers(&info, info.text)
	return info
}

func iflowLastExitCode(text string) (int, bool) {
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

func iflowNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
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

func finalizeIflowOutcome(kind string, info iflowResultInfo) (*int, string) {
	decision := ""
	if info.denied {
		decision = "deny"
	}
	var exit *int
	if info.explicitExit != nil {
		exit = clampInt32Iflow(*info.explicitExit)
	}
	if exit == nil {
		if info.denied {
			v := 1
			exit = &v
		} else if info.timedOut || info.cancelled || info.background || info.inProgress {
			exit = nil
		} else if kind == "bash" {
			if code, ok := iflowLastExitCode(info.text); ok {
				exit = clampInt32Iflow(code)
			} else if iflowNoExitAcknowledgement(strings.ToLower(info.text)) {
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
				if (lk == "exitcode" || lk == "exit_code" || lk == "exitstatus" || lk == "exit_status" || lk == "returncode" || lk == "return_code") && found == nil {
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
				if lk == "exitcode" || lk == "exit_code" || lk == "exitstatus" || lk == "exit_status" || lk == "returncode" || lk == "return_code" {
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
