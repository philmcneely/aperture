// Package jcode reads jcode session snapshots and journals under
// ${JCODE_HOME:-~/.jcode}/sessions/<id>.json with optional append-only
// <id>.journal.jsonl entries.
//
// Snapshot messages carry content blocks: text, reasoning/thinking variants,
// tool_use, and tool_result. Prompt-secret scanning is limited to human user
// messages (role=user with no display_role or display_role=jarvis_user,
// excluding tool_result messages, internal <system-reminder> messages,
// scheduled-task prompts, and legacy runtime delivery envelopes); reasoning,
// assistant text, images, provider-native items, and tool output are never
// scanned or emitted. ToolUse blocks become classified actions with call IDs;
// ToolResult blocks pair by tool_use_id with shell exit codes parsed from
// trailing "Exit code: N" text and tool_duration_ms preserved as duration.
// Assistant token_usage records become usage turns with the stored raw
// provider counters; sessions without usage records emit a zero-token
// session_rollup. Journal entries replay append_messages with message-id
// dedupe and stale-entry filtering against the snapshot update time.
// Symlinks are refused and malformed snapshots/journals produce content-free
// diagnostics.
package jcode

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

const slug = "jcode"

const (
	maxSessions        = 2000
	maxDiscoveredFiles = 20_000
	maxMessagesPerSes  = 10_000
	maxTurns           = 2000
	maxActions         = 5000
	maxSnapshotBytes   = 64 * 1024 * 1024
	maxJournalBytes    = 64 * 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code is|Exit status is|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	jcodeReminderBlocks = []string{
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

	swarmWaitRe     = regexp.MustCompile(`^Swarm wait [0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12} (?:satisfied|timed out|interrupted by gateway restart\. Check worker status\.)`)
	channelFromRe   = regexp.MustCompile(`^#[^ \n:]+ from [^ \n:]+: `)
	completionIntro = []string{
		" finished their work and is ready for more.",
		" completed their work.",
		" finished with status failed.",
		" stopped.",
		" crashed while working.",
	}
	completionDetails = []string{
		"Final response:\n",
		"Lane plan:\n",
		"Recent output (automatically captured):\n",
		"No recent assistant output was captured. ",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range jcodeRoots() {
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

func jcodeDir() string {
	home, _ := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("JCODE_HOME")); configured != "" {
		if configured == "~" && home != "" {
			return home
		}
		if home != "" && (strings.HasPrefix(configured, "~/") || strings.HasPrefix(configured, `~\`)) {
			return filepath.Join(home, configured[2:])
		}
		return filepath.Clean(configured)
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".jcode")
}

func jcodeRoots() []string {
	dir := jcodeDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "sessions")}
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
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
	for _, root := range jcodeRoots() {
		if count >= maxSessions {
			reportLimit("additional jcode sessions skipped")
			break
		}
		if parentInfo, perr := os.Lstat(filepath.Dir(root)); perr == nil {
			if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular jcode data root refused")
				continue
			}
		}
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "jcode session directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular jcode sessions root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "jcode session directory could not be read")
			continue
		}
		stop := false
		for _, entry := range entries {
			if stop {
				break
			}
			if count >= maxSessions {
				reportLimit("additional jcode sessions skipped")
				break
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
				continue
			}
			discovered++
			if discovered > maxDiscoveredFiles {
				reportLimit("additional jcode session files skipped")
				stop = true
				break
			}
			fp := filepath.Join(root, name)
			finfo, err := os.Lstat(fp)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "jcode session snapshot could not be inspected")
				}
				continue
			}
			if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular jcode session snapshot refused")
				continue
			}
			if finfo.Size() > maxSnapshotBytes {
				reportLimit("jcode session snapshot exceeds size limit")
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, diag)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			count++
			out = append(out, *sess)
		}
		if stop {
			continue
		}
	}
	return out, nil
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
	tool       string
	kind       string
	class      string
	callID     string
	turnID     string
	sourcePath string
	ts         time.Time
}

type jcodeResultInfo struct {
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
	callID  string
	outcome jcodeResultInfo
	ts      time.Time
	tsText  string
}

type actionBuilder struct {
	sessionID     string
	subAgentID    string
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

func newActionBuilder(sessionID, subAgentID, sourcePath, startedAt string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		subAgentID: subAgentID,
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
	b.diag.AddCount("parse-limit-reached", 1, "additional jcode actions skipped")
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "jcode session snapshot could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular jcode session snapshot refused")
		return nil
	}
	if info.Size() > maxSnapshotBytes {
		diag.AddCount("parse-limit-reached", 1, "jcode session snapshot exceeds size limit")
		return nil
	}
	data, err := sources.ReadFileBounded(fp, maxSnapshotBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "jcode session snapshot could not be read")
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-session-json", 1, "jcode session snapshot JSON is malformed")
		return nil
	}
	extID := strings.TrimSpace(jcodeString(doc["id"]))
	if extID == "" {
		extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "jcode session id missing")
		return nil
	}
	messages, ok := doc["messages"].([]any)
	if !ok {
		diag.AddCount("malformed-session-messages", 1, "jcode session messages missing or malformed")
		return nil
	}

	parentID := strings.TrimSpace(jcodeString(doc["parent_id"]))
	model := strings.TrimSpace(jcodeString(doc["model"]))
	providerKey := strings.TrimSpace(jcodeString(doc["provider_key"]))
	routeAPI := strings.TrimSpace(jcodeString(doc["route_api_method"]))
	subagent := jcodeSubagentRecord(doc)
	gitBranch := ""
	if envs, ok := doc["env_snapshots"].([]any); ok {
		for _, raw := range envs {
			env, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if git := sources.Sub(env, "working_git"); git != nil {
				if branch := strings.TrimSpace(jcodeString(git["branch"])); branch != "" {
					gitBranch = branch
				}
			}
		}
	}
	createdTm, _ := parseJcodeTime(doc["created_at"])
	updatedTm, _ := parseJcodeTime(doc["updated_at"])

	journalPath := journalPathForSnapshot(fp)
	if jinfo, jerr := os.Lstat(journalPath); jerr == nil {
		if jinfo.Mode()&os.ModeSymlink != 0 || !jinfo.Mode().IsRegular() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular jcode journal refused")
		} else if jinfo.Size() > maxJournalBytes {
			diag.AddCount("parse-limit-reached", 1, "jcode session journal exceeds size limit")
		} else {
			seenMsgIDs := map[string]bool{}
			for _, raw := range messages {
				if msg, ok := raw.(map[string]any); ok {
					if id := strings.TrimSpace(jcodeString(msg["id"])); id != "" {
						seenMsgIDs[id] = true
					}
				}
			}
			journalLimitHit := false
			_ = sources.EachLineWithDiagnostics(journalPath, diag, func(entry map[string]any) bool {
				if entry == nil {
					return true
				}
				meta := sources.Sub(entry, "meta")
				if meta != nil {
					if parentID == "" {
						if v := strings.TrimSpace(jcodeString(meta["parent_id"])); v != "" {
							parentID = v
						}
					}
					if jcodeSubagentRecord(meta) {
						subagent = true
					}
				}
				entryTm, _ := parseJcodeTime(meta["updated_at"])
				appended, _ := entry["append_messages"].([]any)
				if len(appended) == 0 {
					if !entryTm.IsZero() && !updatedTm.IsZero() && !entryTm.After(updatedTm) {
						return true
					}
				} else {
					allSeen := true
					for _, raw := range appended {
						msg, ok := raw.(map[string]any)
						if !ok {
							allSeen = false
							continue
						}
						id := strings.TrimSpace(jcodeString(msg["id"]))
						if id == "" || !seenMsgIDs[id] {
							allSeen = false
						}
					}
					if allSeen {
						return true
					}
				}
				for _, raw := range appended {
					msg, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					id := strings.TrimSpace(jcodeString(msg["id"]))
					if id != "" {
						if seenMsgIDs[id] {
							continue
						}
						seenMsgIDs[id] = true
					}
					if len(messages) < maxMessagesPerSes {
						messages = append(messages, msg)
					} else {
						journalLimitHit = true
					}
				}
				if meta != nil {
					if _, ok := meta["parent_id"]; ok {
						parentID = strings.TrimSpace(jcodeString(meta["parent_id"]))
					}
					if _, ok := meta["model"]; ok {
						model = strings.TrimSpace(jcodeString(meta["model"]))
					}
					if _, ok := meta["provider_key"]; ok {
						providerKey = strings.TrimSpace(jcodeString(meta["provider_key"]))
					}
					if _, ok := meta["route_api_method"]; ok {
						routeAPI = strings.TrimSpace(jcodeString(meta["route_api_method"]))
					}
					if !entryTm.IsZero() {
						updatedTm = entryTm
					}
				}
				return true
			})
			if journalLimitHit {
				diag.AddCount("parse-limit-reached", 1, "additional jcode messages skipped")
			}
		}
	} else if !os.IsNotExist(jerr) {
		diag.AddCount("unreadable-file", 1, "jcode session journal could not be inspected")
	}
	if len(messages) == 0 {
		return nil
	}

	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	var earliestMsg, latestMsg time.Time
	for _, raw := range messages {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tm, ok := parseJcodeTime(msg["timestamp"])
		if !ok || tm.IsZero() {
			continue
		}
		if earliestMsg.IsZero() || tm.Before(earliestMsg) {
			earliestMsg = tm
		}
		if latestMsg.IsZero() || tm.After(latestMsg) {
			latestMsg = tm
		}
	}
	baseStart := createdTm
	if baseStart.IsZero() || (!earliestMsg.IsZero() && earliestMsg.Before(baseStart)) {
		baseStart = earliestMsg
	}
	if baseStart.IsZero() {
		baseStart = updatedTm
	}
	if baseStart.IsZero() {
		baseStart = fileTm
	}
	if baseStart.IsZero() {
		diag.AddCount("malformed-session-header", 1, "jcode session timestamp missing")
		return nil
	}
	endTm := updatedTm
	if endTm.IsZero() || (!latestMsg.IsZero() && latestMsg.After(endTm)) {
		endTm = latestMsg
	}
	if endTm.IsZero() || endTm.Before(baseStart) {
		endTm = baseStart
	}

	startedAt := formatTS(baseStart)
	endedAt := formatTS(endTm)
	sessionID := sources.SessionID(slug, extID)
	subAgentID := ""
	if subagent {
		subAgentID = extID
	}
	b := newActionBuilder(sessionID, subAgentID, fp, startedAt, diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	sawContent := false
	provider := providerKey
	if provider == "" {
		provider = routeAPI
	}
	if provider == "" {
		provider = "jcode"
	}

	turnLimitReported := false
	for i, raw := range messages {
		if i >= maxMessagesPerSes {
			diag.AddCount("parse-limit-reached", 1, "additional jcode messages skipped")
			break
		}
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(jcodeString(msg["role"])))
		msgTm, hasTm := parseJcodeTime(msg["timestamp"])
		ts := ""
		if hasTm && !msgTm.IsZero() {
			ts = formatTS(msgTm)
		} else {
			ts = formatTS(baseStart.Add(time.Duration(i) * time.Millisecond))
			msgTm = baseStart.Add(time.Duration(i) * time.Millisecond)
		}
		blocks := jcodeMessageBlocks(msg["content"])
		displayRole := strings.ToLower(strings.TrimSpace(jcodeString(msg["display_role"])))
		hasToolResult := messageHasToolResult(blocks)
		if role == "user" && !hasToolResult && jcodePromptEligible(msg, displayRole, subagent) && !messageInjectedJcode(blocks) {
			for _, block := range blocks {
				if !jcodeTextBlockType(block) {
					continue
				}
				if jcodeHiddenFlags(block) {
					continue
				}
				cleaned := jcodeCleanPromptText(jcodeString(block["text"]))
				if cleaned == "" {
					continue
				}
				prompts.ScanText(cleaned)
				sawContent = true
			}
		}
		msgTurnID := strings.TrimSpace(jcodeString(msg["id"]))
		if msgTurnID == "" {
			msgTurnID = extID + ":msg:" + strconv.Itoa(i)
		}
		messageToolUses := 0
		for _, block := range blocks {
			switch strings.ToLower(strings.TrimSpace(jcodeString(block["type"]))) {
			case "text", "input_text":
				if role == "assistant" && strings.TrimSpace(jcodeString(block["text"])) != "" {
					sawContent = true
				}
			case "tool_use":
				if role != "assistant" {
					continue
				}
				name := strings.TrimSpace(jcodeString(block["name"]))
				if name == "" {
					diag.AddCount("malformed-session-entry", 1, "jcode tool_use missing name skipped")
					continue
				}
				sawContent = true
				messageToolUses++
				b.addCall(name, jcodeString(block["id"]), jcodeToolInput(name, block["input"]), msgTm, ts, msgTurnID)
			case "tool_result":
				if role != "user" {
					continue
				}
				sawContent = true
				id := firstNonEmptyTrim(
					jcodeString(block["tool_use_id"]), jcodeString(block["toolUseId"]),
					jcodeString(block["tool_call_id"]), jcodeString(block["toolCallId"]),
					jcodeString(block["call_id"]), jcodeString(block["callId"]),
					jcodeString(block["command_id"]), jcodeString(block["commandId"]),
				)
				if id == "" {
					diag.AddCount("malformed-session-entry", 1, "jcode tool_result missing call id skipped")
					continue
				}
				b.addResult(rawResult{
					callID:  id,
					outcome: inspectJcodeToolResult(block, msg),
					ts:      msgTm,
					tsText:  ts,
				})
			}
		}
		if role == "assistant" {
			if usage := sources.Sub(msg, "token_usage"); usage != nil {
				if len(turns) >= maxTurns {
					if !turnLimitReported {
						turnLimitReported = true
						diag.AddCount("parse-limit-reached", 1, "additional jcode usage turns skipped")
					}
				} else {
					t := contract.Turn{
						TurnID:           redact.Cap(msgTurnID, 200),
						TS:               ts,
						ModelProvider:    redact.Cap(redact.Text(provider), 200),
						ModelSlug:        redact.Cap(redact.Text(model), 200),
						InputTokens:      nonNeg(sources.Num(usage, "input_tokens")),
						OutputTokens:     nonNeg(sources.Num(usage, "output_tokens")),
						CacheReadTokens:  nonNeg(sources.Num(usage, "cache_read_input_tokens")),
						CacheWriteTokens: nonNeg(sources.Num(usage, "cache_creation_input_tokens")),
					}
					if messageToolUses > 0 {
						tc := messageToolUses
						t.ToolCallCount = &tc
					}
					turns = append(turns, t)
					sawContent = true
				}
			}
		}
	}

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
		GitBranch:         redact.Cap(gitBranch, 250),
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
		callID = "jcode:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	kind, class, input, signals := sources.Classify(jcodeToolName(name), rawInput)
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
	exit, decision := finalizeJcodeOutcome(meta.kind, rr.outcome)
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
	ts := rr.tsText
	if ts == "" {
		ts = formatTS(rr.ts)
	}
	if ts == "" {
		ts = b.startedAt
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

// ── content, args, and timestamp helpers ────────────────────────────

func jcodeToolName(name string) string {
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
	case "execute", "script", "bash", "shell", "terminal", "exec", "run", "run_command", "run_shell_command", "run_terminal_cmd", "shell_command":
		return "bash"
	case "create", "write", "write_file", "write_to_file", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "multiedit", "multi_edit", "edit_file", "str_replace", "strreplace", "replace", "delete":
		return "edit"
	case "ls", "glob", "list", "list_dir", "list_directory", "list_files", "find", "grep", "search", "sourcegraph":
		return "search"
	case "websearch", "web_search", "websearch_tool", "x_search", "xsearch", "webfetch", "web_fetch", "webfetch_tool",
		"fetch", "fetchurl", "fetch_url", "http_request", "read_url_content":
		return "fetch"
	case "read", "read_file", "read_many_files", "view", "cat", "readlints", "read_lints":
		return "read"
	case "task", "agent", "subagent", "delegate", "spawn_agent", "create_agent":
		return "agent"
	case "askuser", "ask_user", "question", "ask_question":
		return "askuser"
	}
	return trimmed
}

var jcodeSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "notebook_path",
	"notebookPath", "target_file", "targetFile", "url", "uri", "query", "queries", "search_term",
	"searchTerm", "pattern", "patterns", "regex", "include", "glob", "filePattern", "description",
	"name", "title", "id", "target", "agent_type", "agentType", "subagent_type", "subagentType",
	"server", "serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
	"skill", "skill_name", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "questionnaire", "question", "questions",
}

var jcodeMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func jcodeArgsMap(v any) (map[string]any, string) {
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

func jcodeScalarValue(v any) string {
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
		return firstNonEmptyTrim(jcodeString(x["question"]), jcodeString(x["text"]), jcodeString(x["value"]))
	case []any:
		for _, item := range x {
			if s := jcodeScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func jcodeScalarList(v any) []string {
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

func jcodeJoinCommandParts(parts []string) string {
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

func jcodeCommandValue(v any) string {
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
				if s := firstNonEmptyTrim(jcodeString(item["value"]), jcodeString(item["text"]), jcodeString(item["command"])); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		return jcodeJoinCommandParts(parts)
	case map[string]any:
		return jcodeCommandFromArgs(c)
	}
	return ""
}

func jcodeCommandFromArgs(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
		raw, ok := args[key]
		if !ok {
			continue
		}
		base := jcodeCommandValue(raw)
		if base == "" {
			continue
		}
		if extra := jcodeScalarList(args["args"]); len(extra) > 0 {
			return jcodeJoinCommandParts(append([]string{base}, extra...))
		}
		if extra := jcodeScalarList(args["argv"]); len(extra) > 0 {
			return jcodeJoinCommandParts(append([]string{base}, extra...))
		}
		return base
	}
	for _, key := range []string{"argv", "script", "code"} {
		if raw, ok := args[key]; ok {
			if s := jcodeCommandValue(raw); s != "" {
				return s
			}
		}
	}
	return ""
}

func jcodePatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func jcodeToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	cls := strings.ToLower(jcodeToolName(name))
	args, rawString := jcodeArgsMap(raw)
	if lower == "apply_patch" || lower == "applypatch" || lower == "patch" || cls == "apply_patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := jcodeScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := jcodePatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return jcodePatchHeaderPath(rawString)
	}
	if cls == "bash" {
		if args != nil {
			return jcodeCommandFromArgs(args)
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
			if s := jcodeScalarValue(args[key]); s != "" {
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
	case lower == "grep" || lower == "search" || lower == "sourcegraph":
		return get("patterns", "pattern", "query", "regex", "path", "glob", "include", "directory")
	case lower == "websearch" || lower == "web_search" || lower == "websearch_tool" || lower == "x_search" || lower == "xsearch" ||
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
		for _, key := range jcodeMCPSafeKeys {
			if s := jcodeScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input", "mcp_tool_arguments", "mcpToolArguments", "tool_arguments", "toolArguments"} {
			if nested, _ := jcodeArgsMap(args[container]); nested != nil {
				for _, key := range jcodeMCPSafeKeys {
					if s := jcodeScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range jcodeSafeInputKeys {
		if s := jcodeScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func jcodeArgsInput(v any) string {
	return jcodeToolInput("", v)
}

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, raw := range t {
			switch item := raw.(type) {
			case string:
				b.WriteString(item)
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(jcodeString(item["type"])))
				if typ == "" || typ == "text" || typ == "input_text" || typ == "output_text" {
					b.WriteString(jcodeString(item["text"]))
				}
			}
		}
		return b.String()
	case map[string]any:
		if s := jcodeString(t["text"]); s != "" {
			return s
		}
		return jcodeString(t["content"])
	}
	return ""
}

func jcodeMessageBlocks(content any) []map[string]any {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": v}}
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, raw := range v {
			switch item := raw.(type) {
			case map[string]any:
				out = append(out, item)
			case string:
				if strings.TrimSpace(item) != "" {
					out = append(out, map[string]any{"type": "text", "text": item})
				}
			}
		}
		return out
	case map[string]any:
		return []map[string]any{v}
	}
	return nil
}

func messageHasToolResult(blocks []map[string]any) bool {
	for _, block := range blocks {
		if strings.EqualFold(strings.TrimSpace(jcodeString(block["type"])), "tool_result") {
			return true
		}
	}
	return false
}

func jcodeTextBlockType(block map[string]any) bool {
	typ := strings.ToLower(strings.TrimSpace(jcodeString(block["type"])))
	return typ == "text" || typ == "input_text"
}

func messageInjectedJcode(blocks []map[string]any) bool {
	firstText := ""
	for _, block := range blocks {
		if !jcodeTextBlockType(block) {
			continue
		}
		text := jcodeString(block["text"])
		if strings.HasPrefix(strings.TrimSpace(text), "[Scheduled task]\n") {
			return true
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		if firstText == "" {
			firstText = text
		}
	}
	if firstText == "" {
		return false
	}
	trimmedStart := strings.TrimLeft(firstText, " \t\r\n")
	if strings.HasPrefix(trimmedStart, "[Scheduled task]\n") ||
		strings.HasPrefix(trimmedStart, "🐝 **Swarm await finished**") ||
		strings.HasPrefix(trimmedStart, "Swarm wait ") && swarmWaitRe.MatchString(trimmedStart) ||
		strings.HasPrefix(firstText, "\u200b\u200bswarm-tldr:") ||
		strings.HasPrefix(firstText, "Agent ") && jcodeCompletionEnvelope(firstText) ||
		strings.HasPrefix(firstText, "DM from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "DM from ")) ||
		strings.HasPrefix(firstText, "Cross-swarm DM from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "Cross-swarm DM from ")) ||
		strings.HasPrefix(firstText, "broadcast from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "broadcast from ")) ||
		channelFromRe.MatchString(firstText) ||
		strings.HasPrefix(firstText, "⚠ File activity: ") ||
		strings.HasPrefix(firstText, "⚠️ File activity: ") ||
		isJcodeBackgroundTaskEnvelope(firstText) ||
		strings.HasPrefix(firstText, "[auto] Your session was interrupted by a server reload while a tool was running.") {
		return true
	}
	return false
}

func jcodeSubagentRecord(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{"is_subagent", "isSubagent", "subagent", "is_worker", "isWorker", "isInterAgent", "is_inter_agent"} {
		if truthyJcode(m[key]) {
			return true
		}
	}
	for _, key := range []string{"session_kind", "sessionKind", "session_type", "sessionType", "agent_type", "agentType", "display_role", "displayRole", "kind", "role"} {
		switch strings.ToLower(strings.TrimSpace(jcodeString(m[key]))) {
		case "task", "subagent", "sub_agent", "child", "worker", "agent", "background":
			return true
		}
	}
	return false
}

func jcodeHiddenFlags(m map[string]any) bool {
	if m == nil {
		return false
	}
	if strings.TrimSpace(jcodeString(m["visibility"])) != "" {
		return true
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "is_auto_generated",
	} {
		if truthyJcode(m[key]) {
			return true
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyJcode(v) {
			return true
		}
	}
	return false
}

func jcodePromptEligible(msg map[string]any, displayRole string, subagent bool) bool {
	if msg == nil || subagent {
		return false
	}
	if displayRole != "" && displayRole != "jarvis_user" && displayRole != "user" && displayRole != "human" {
		return false
	}
	if jcodeHiddenFlags(msg) {
		return false
	}
	if strings.TrimSpace(jcodeString(msg["customType"])) != "" || strings.TrimSpace(jcodeString(msg["custom_type"])) != "" {
		return false
	}
	if v, exists := msg["sender"]; exists && v != nil {
		return false
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hookEvent"} {
		if strings.TrimSpace(jcodeString(msg[key])) != "" {
			return false
		}
	}
	if truthyJcode(msg["hook"]) {
		return false
	}
	for _, key := range []string{"isSubagent", "is_subagent", "subagent", "isInterAgent", "is_inter_agent"} {
		if truthyJcode(msg[key]) {
			return false
		}
	}
	for _, key := range []string{"sessionKind", "session_kind", "sessionType", "session_type", "agentType", "agent_type"} {
		switch strings.ToLower(strings.TrimSpace(jcodeString(msg[key]))) {
		case "task", "subagent", "sub_agent", "child", "worker", "agent", "background":
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(jcodeString(msg["userMessageSource"]))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(jcodeString(msg["source"]))); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "context", "rules", "wiki",
			"readiness", "injected", "task", "memory", "compaction", "summary":
			return false
		}
	}
	for _, key := range []string{"userType", "user_type"} {
		if ut := strings.ToLower(strings.TrimSpace(jcodeString(msg[key]))); ut != "" {
			switch ut {
			case "external", "human", "user", "web", "desktop", "cli", "local":
			default:
				return false
			}
		}
	}
	return true
}

func jcodeCleanPromptText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "<questionnaire-response") ||
		strings.Contains(lower, "<permission-response") ||
		strings.Contains(lower, "<task-report") {
		return ""
	}
	cleaned := jcodeStripReminderBlocks(raw)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || jcodeLooksRawJSON(cleaned) {
		return ""
	}
	return cleaned
}

func jcodeStripReminderBlocks(text string) string {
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
		for _, name := range jcodeReminderBlocks {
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

func jcodeLooksRawJSON(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var parsed any
	return json.Unmarshal([]byte(t), &parsed) == nil
}

func jcodeCompletionEnvelope(text string) bool {
	rest := strings.TrimPrefix(text, "Agent ")
	intro, details, ok := strings.Cut(rest, "\n\n")
	if !ok || strings.ContainsAny(intro, "\r\n") {
		return false
	}
	matchedSuffix := false
	for _, suffix := range completionIntro {
		if strings.HasSuffix(intro, suffix) {
			matchedSuffix = true
			break
		}
	}
	if !matchedSuffix {
		return false
	}
	for _, prefix := range completionDetails {
		if strings.HasPrefix(details, prefix) {
			return true
		}
	}
	return false
}

func jcodeSenderEnvelope(rest string) bool {
	sender, _, ok := strings.Cut(rest, ": ")
	return ok && sender != "" && !strings.ContainsAny(sender, " \t\r\n")
}

func isJcodeBackgroundTaskEnvelope(text string) bool {
	if !strings.HasPrefix(text, "**Background task") {
		return false
	}
	first, _, _ := strings.Cut(text, "\n")
	for _, prefix := range []string{
		"**Background task** `",
		"**Background task progress** `",
		"**Background task stalled** `",
		"**Background task started** `",
	} {
		if strings.HasPrefix(first, prefix) {
			rest := strings.TrimPrefix(first, prefix)
			id, tail, ok := strings.Cut(rest, "` · `")
			if !ok || id == "" {
				return false
			}
			tool, _, ok := strings.Cut(tail, "`")
			return ok && tool != ""
		}
	}
	return false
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

func truthyJcode(v any) bool {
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

func jcodeMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func jcodeInt64Value(v any) (int64, bool) {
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
		if f, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil {
			return jcodeInt64Value(f)
		}
	}
	return 0, false
}

func jcodeFloatValue(v any) (float64, bool) {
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

func clampInt32Jcode(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func jcodeStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstNonEmptyTrim(jcodeString(x["status"]), jcodeString(x["state"]), jcodeString(x["value"]), jcodeString(x["name"]), jcodeString(x["type"]))
	}
	return ""
}

func applyJcodeStatus(info *jcodeResultInfo, raw string) {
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

func applyJcodeAcknowledgement(info *jcodeResultInfo, raw string) {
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

func scanJcodeOutcome(v any, info *jcodeResultInfo, depth int, nodes *int) {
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
			if lk == "messages" {
				continue
			}
			raw := t[key]
			switch lk {
			case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
				if n, ok := intValueJcode(raw); ok && info.explicitExit == nil {
					cv := n
					info.explicitExit = &cv
				}
			case "durationms", "duration_ms", "elapsedms", "elapsed_ms", "totaldurationms", "total_duration_ms",
				"walltimems", "wall_time_ms", "tooldurationms", "tool_duration_ms":
				if n, ok := jcodeInt64Value(raw); ok && n >= 0 && n <= maxDurationMS && info.explicitDuration == nil {
					dv := n
					info.explicitDuration = &dv
				}
			case "durationseconds", "duration_seconds", "duration_s", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
				if f, ok := jcodeFloatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS && info.explicitDuration == nil {
						dv := ms
						info.explicitDuration = &dv
					}
				}
			case "iserror", "is_error", "haserror", "has_error":
				if truthyJcode(raw) {
					info.hasError = true
				}
			case "error", "failure", "spawnerror", "spawn_error":
				if truthyJcode(raw) || jcodeMapValue(raw) != nil {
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
				if truthyJcode(raw) || jcodeMapValue(raw) != nil {
					info.denied = true
				}
			case "decision", "permissiondecision", "permission_decision":
				l := strings.ToLower(jcodeStatusString(raw))
				if strings.Contains(l, "deny") || strings.Contains(l, "denied") || strings.Contains(l, "reject") || strings.Contains(l, "decline") {
					info.denied = true
				}
			case "cancelled", "canceled", "aborted", "interrupted":
				if truthyJcode(raw) || jcodeMapValue(raw) != nil {
					info.cancelled = true
				}
			case "timedout", "timed_out", "timeout":
				if truthyJcode(raw) || jcodeMapValue(raw) != nil {
					info.timedOut = true
				}
			case "background", "isbackground", "is_background", "runinbackground", "run_in_background", "backgrounded":
				if truthyJcode(raw) || jcodeMapValue(raw) != nil {
					info.background = true
				}
			case "status", "outcome", "state":
				if s := jcodeStatusString(raw); s != "" {
					applyJcodeStatus(info, s)
				}
			case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
				if s := jcodeStatusString(raw); s != "" {
					applyJcodeAcknowledgement(info, s)
				}
			}
			switch raw.(type) {
			case map[string]any, []any:
				scanJcodeOutcome(raw, info, depth+1, nodes)
			}
		}
	case []any:
		for _, item := range t {
			scanJcodeOutcome(item, info, depth+1, nodes)
		}
	}
}

func intValueJcode(v any) (int, bool) {
	n, ok := jcodeInt64Value(v)
	if !ok || n < math.MinInt32 || n > math.MaxInt32 {
		return 0, false
	}
	return int(n), true
}

func jcodeAppendText(b *strings.Builder, v any, depth int) {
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
			jcodeAppendText(b, item, depth+1)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "resultDisplay", "output", "message", "error", "stdout", "stderr", "result"} {
			if raw, ok := x[key]; ok {
				jcodeAppendText(b, raw, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
}

func jcodeResultText(block, msg map[string]any) string {
	var b strings.Builder
	if block != nil {
		jcodeAppendText(&b, block["content"], 0)
		for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay"} {
			jcodeAppendText(&b, block[key], 0)
		}
	}
	if msg != nil {
		for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay"} {
			jcodeAppendText(&b, msg[key], 0)
		}
		if tur := sources.Sub(msg, "toolUseResult"); tur != nil {
			for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay", "result"} {
				jcodeAppendText(&b, tur[key], 0)
			}
		}
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func applyJcodeTextMarkers(info *jcodeResultInfo, text string) {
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

func inspectJcodeToolResult(block, msg map[string]any) jcodeResultInfo {
	info := jcodeResultInfo{}
	nodes := 0
	scanJcodeOutcome(block, &info, 0, &nodes)
	if msg != nil {
		scanJcodeOutcome(msg, &info, 0, &nodes)
	}
	info.text = jcodeResultText(block, msg)
	applyJcodeTextMarkers(&info, info.text)
	return info
}

func jcodeLastExitCode(text string) (int, bool) {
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

func jcodeNoExitAcknowledgement(lower string) bool {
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

func finalizeJcodeOutcome(kind string, info jcodeResultInfo) (*int, string) {
	decision := ""
	if info.denied {
		decision = "deny"
	}
	var exit *int
	if info.explicitExit != nil {
		exit = clampInt32Jcode(*info.explicitExit)
	}
	if exit == nil {
		if info.denied {
			v := 1
			exit = &v
		} else if info.timedOut || info.cancelled || info.background || info.inProgress {
			exit = nil
		} else if kind == "bash" {
			if code, ok := jcodeLastExitCode(info.text); ok {
				exit = clampInt32Jcode(code)
			} else if jcodeNoExitAcknowledgement(strings.ToLower(info.text)) {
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

func exitCodeFromOutput(text string) (int, bool) {
	return jcodeLastExitCode(text)
}

func jcodeString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func jcodeUint(v any) (uint64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) || n > math.MaxInt64 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return uint64(i), true
		}
	}
	return 0, false
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func journalPathForSnapshot(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".json") {
		return path[:len(path)-len(".json")] + ".journal.jsonl"
	}
	return strings.TrimSuffix(path, filepath.Ext(path)) + ".journal.jsonl"
}

func parseJcodeTime(v any) (time.Time, bool) {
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
