// Package trae reads Trae CLI (traex / traecli 2.0) rollout JSONL sessions
// under ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions/YYYY/MM/DD and
// archived_sessions/.
//
// Rollouts are Codex-family JSONL with Trae-specific behavior that matters for
// forensics:
//   - Trae writes runtime injections as response_item role=user messages, so
//     those records alone are never prompt evidence. Prompt-secret scanning is
//     limited to event_msg user_message, event_msg item_completed UserMessage,
//     history_mutation display_completions UserMessage, or raw history_mutation
//     user items carrying the runtime's user.text provenance metadata.
//     Legacy no-turn-id / item_completed prompt mirrors are read once (same
//     text + turn id, or same text within five seconds when one side has no
//     id); identical words in a later turn remain separate prompts.
//   - Append-only history_mutation records carry function/custom tool calls
//     and their outputs (array output blocks are flattened for exit-code
//     parsing). A call read from both history_mutation and response_item is
//     emitted once by call_id; operation "replace" replays existing history and
//     is skipped.
//   - Turns come from event_msg token_count and Trae's token_usage_record
//     events (response_id deduped; cached input split out of input). Sessions
//     without usage records still emit a zero-token session_rollup turn.
//   - Subagent and fork lineage comes from session_meta source.subagent /
//     forked_from_id. Filenames encode the stable thread id before any resumed
//     segment suffix (`_<turn-id>`), used when session_meta lacks an id.
//
// Symlinked rollouts are refused and malformed JSONL emits content-free
// diagnostics. Prompt text and tool output are scanned in memory only and
// never emitted.
package trae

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

const slug = "trae"

const (
	maxSessions       = 2000
	maxTurns          = 2000
	maxActions        = 5000
	maxRawEvents      = 20_000
	maxDurationMS     = 31_536_000_000
	maxTranscriptSize = 64 * 1024 * 1024
	maxWalkDepth      = 6
	maxResultText     = 256 * 1024
	promptPairWindow  = 5 * time.Second
	rolloutFileSuffix = ".jsonl"
)

var (
	rolloutSessionRe = regexp.MustCompile(`(?i)^rollout-.*-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?\.jsonl(?:\.zst)?$`)
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code|exit code is)\s*[:=]?\s*(-?\d+)`)

	traeReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system-alert", "system_alert", "local-command", "local-command-stdout", "local-command-stderr",
		"command-name", "command-message", "command-args", "environment_context",
		"environment_context", "environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "memory", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info", "project_layout",
		"files", "folders", "external_links", "skill", "skills", "timestamp",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range traeRoots() {
		if realDir(root.path) {
			return true
		}
	}
	return false
}

type traeRoot struct {
	path     string
	archived bool
}

func traeCLIDir() string {
	home, _ := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("TRAECLI_HOME")); configured != "" {
		return filepath.Clean(expandHomePath(configured, home))
	}
	if configured := strings.TrimSpace(os.Getenv("TRAE_HOME")); configured != "" {
		return filepath.Join(filepath.Clean(expandHomePath(configured, home)), "cli")
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".trae", "cli")
}

func traeRoots() []traeRoot {
	cli := traeCLIDir()
	if cli == "" {
		return nil
	}
	return []traeRoot{
		{path: filepath.Join(cli, "sessions"), archived: false},
		{path: filepath.Join(cli, "archived_sessions"), archived: true},
	}
}

func expandHomePath(path, home string) string {
	if path == "~" && home != "" {
		return home
	}
	if home != "" && (strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`)) {
		return filepath.Join(home, path[2:])
	}
	return path
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	var out []contract.Session
	seenLive := map[string]bool{}
	seenArchived := map[string]bool{}
	count := 0
	for _, root := range traeRoots() {
		if count >= maxSessions {
			diag.AddCount("session-limit-reached", 1, "additional trae sessions skipped")
			break
		}
		info, err := os.Lstat(root.path)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "trae sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-trae-artifact", 1, "symlinked or non-regular trae sessions root refused")
			continue
		}
		for _, fp := range walkTraeSessionFiles(root.path, diag) {
			if count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional trae sessions skipped")
				break
			}
			fileInfo, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "trae session artifact could not be inspected")
				continue
			}
			if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				diag.AddCount("unsafe-trae-artifact", 1, "symlinked or non-regular trae rollout refused")
				continue
			}
			if opts.SinceMillis > 0 && fileInfo.ModTime().UnixMilli() < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(fp), ".zst") && !strings.HasSuffix(strings.ToLower(fp), ".zstd") &&
				!strings.HasSuffix(strings.ToLower(fp), rolloutFileSuffix) {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if root.archived {
				if seenLive[key] || seenArchived[key] {
					continue
				}
				seenArchived[key] = true
			} else if key != "" {
				seenLive[key] = true
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			count++
			out = append(out, *sess)
		}
	}
	return out, nil
}

func isTraeSessionFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func walkTraeSessionFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "trae sessions directory could not be read")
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
				diag.AddCount("unreadable-file", 1, "trae session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-trae-artifact", 1, "symlinked trae session artifact refused")
				continue
			}
			if info.IsDir() {
				if isTraeSessionFile(name) {
					diag.AddCount("unsafe-trae-artifact", 1, "non-regular trae session artifact refused")
					continue
				}
				walk(fp, depth+1)
				continue
			}
			if !isTraeSessionFile(name) {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-trae-artifact", 1, "non-regular trae session artifact refused")
				continue
			}
			if len(out) >= maxSessions+1 {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional trae session files skipped")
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

// ── session parsing ─────────────────────────────────────────────────

type rawCall struct {
	name   string
	callID string
	input  string
	turnID string
	ts     string
	tsTime time.Time
}

type rawResult struct {
	callID           string
	output           string
	exit             *int
	explicitDuration *int64
	turnID           string
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	success          bool
	ts               string
	tsTime           time.Time
}

type rawOutcome struct {
	id   string
	exit int
}

type rawEvent struct {
	typ     string // call | result | outcome
	call    rawCall
	result  rawResult
	outcome rawOutcome
}

type promptRef struct {
	text   string
	turnID string
	ts     time.Time
}

type parserState struct {
	externalID    string
	parentID      string
	provider      string
	model         string
	gitBranch     string
	isSubagent    bool
	sawMeta       bool
	sawContent    bool
	startedAt     string
	endedAt       string
	currentTurnID string
	minTm         time.Time
	maxTm         time.Time
	lastTsText    string
	lastTm        time.Time
	fileTm        time.Time
	fallbackID    string
	turns         []contract.Turn
	rawEvents     []rawEvent
	prompts       []promptRef
	scanner       *sources.PromptScanner
	diag          *sources.Diagnostics
	tcIdx         int
	usageIdx      int
	seenResp      map[string]bool
	limitReported bool
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "trae session artifact could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-trae-artifact", 1, "symlinked or non-regular trae rollout refused")
		return nil
	}
	if info.Size() > maxTranscriptSize && !strings.HasSuffix(strings.ToLower(fp), ".zst") &&
		!strings.HasSuffix(strings.ToLower(fp), ".zstd") {
		diag.AddCount("parse-limit-reached", 1, "trae session artifact exceeds size limit")
		return nil
	}
	fileTm := info.ModTime().UTC()
	st := &parserState{
		fallbackID: fallbackSessionID(fp),
		fileTm:     fileTm,
		scanner:    sources.NewPromptScanner(),
		diag:       diag,
		seenResp:   map[string]bool{},
	}

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		st.processRecord(m)
		return true
	})

	extID := strings.TrimSpace(st.externalID)
	if extID == "" {
		extID = strings.TrimSpace(st.fallbackID)
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "trae session id missing")
		return nil
	}
	if !st.sawContent && len(st.rawEvents) == 0 && len(st.turns) == 0 {
		return nil
	}
	startedAt := ""
	endedAt := ""
	if !st.minTm.IsZero() {
		startedAt = formatTS(st.minTm)
	}
	if !st.maxTm.IsZero() {
		endedAt = formatTS(st.maxTm)
	}
	if startedAt == "" && !fileTm.IsZero() {
		startedAt = formatTS(fileTm)
	}
	if startedAt == "" {
		diag.AddCount("malformed-session-header", 1, "trae session timestamp missing")
		return nil
	}
	if endedAt == "" {
		endedAt = startedAt
	}

	sessionID := sources.SessionID(slug, extID)
	subAgentActionID := ""
	if st.isSubagent {
		subAgentActionID = extID
	}
	b := newActionBuilder(sessionID, fp, startedAt, diag, subAgentActionID)
	for _, ev := range st.rawEvents {
		if ev.typ == "outcome" {
			b.rememberOutcome(ev.outcome)
		}
	}
	for _, ev := range st.rawEvents {
		switch ev.typ {
		case "call":
			b.addCall(ev.call)
		case "result":
			b.addResult(ev.result)
		}
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}

	provider := strings.TrimSpace(st.provider)
	if provider == "" {
		provider = "trae"
	}
	turns := st.turns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(st.model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		diag.AddCount("parse-limit-reached", 1, "additional trae usage turns skipped")
		turns = turns[:maxTurns]
	}

	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		GitBranch:         redact.Cap(st.gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     st.scanner.Hits(),
	}
	if st.parentID != "" && st.parentID != extID {
		sess.ParentSessionID = sources.SessionID(slug, st.parentID)
	}
	if st.isSubagent {
		sess.SubAgentID = redact.Cap(extID, 200)
	}
	return sess
}

func (st *parserState) label() string {
	if st.externalID != "" {
		return st.externalID
	}
	if st.fallbackID != "" {
		return st.fallbackID
	}
	return "trae"
}

func (st *parserState) processRecord(m map[string]any) {
	recTm, hasTm := parseTimeValue(m["timestamp"])
	tsText := ""
	if hasTm && !recTm.IsZero() {
		tsText = formatTS(recTm)
		st.lastTm = recTm
		st.lastTsText = tsText
		if st.minTm.IsZero() || recTm.Before(st.minTm) {
			st.minTm = recTm
		}
		if st.maxTm.IsZero() || recTm.After(st.maxTm) {
			st.maxTm = recTm
		}
	} else {
		tsText = st.lastTsText
	}
	promptTm := recTm
	if promptTm.IsZero() {
		promptTm = st.lastTm
	}
	if promptTm.IsZero() {
		promptTm = st.fileTm
	}
	tsTime := recTm
	if tsTime.IsZero() {
		tsTime = st.fileTm
	}
	typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	payload := sources.Sub(m, "payload")
	switch typ {
	case "session_meta":
		st.processSessionMeta(payload)
	case "turn_context":
		if payload != nil {
			if turn := strings.TrimSpace(sources.Str(payload, "turn_id")); turn != "" {
				st.currentTurnID = turn
			}
			if model := strings.TrimSpace(sources.Str(payload, "model")); model != "" {
				st.model = model
			}
			if provider := strings.TrimSpace(sources.Str(payload, "model_provider")); provider != "" {
				st.provider = provider
			}
		}
	case "event_msg":
		st.processEventMsg(m, payload, tsText, promptTm)
	case "response_item":
		if payload != nil && strings.TrimSpace(sources.Str(m, "turn_id")) != "" && strings.TrimSpace(sources.Str(payload, "turn_id")) == "" {
			payload["turn_id"] = strings.TrimSpace(sources.Str(m, "turn_id"))
		}
		st.processResponseItem(m, payload, tsText, tsTime)
	case "history_mutation":
		st.processHistoryMutation(m, payload, tsText, tsTime, promptTm)
	case "token_usage_record":
		st.processTokenUsage(payload, tsText)
	}
}

func (st *parserState) processSessionMeta(payload map[string]any) {
	if st.sawMeta || payload == nil {
		return
	}
	st.sawMeta = true
	if id := strings.TrimSpace(sources.Str(payload, "id")); id != "" {
		st.externalID = id
	}
	if git := sources.Sub(payload, "git"); git != nil {
		st.gitBranch = strings.TrimSpace(sources.Str(git, "branch"))
	}
	if provider := strings.TrimSpace(sources.Str(payload, "model_provider")); provider != "" {
		st.provider = provider
	}
	if source := sources.Sub(payload, "source"); source != nil {
		if sub := sources.Sub(source, "subagent"); sub != nil {
			st.isSubagent = true
			if spawn := sources.Sub(sub, "thread_spawn"); spawn != nil {
				if parent := strings.TrimSpace(sources.Str(spawn, "parent_thread_id")); parent != "" {
					st.parentID = parent
				}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "thread_source")), "subagent") {
		st.isSubagent = true
	}
	if st.parentID == "" {
		if parent := strings.TrimSpace(sources.Str(payload, "forked_from_id")); parent != "" {
			st.parentID = parent
		}
	}
	if st.parentID == "" {
		if parent := strings.TrimSpace(sources.Str(payload, "parent_thread_id")); parent != "" {
			st.parentID = parent
		}
	}
}

func traePayloadTurnID(payload map[string]any, fallback string) string {
	if payload == nil {
		return fallback
	}
	if turn := strings.TrimSpace(sources.Str(payload, "turn_id")); turn != "" {
		return turn
	}
	if turn := strings.TrimSpace(sources.Str(payload, "turnId")); turn != "" {
		return turn
	}
	if meta := sources.Sub(payload, "internal_chat_message_metadata_passthrough"); meta != nil {
		if turn := strings.TrimSpace(sources.Str(meta, "turn_id")); turn != "" {
			return turn
		}
	}
	return fallback
}

func (st *parserState) processEventMsg(rec, payload map[string]any, tsText string, promptTm time.Time) {
	if payload == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(payload, "type"))) {
	case "user_message":
		text := sources.Str(payload, "message")
		if strings.TrimSpace(text) != "" {
			st.sawContent = true
		}
		turnID := traePayloadTurnID(payload, st.currentTurnID)
		if !st.isSubagent && traePromptEligible(rec, payload) {
			st.acceptPrompt(text, turnID, promptTm)
		}
	case "item_completed":
		if threadID := strings.TrimSpace(sources.Str(payload, "thread_id")); threadID != "" &&
			st.externalID != "" && !strings.EqualFold(threadID, st.externalID) {
			return
		}
		item := sources.Sub(payload, "item")
		if item == nil {
			return
		}
		turnID := traePayloadTurnID(payload, st.currentTurnID)
		switch strings.ToLower(strings.TrimSpace(sources.Str(item, "type"))) {
		case "usermessage":
			text := itemUserText(item)
			if strings.TrimSpace(text) != "" {
				st.sawContent = true
			}
			if !st.isSubagent && traePromptEligible(rec, payload, item) {
				st.acceptPrompt(text, turnID, promptTm)
			}
		case "agentmessage":
			if strings.TrimSpace(itemAgentText(item)) != "" {
				st.sawContent = true
			}
		case "commandexecution", "filechange", "mcptoolcall":
			id := strings.TrimSpace(sources.Str(item, "id"))
			if id == "" {
				return
			}
			if code, ok := toolOutcomeExit(item); ok {
				st.recordEvent(rawEvent{typ: "outcome", outcome: rawOutcome{id: id, exit: code}})
			}
		}
	case "token_count":
		info := sources.Sub(payload, "info")
		last := sources.Sub(info, "last_token_usage")
		if last == nil {
			return
		}
		in := sources.Num(last, "input_tokens")
		cached := sources.Num(last, "cached_input_tokens")
		out := sources.Num(last, "output_tokens")
		if in == 0 && out == 0 {
			return
		}
		if cached > in {
			cached = in
		}
		turnID := st.label() + ":tc:" + strconv.Itoa(st.tcIdx)
		st.tcIdx++
		st.addUsageTurn(turnID, tsText, in-cached, out, cached, 0)
	case "agent_message":
		if strings.TrimSpace(sources.Str(payload, "message")) != "" {
			st.sawContent = true
		}
	case "task_complete", "turn_aborted":
		st.sawContent = true
	}
}

func (st *parserState) processResponseItem(rec, payload map[string]any, tsText string, tsTime time.Time) {
	if payload == nil {
		return
	}
	turnID := traePayloadTurnID(payload, st.currentTurnID)
	switch strings.ToLower(strings.TrimSpace(sources.Str(payload, "type"))) {
	case "function_call", "custom_tool_call":
		name := strings.TrimSpace(sources.Str(payload, "name"))
		if name == "" {
			return
		}
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			callID = strings.TrimSpace(sources.Str(payload, "id"))
		}
		var rawInput any
		if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "type")), "custom_tool_call") {
			rawInput = payload["input"]
			if rawInput == nil {
				rawInput = payload["arguments"]
			}
		} else {
			rawInput = payload["arguments"]
			if rawInput == nil {
				rawInput = payload["input"]
			}
		}
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: name, callID: callID, input: traeArgsInput(name, rawInput), turnID: turnID, ts: tsText, tsTime: tsTime,
		}})
	case "function_call_output", "custom_tool_call_output":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			callID = strings.TrimSpace(sources.Str(payload, "id"))
		}
		if callID == "" {
			return
		}
		rr := traeInspectResult(rec, payload, nil, callID, payload["output"], tsText, tsTime, turnID)
		st.recordEvent(rawEvent{typ: "result", result: rr})
	case "local_shell_call":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			callID = strings.TrimSpace(sources.Str(payload, "id"))
		}
		rawInput := payload["action"]
		if rawInput == nil {
			rawInput = payload["input"]
		}
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: "local_shell", callID: callID, input: traeArgsInput("local_shell", rawInput), turnID: turnID, ts: tsText, tsTime: tsTime,
		}})
	case "message":
		if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "role")), "assistant") {
			if strings.TrimSpace(anyContentText(payload["content"])) != "" {
				st.sawContent = true
			}
		}
	}
}

func (st *parserState) processHistoryMutation(rec, payload map[string]any, tsText string, tsTime, promptTm time.Time) {
	if payload == nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(sources.Str(payload, "operation")), "append") {
		return
	}
	if v, ok := payload["version"]; ok && v != nil {
		if n, ok := signedInt(v); ok && n > 1 {
			return
		}
	}
	turnID := traePayloadTurnID(payload, st.currentTurnID)
	if comps, ok := payload["display_completions"].([]any); ok {
		for _, raw := range comps {
			comp, ok := raw.(map[string]any)
			if !ok || turnID == "" {
				continue
			}
			compTurn := strings.TrimSpace(sources.Str(comp, "turn_id"))
			if compTurn == "" || compTurn != turnID {
				continue
			}
			if threadID := strings.TrimSpace(sources.Str(comp, "thread_id")); threadID != "" &&
				st.externalID != "" && !strings.EqualFold(threadID, st.externalID) {
				continue
			}
			item := sources.Sub(comp, "item")
			if item == nil || !strings.EqualFold(strings.TrimSpace(sources.Str(item, "type")), "UserMessage") {
				continue
			}
			text := itemUserText(item)
			if strings.TrimSpace(text) != "" {
				st.sawContent = true
			}
			if !st.isSubagent && traePromptEligible(rec, payload, comp, item) {
				st.acceptPrompt(text, turnID, promptTm)
			}
		}
	}
	items, ok := payload["items"].([]any)
	if !ok {
		return
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(sources.Str(item, "type"))) {
		case "message":
			role := strings.ToLower(strings.TrimSpace(sources.Str(item, "role")))
			if role == "user" {
				meta := sources.Sub(item, "internal_chat_message_metadata_passthrough")
				if meta != nil && turnID != "" &&
					strings.TrimSpace(sources.Str(meta, "turn_id")) == turnID &&
					kindsContain(meta["content_item_kinds"], "user.text") {
					text := userContentText(item["content"])
					if strings.TrimSpace(text) != "" {
						st.sawContent = true
					}
					if !st.isSubagent && traePromptEligible(rec, payload, item, meta) {
						st.acceptPrompt(text, turnID, promptTm)
					}
				}
			} else if role == "assistant" && strings.TrimSpace(anyContentText(item["content"])) != "" {
				st.sawContent = true
			}
		case "function_call", "custom_tool_call":
			name := strings.TrimSpace(sources.Str(item, "name"))
			if name == "" {
				continue
			}
			callID := strings.TrimSpace(sources.Str(item, "call_id"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(item, "id"))
			}
			var rawInput any
			if strings.EqualFold(strings.TrimSpace(sources.Str(item, "type")), "custom_tool_call") {
				rawInput = item["input"]
				if rawInput == nil {
					rawInput = item["arguments"]
				}
			} else {
				rawInput = item["arguments"]
				if rawInput == nil {
					rawInput = item["input"]
				}
			}
			itemTurn := traePayloadTurnID(item, turnID)
			st.recordEvent(rawEvent{typ: "call", call: rawCall{
				name: name, callID: callID, input: traeArgsInput(name, rawInput), turnID: itemTurn, ts: tsText, tsTime: tsTime,
			}})
		case "function_call_output", "custom_tool_call_output":
			callID := strings.TrimSpace(sources.Str(item, "call_id"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(item, "id"))
			}
			if callID == "" {
				continue
			}
			itemTurn := traePayloadTurnID(item, turnID)
			rr := traeInspectResult(rec, payload, item, callID, item["output"], tsText, tsTime, itemTurn)
			st.recordEvent(rawEvent{typ: "result", result: rr})
		case "local_shell_call":
			callID := strings.TrimSpace(sources.Str(item, "call_id"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(item, "id"))
			}
			rawInput := item["action"]
			if rawInput == nil {
				rawInput = item["input"]
			}
			itemTurn := traePayloadTurnID(item, turnID)
			st.recordEvent(rawEvent{typ: "call", call: rawCall{
				name: "local_shell", callID: callID, input: traeArgsInput("local_shell", rawInput), turnID: itemTurn, ts: tsText, tsTime: tsTime,
			}})
		}
	}
}

func (st *parserState) processTokenUsage(payload map[string]any, tsText string) {
	if payload == nil {
		return
	}
	usage := sources.Sub(payload, "usage")
	if usage == nil {
		return
	}
	inRaw := sources.Num(usage, "input_tokens")
	cached := sources.Num(usage, "cached_input_tokens")
	cacheWrite := sources.Num(usage, "cache_creation_input_tokens")
	out := sources.Num(usage, "output_tokens")
	if inRaw == 0 && cached == 0 && cacheWrite == 0 && out == 0 {
		return
	}
	respID := strings.TrimSpace(sources.Str(payload, "response_id"))
	if respID != "" {
		key := strings.ToLower(respID)
		if st.seenResp[key] {
			return
		}
		st.seenResp[key] = true
	}
	if cached > inRaw {
		cached = inRaw
	}
	turnID := respID
	if turnID == "" {
		turnID = st.label() + ":usage:" + strconv.Itoa(st.usageIdx)
		st.usageIdx++
	}
	st.addUsageTurn(turnID, tsText, inRaw-cached, out, cached, cacheWrite)
}

func (st *parserState) addUsageTurn(turnID, tsText string, in, out, cacheRead, cacheWrite int64) {
	if len(st.turns) >= maxTurns {
		if !st.limitReported {
			st.limitReported = true
			if st.diag != nil {
				st.diag.AddCount("parse-limit-reached", 1, "additional trae usage turns skipped")
			}
		}
		return
	}
	if tsText == "" {
		tsText = st.lastTsText
	}
	if tsText == "" {
		tsText = st.startedAt
	}
	if tsText == "" && !st.fileTm.IsZero() {
		tsText = formatTS(st.fileTm)
	}
	if tsText == "" || turnID == "" {
		return
	}
	provider := strings.TrimSpace(st.provider)
	if provider == "" {
		provider = "trae"
	}
	st.sawContent = true
	st.turns = append(st.turns, contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               tsText,
		ModelProvider:    redact.Cap(redact.Text(provider), 200),
		ModelSlug:        redact.Cap(redact.Text(st.model), 200),
		InputTokens:      nonNeg(in),
		OutputTokens:     nonNeg(out),
		CacheReadTokens:  nonNeg(cacheRead),
		CacheWriteTokens: nonNeg(cacheWrite),
	})
}

func (st *parserState) recordEvent(ev rawEvent) {
	if len(st.rawEvents) >= maxRawEvents {
		if st.diag != nil {
			st.diag.AddCount("event-limit-reached", 1, "additional trae events skipped")
		}
		return
	}
	st.rawEvents = append(st.rawEvents, ev)
	st.sawContent = true
}

func traeTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func traePromptMapEligible(m map[string]any) bool {
	if m == nil {
		return true
	}
	if v, exists := m["visibility"]; exists && v != nil {
		if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated",
		"rejected", "userRejected", "user_rejected",
	} {
		if traeTruthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !traeTruthy(v) {
			return false
		}
	}
	for _, key := range []string{"sender", "fromAgent", "from_agent"} {
		if v, exists := m[key]; exists && v != nil {
			return false
		}
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hook_event_name", "hook_status"} {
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
	for _, key := range []string{"metadata", "meta"} {
		if sub := sources.Sub(m, key); sub != nil && !traePromptMapEligible(sub) {
			return false
		}
	}
	if role := strings.ToLower(strings.TrimSpace(sources.Str(m, "role"))); role != "" && role != "user" {
		return false
	}
	for _, key := range []string{"source", "sourceKind", "source_kind", "origin", "kind", "originKind"} {
		if s := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); s != "" {
			switch s {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "plugin", "runtime", "runtime-context",
				"rules", "compaction", "fork", "assistant", "planner":
				return false
			}
		}
	}
	if src := sources.Sub(m, "source"); src != nil {
		if !traePromptMapEligible(src) {
			return false
		}
	}
	if author := sources.Sub(m, "author"); author != nil {
		for _, key := range []string{"kind", "type", "role"} {
			switch strings.ToLower(strings.TrimSpace(sources.Str(author, key))) {
			case "agent", "assistant", "system", "subagent", "automation", "bot", "tool", "hook":
				return false
			}
		}
	}
	return true
}

func traePromptEligible(maps ...map[string]any) bool {
	for _, m := range maps {
		if m != nil && !traePromptMapEligible(m) {
			return false
		}
	}
	return true
}

func stripTraeReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		trimmed := strings.TrimLeft(low, " \t\r\n")
		if trimmed == "" {
			return ""
		}
		if strings.HasPrefix(trimmed, "[request interrupted") {
			return ""
		}
		offset := len(low) - len(trimmed)
		bestIdx := -1
		bestName := ""
		for _, name := range traeReminderBlocks {
			open := "<" + name
			idx := strings.Index(low[offset:], open)
			if idx < 0 {
				continue
			}
			idx += offset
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

func isTraeSystemText(text string) bool {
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

func (st *parserState) acceptPrompt(text, turnID string, ts time.Time) {
	text = strings.TrimSpace(stripTraeReminders(strings.TrimSpace(text)))
	if text == "" || strings.HasPrefix(text, "<") || isTraeSystemText(text) {
		return
	}
	turnID = strings.TrimSpace(turnID)
	if ts.IsZero() {
		ts = st.lastTm
	}
	if ts.IsZero() {
		ts = st.fileTm
	}
	for i := range st.prompts {
		p := &st.prompts[i]
		if p.text != text {
			continue
		}
		if turnID != "" && p.turnID == turnID {
			return
		}
		if turnID != "" && p.turnID == "" && withinFiveSeconds(p.ts, ts) {
			p.turnID = turnID
			if p.ts.IsZero() {
				p.ts = ts
			}
			return
		}
		if turnID == "" && withinFiveSeconds(p.ts, ts) {
			return
		}
	}
	st.prompts = append(st.prompts, promptRef{text: text, turnID: turnID, ts: ts})
	st.sawContent = true
	st.scanner.ScanText(text)
}

// ── action builder ──────────────────────────────────────────────────

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
	turnID string
	tsTime time.Time
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	startedAt     string
	subAgentID    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	seenCalls     map[string]bool
	resultSeen    map[string]bool
	resultIndex   map[string]int
	pending       map[string]rawResult
	outcomes      map[string]int
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
}

func newActionBuilder(sessionID, sourcePath, startedAt string, diag *sources.Diagnostics, subAgentID string) *actionBuilder {
	return &actionBuilder{
		sessionID:   sessionID,
		sourcePath:  sourcePath,
		startedAt:   startedAt,
		subAgentID:  subAgentID,
		diag:        diag,
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		resultSeen:  map[string]bool{},
		resultIndex: map[string]int{},
		pending:     map[string]rawResult{},
		outcomes:    map[string]int{},
	}
}

func (b *actionBuilder) reportActionLimit() {
	if b.limitReported {
		return
	}
	b.limitReported = true
	if b.diag != nil {
		b.diag.AddCount("parse-limit-reached", 1, "additional trae actions skipped")
	}
}

func (b *actionBuilder) addCall(rc rawCall) {
	b.callSeq++
	name := strings.TrimSpace(rc.name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(rc.callID)
	if callID == "" {
		callID = "trae:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	ts := rc.ts
	if ts == "" {
		ts = b.startedAt
	}
	kind, class, input, signals := sources.Classify(traeToolName(name), rc.input)
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, turnID: rc.turnID, tsTime: rc.tsTime}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(redact.Text(name), 200),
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
		if turn := strings.TrimSpace(rc.turnID); turn != "" {
			a.TurnID = redact.Cap(redact.Text(turn), 200)
		}
		if b.subAgentID != "" {
			a.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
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
		b.reportActionLimit()
		return
	}
	lower := strings.ToLower(rr.output)
	var exit *int
	resolved := false
	if rr.exit != nil {
		if v := clampTraeInt32(*rr.exit); v != nil {
			exit = v
			resolved = true
		}
	}
	if !resolved {
		switch {
		case rr.denied:
			v := 1
			exit = &v
			resolved = true
		case rr.timedOut || rr.cancelled || rr.background || rr.inProgress || rr.ack:
			exit = nil
			resolved = true
		}
	}
	if !resolved {
		if code, ok := b.outcomes[key]; ok {
			if v := clampTraeInt32(code); v != nil {
				exit = v
				resolved = true
			}
		}
	}
	if !resolved {
		if meta.kind == "bash" {
			if code, ok := exitCodeFromOutput(rr.output); ok {
				if v := clampTraeInt32(code); v != nil {
					exit = v
					resolved = true
				}
			}
		}
	}
	if !resolved {
		if meta.kind == "bash" {
			switch {
			case traeNoExitAcknowledgement(lower):
				exit = nil
			case rr.hasError:
				v := 1
				exit = &v
			default:
				v := 0
				exit = &v
			}
		} else if rr.hasError {
			v := 1
			exit = &v
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := rr.ts
	if ts == "" {
		ts = b.startedAt
	}
	turnID := strings.TrimSpace(meta.turnID)
	if turnID == "" {
		turnID = strings.TrimSpace(rr.turnID)
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(meta.tool), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if turnID != "" {
		a.TurnID = redact.Cap(redact.Text(turnID), 200)
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if rr.denied {
		a.Decision = "deny"
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if rr.explicitDuration != nil && *rr.explicitDuration >= 0 && *rr.explicitDuration <= maxDurationMS {
		v := *rr.explicitDuration
		a.DurationMS = &v
	} else if !meta.tsTime.IsZero() && !rr.tsTime.IsZero() && rr.tsTime.After(meta.tsTime) {
		if ms := rr.tsTime.Sub(meta.tsTime).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			a.DurationMS = &ms
		}
	}
	b.actions = append(b.actions, a)
	b.resultIndex[key] = len(b.actions) - 1
	b.seq++
}

func (b *actionBuilder) rememberOutcome(o rawOutcome) {
	id := strings.TrimSpace(o.id)
	if id == "" {
		return
	}
	key := strings.ToLower(id)
	if _, exists := b.outcomes[key]; !exists {
		b.outcomes[key] = o.exit
	}
	if idx, ok := b.resultIndex[key]; ok && b.actions[idx].ExitCode == nil {
		v := o.exit
		b.actions[idx].ExitCode = &v
	}
}

// ── content, args, and timestamp helpers ────────────────────────────

func traeToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool") {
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
	case "exec", "exec_command", "shell", "bash", "runcommand", "run_command",
		"exec_shell", "terminal/run", "local_shell", "local_shell_call":
		return "bash"
	}
	return trimmed
}

func traeScalarValue(v any) string {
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
			if s := traeScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func traeArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, `"`) {
			var decoded string
			if json.Unmarshal([]byte(raw), &decoded) == nil {
				return traeArgsMap(decoded)
			}
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) == nil {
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
		return nil, raw
	}
	return nil, ""
}

var traeMCPInputKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

var traeSafeInputKeys = []string{
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"notebook_path", "notebookPath", "target_file", "targetFile", "source_path",
	"destination_path", "url", "uri", "query", "queries", "pattern", "patterns",
	"regex", "glob", "glob_pattern", "globPattern", "filePattern", "include",
	"search_term", "searchTerm", "description", "title", "name", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId",
	"capability", "skill", "mode", "operation", "server", "serverName", "tool",
	"tool_name", "toolName", "resource", "resource_uri",
}

func traeQuestionValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		for _, item := range x {
			if s := traeQuestionValue(item); s != "" {
				return s
			}
		}
	case map[string]any:
		for _, key := range []string{"question", "header", "title", "text", "name", "description"} {
			if s := traeQuestionValue(x[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

func traeQuestionInput(args map[string]any) string {
	for _, key := range []string{"questions", "questionnaire"} {
		if s := traeQuestionValue(args[key]); s != "" {
			return s
		}
	}
	for _, key := range []string{"question", "title", "name", "description"} {
		if s := traeScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func traeMCPInput(args map[string]any) string {
	for _, container := range []string{"arguments", "args", "params", "input"} {
		if nested, _ := traeArgsMap(args[container]); nested != nil {
			for _, key := range traeMCPInputKeys {
				if s := traeScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range traeMCPInputKeys {
		if s := traeScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func traeArgsInput(name string, v any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(strings.TrimSpace(traeToolName(name)))
	args, rawString := traeArgsMap(v)
	isMCP := lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp__") || strings.Contains(lower, "mcptool") || strings.HasPrefix(norm, "mcp")
	if isMCP {
		if args != nil {
			return traeMCPInput(args)
		}
		return ""
	}
	isPatch := lower == "apply_patch" || lower == "applypatch" || lower == "patch" || strings.Contains(lower, "patch")
	if isPatch {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := traeScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patch_text", "patchText", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return extractPatchPath(rawString)
	}
	isQuestion := strings.Contains(lower, "question") || strings.Contains(lower, "ask") ||
		strings.Contains(norm, "question") || strings.Contains(norm, "ask")
	if isQuestion && args != nil {
		if s := traeQuestionInput(args); s != "" {
			return s
		}
	}
	shellTool := norm == "bash" || lower == "bash" || lower == "shell" || lower == "exec" ||
		lower == "exec_command" || lower == "run_command" || lower == "runcommand" || lower == "local_shell"
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch {
		case shellTool:
			return rawString
		case isQuestion:
			return rawString
		case norm == "read" || norm == "grep" || norm == "glob" || norm == "search" ||
			norm == "webfetch" || norm == "web_fetch" || norm == "fetch" || norm == "fetchurl" || norm == "websearch":
			if rawString != "" && len(rawString) <= 4096 {
				return rawString
			}
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := traeScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	getPaths := func() string {
		if s := get("file_path", "filePath", "path", "absolute_path", "absolutePath",
			"notebook_path", "notebookPath", "target_file", "targetFile", "source_path", "destination_path"); s != "" {
			return s
		}
		for _, key := range []string{"paths", "file_paths", "files"} {
			if arr, ok := args[key].([]any); ok {
				for _, item := range arr {
					if s := traeScalarValue(item); s != "" {
						return s
					}
					if entry, ok := item.(map[string]any); ok {
						for _, pk := range []string{"path", "file_path", "filePath"} {
							if s := traeScalarValue(entry[pk]); s != "" {
								return s
							}
						}
					}
				}
			}
		}
		if arr, ok := args["edits"].([]any); ok {
			for _, item := range arr {
				if entry, ok := item.(map[string]any); ok {
					for _, pk := range []string{"path", "file_path", "filePath"} {
						if s := traeScalarValue(entry[pk]); s != "" {
							return s
						}
					}
				}
			}
		}
		return ""
	}
	if shellTool {
		for _, key := range []string{"command", "cmd", "commandline", "commandLine", "command_line", "shell_command", "argv"} {
			if s := commandValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch {
	case lower == "read" || lower == "read_file" || lower == "view" || lower == "cat" ||
		lower == "write" || lower == "write_file" || lower == "edit" || lower == "edit_file" ||
		lower == "str_replace" || lower == "strreplace" || lower == "multiedit" || lower == "multi_edit":
		return getPaths()
	case lower == "grep" || lower == "search" || lower == "codebase_search" || lower == "semantic_search":
		return get("patterns", "pattern", "query", "queries", "regex", "search_term", "searchTerm", "path", "directory")
	case lower == "find" || lower == "glob" || lower == "ls" || lower == "list" || lower == "list_dir" || lower == "list_files":
		return get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory")
	case lower == "web_search" || lower == "websearch" || lower == "x_search" || lower == "xsearch":
		return get("query", "queries", "search_term", "searchTerm")
	case lower == "web_fetch" || lower == "webfetch" || lower == "fetch" || lower == "fetch_url" || lower == "fetchurl":
		return get("url", "uri", "query", "queries")
	case strings.Contains(lower, "spawn") || strings.Contains(lower, "subagent") || strings.Contains(lower, "agent") ||
		lower == "task" || lower == "delegate":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	}
	if s := getPaths(); s != "" {
		return s
	}
	return get(traeSafeInputKeys...)
}

func commandValue(v any) string {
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
				if s := firstNonEmptyString(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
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

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ", "*** Move to File: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func outputText(v any) string {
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
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				if typ == "" || typ == "input_text" || typ == "output_text" || typ == "text" {
					b.WriteString(sources.Str(item, "text"))
				}
			}
		}
		return b.String()
	case map[string]any:
		if s := sources.Str(t, "text"); s != "" {
			return s
		}
		if s := sources.Str(t, "output"); s != "" {
			return s
		}
		return sources.Str(t, "content")
	}
	return ""
}

func anyContentText(v any) string {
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
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				if typ == "" || typ == "text" || typ == "input_text" || typ == "output_text" {
					b.WriteString(sources.Str(item, "text"))
				}
			}
		}
		return b.String()
	case map[string]any:
		return sources.Str(t, "text")
	}
	return ""
}

func userContentText(v any) string {
	blocks, ok := v.([]any)
	if !ok {
		if s, ok := v.(string); ok {
			return s
		}
		return ""
	}
	var b strings.Builder
	for _, raw := range blocks {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
		if typ == "input_text" || typ == "text" {
			if !traePromptMapEligible(item) {
				continue
			}
			b.WriteString(sources.Str(item, "text"))
		}
	}
	return b.String()
}

func itemUserText(item map[string]any) string {
	return userContentText(item["content"])
}

func itemAgentText(item map[string]any) string {
	return anyContentText(item["content"])
}

func kindsContain(v any, want string) bool {
	switch t := v.(type) {
	case []any:
		for _, raw := range t {
			if s, ok := raw.(string); ok && strings.EqualFold(strings.TrimSpace(s), want) {
				return true
			}
		}
	case string:
		return strings.EqualFold(strings.TrimSpace(t), want)
	}
	return false
}

func toolOutcomeExit(item map[string]any) (int, bool) {
	if raw, ok := item["exit_code"]; ok && raw != nil {
		if code, ok := signedInt(raw); ok && code >= -2147483648 && code <= 2147483647 {
			return code, true
		}
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(item, "status"))) {
	case "failed", "error", "denied", "rejected":
		return 1, true
	case "completed", "success":
		return 0, true
	}
	return 0, false
}

func clampTraeInt32(code int) *int {
	if code < math.MinInt32 || code > math.MaxInt32 {
		return nil
	}
	v := code
	return &v
}

func exitCodeFromOutput(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
	if len(matches) > 0 {
		last := matches[len(matches)-1]
		if len(last) == 2 {
			code, err := strconv.Atoi(strings.TrimSpace(last[1]))
			if err == nil && code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode", "exit"} {
				if raw, ok := obj[key]; ok && raw != nil {
					if code, ok := signedInt(raw); ok {
						return code, true
					}
				}
			}
		}
	}
	return 0, false
}

func traeNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"exit code: <undefined", "exit status: <undefined", "exit code: undefined",
		"exit status: undefined", "took longer than expected", "unknown exit code",
		"in progress", "still running", "acknowledg", "command accepted",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

type traeOutcomeState struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	success          bool
}

func traeStatusString(raw any) string {
	switch x := raw.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s := strings.TrimSpace(sources.Str(x, key)); s != "" {
				return s
			}
		}
	}
	return ""
}

func (o *traeOutcomeState) applyStatusString(s string) {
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
	case strings.Contains(l, "acknowledg"), l == "ack":
		o.ack = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"), strings.Contains(l, "inprogress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"), strings.Contains(l, "queued"),
		strings.Contains(l, "waiting"), strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"), l == "ok":
		o.success = true
	}
}

func traeInt64(v any) (int64, bool) {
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
		i, err := n.Int64()
		return i, err == nil
	case string:
		s := strings.TrimSpace(n)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			return int64(f), true
		}
	}
	return 0, false
}

func traeFloat(v any) (float64, bool) {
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

func traeSkipOutcomeKey(norm string) bool {
	switch norm {
	case "content", "prompt", "arguments", "input", "text", "old", "new",
		"oldstring", "newstring", "oldtext", "newtext", "patch", "diff",
		"stdout", "stderr", "log", "script", "code_content", "new_content",
		"original_content", "body", "payload", "items", "display_completions":
		return true
	}
	return false
}

func applyTraeOutcomeMap(m map[string]any, o *traeOutcomeState, depth int) {
	if m == nil || o == nil || depth > 6 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw := m[k]
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
		if strings.HasPrefix(norm, "elapsed") {
			if strings.Contains(norm, "second") {
				if f, ok := traeFloat(raw); ok && f >= 0 {
					if ms := int64(math.Round(f * 1000)); ms >= 0 && ms <= maxDurationMS {
						dv := ms
						o.explicitDuration = &dv
					}
				}
			} else if n, ok := traeInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			} else if f, ok := traeFloat(raw); ok && f >= 0 {
				if ms := int64(math.Round(f)); ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
			continue
		}
		switch norm {
		case "exitcode", "exitstatus", "returncode", "exit":
			if n, ok := traeInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				o.explicitExit = &cv
			}
		case "durationms", "duration", "elapsedms", "elapsed", "totaldurationms", "latencyms":
			if n, ok := traeInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			}
		case "durationseconds", "elapsedseconds", "walltimeseconds", "walltime":
			if f, ok := traeFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
		case "iserror", "haserror":
			if traeTruthy(raw) {
				o.hasError = true
			}
		case "error":
			if traeTruthy(raw) || sources.Sub(m, k) != nil {
				o.hasError = true
			}
		case "success":
			if b, ok := raw.(bool); ok {
				if !b {
					o.hasError = true
				} else {
					o.success = true
				}
			}
		case "userrejected", "rejected", "declined", "denied", "permissiondenied":
			if traeTruthy(raw) || sources.Sub(m, k) != nil {
				o.denied = true
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if traeTruthy(raw) {
				o.cancelled = true
			}
		case "timedout", "timeout":
			if traeTruthy(raw) || sources.Sub(m, k) != nil {
				o.timedOut = true
			}
		case "background", "isbackground", "backgrounded", "runinbackground":
			if traeTruthy(raw) {
				o.background = true
			}
		case "inprogress", "running":
			if traeTruthy(raw) {
				o.inProgress = true
			}
		case "acknowledgementtype", "acknowledgmenttype", "acktype":
			if s := traeStatusString(raw); s != "" {
				o.ack = true
				o.applyStatusString(s)
			}
		case "status", "outcome", "state":
			if s := traeStatusString(raw); s != "" {
				o.applyStatusString(s)
			}
		case "code", "name", "reason":
			if s, ok := raw.(string); ok {
				l := strings.ToLower(s)
				if strings.Contains(l, "denied") || strings.Contains(l, "deny") ||
					strings.Contains(l, "rejected") || strings.Contains(l, "declined") {
					o.denied = true
				}
				if strings.Contains(l, "timedout") || strings.Contains(l, "timed_out") || strings.Contains(l, "timeout") {
					o.timedOut = true
				}
				if strings.Contains(l, "cancel") || strings.Contains(l, "abort") || strings.Contains(l, "interrupt") {
					o.cancelled = true
				}
			}
		}
		if depth >= 6 || traeSkipOutcomeKey(norm) {
			continue
		}
		switch v := raw.(type) {
		case map[string]any:
			applyTraeOutcomeMap(v, o, depth+1)
		case []any:
			for _, item := range v {
				if sub, ok := item.(map[string]any); ok {
					applyTraeOutcomeMap(sub, o, depth+1)
				}
			}
		}
	}
}

func (o *traeOutcomeState) applyTextMarkers(text string) {
	if text == "" || o == nil {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"denied by the user", "the user has denied", "user denied", "request was rejected",
		"user denied permission",
	} {
		if strings.Contains(lower, marker) {
			o.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:", "timed out", "timeout"} {
		if strings.Contains(lower, marker) {
			o.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		"cancelled", "canceled", "aborted",
	} {
		if strings.Contains(lower, marker) {
			o.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded", "background job", "in background"} {
		if strings.Contains(lower, marker) {
			o.background = true
			break
		}
	}
	for _, marker := range []string{"still running", "in progress", "acknowledg", "command accepted", "job started", "pending", "queued", "waiting"} {
		if strings.Contains(lower, marker) {
			if strings.Contains(lower, "acknowledg") || strings.Contains(lower, "accepted") || strings.Contains(lower, "started") {
				o.ack = true
			} else {
				o.inProgress = true
			}
			break
		}
	}
}

func appendTraeOutcomeText(b *strings.Builder, v any, depth int) {
	if v == nil || depth > 5 || b.Len() >= maxResultText {
		return
	}
	switch x := v.(type) {
	case string:
		if x != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(x)
		}
	case map[string]any:
		for _, key := range []string{"error", "error_message", "errorMessage", "message", "reason", "detail", "stderr", "stdout"} {
			if val, exists := x[key]; exists {
				appendTraeOutcomeText(b, val, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
}

func traeInspectResult(rec, payload, item map[string]any, callID string, output any, tsText string, tsTime time.Time, turnID string) rawResult {
	rr := rawResult{callID: callID, turnID: turnID, ts: tsText, tsTime: tsTime}
	var out traeOutcomeState
	maps := []map[string]any{rec, payload, item}
	for _, m := range maps {
		applyTraeOutcomeMap(m, &out, 0)
	}
	if payload != nil {
		if sub, ok := payload["output"].(map[string]any); ok {
			applyTraeOutcomeMap(sub, &out, 0)
		}
	}
	if item != nil {
		if sub, ok := item["output"].(map[string]any); ok {
			applyTraeOutcomeMap(sub, &out, 0)
		}
	}
	var tb strings.Builder
	text := outputText(output)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	if text != "" {
		tb.WriteString(text)
	}
	for _, m := range maps {
		if m == nil {
			continue
		}
		for _, key := range []string{"error", "error_message", "errorMessage", "message", "reason", "stderr", "stdout"} {
			if val, exists := m[key]; exists {
				appendTraeOutcomeText(&tb, val, 0)
				if tb.Len() >= maxResultText {
					break
				}
			}
		}
		if tb.Len() >= maxResultText {
			break
		}
	}
	combined := tb.String()
	if len(combined) > maxResultText {
		combined = combined[:maxResultText]
	}
	if trimmed := strings.TrimSpace(combined); strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			applyTraeOutcomeMap(obj, &out, 0)
		}
	}
	out.applyTextMarkers(combined)
	rr.output = combined
	rr.exit = out.explicitExit
	rr.explicitDuration = out.explicitDuration
	rr.hasError = out.hasError
	rr.denied = out.denied
	rr.timedOut = out.timedOut
	rr.cancelled = out.cancelled
	rr.background = out.background
	rr.inProgress = out.inProgress
	rr.ack = out.ack
	rr.success = out.success
	return rr
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < -2147483648 || n > 2147483647 {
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

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func withinFiveSeconds(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return false
	}
	diff := a.Sub(b)
	if diff < 0 {
		diff = -diff
	}
	return diff <= promptPairWindow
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
		return time.UnixMilli(int64(math.Round(v * 1000))).UTC()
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

func traeSessionIDFromPath(fp string) string {
	if m := rolloutSessionRe.FindStringSubmatch(filepath.Base(fp)); len(m) == 2 {
		return m[1]
	}
	return ""
}

func fallbackSessionID(fp string) string {
	if id := traeSessionIDFromPath(fp); id != "" {
		return id
	}
	name := filepath.Base(fp)
	if strings.HasSuffix(strings.ToLower(name), ".zst") {
		name = name[:len(name)-4]
	}
	if strings.HasSuffix(strings.ToLower(name), ".zstd") {
		name = name[:len(name)-5]
	}
	ext := filepath.Ext(name)
	if strings.EqualFold(ext, ".jsonl") {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}
