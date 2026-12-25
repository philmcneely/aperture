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
	promptPairWindow  = 5 * time.Second
	rolloutFileSuffix = ".jsonl"
)

var (
	rolloutSessionRe = regexp.MustCompile(`(?i)^rollout-.*-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?\.jsonl(?:\.zst)?$`)
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?)\s*(-?\d+)\s*$`)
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
	var out []contract.Session
	seenLive := map[string]bool{}
	seenArchived := map[string]bool{}
	count := 0
	for _, root := range traeRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root.path) {
			continue
		}
		for _, fp := range sources.WalkJSONL(root.path, false, maxSessions) {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional trae sessions skipped")
				break
			}
			if !regularFile(fp) {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, opts.Diagnostics)
			if sess == nil {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(fp), ".zst") && !strings.HasSuffix(strings.ToLower(fp), rolloutFileSuffix) {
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
	ts     string
	tsTime time.Time
}

type rawResult struct {
	callID string
	output string
	exit   *int
	ts     string
	tsTime time.Time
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
	externalID string
	parentID   string
	provider   string
	model      string
	gitBranch  string
	isSubagent bool
	sawMeta    bool
	sawContent bool
	startedAt  string
	endedAt    string
	lastTsText string
	lastTm     time.Time
	fileTm     time.Time
	fallbackID string
	turns      []contract.Turn
	rawEvents  []rawEvent
	prompts    []promptRef
	scanner    *sources.PromptScanner
	diag       *sources.Diagnostics
	tcIdx      int
	usageIdx   int
	seenResp   map[string]bool
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var fileTm time.Time
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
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
	startedAt := st.startedAt
	endedAt := st.endedAt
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
	b := newActionBuilder(sessionID, fp, startedAt)
	for _, ev := range st.rawEvents {
		switch ev.typ {
		case "call":
			b.addCall(ev.call)
		case "result":
			b.addResult(ev.result)
		case "outcome":
			b.rememberOutcome(ev.outcome)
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
		if st.startedAt == "" {
			st.startedAt = tsText
		}
		st.endedAt = tsText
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
			if model := strings.TrimSpace(sources.Str(payload, "model")); model != "" {
				st.model = model
			}
			if provider := strings.TrimSpace(sources.Str(payload, "model_provider")); provider != "" {
				st.provider = provider
			}
		}
	case "event_msg":
		st.processEventMsg(payload, tsText, promptTm)
	case "response_item":
		st.processResponseItem(payload, tsText, tsTime)
	case "history_mutation":
		st.processHistoryMutation(payload, tsText, tsTime, promptTm)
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

func (st *parserState) processEventMsg(payload map[string]any, tsText string, promptTm time.Time) {
	if payload == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(payload, "type"))) {
	case "user_message":
		st.acceptPrompt(sources.Str(payload, "message"), sources.Str(payload, "turn_id"), promptTm)
	case "item_completed":
		if threadID := strings.TrimSpace(sources.Str(payload, "thread_id")); threadID != "" &&
			st.externalID != "" && !strings.EqualFold(threadID, st.externalID) {
			return
		}
		item := sources.Sub(payload, "item")
		if item == nil {
			return
		}
		switch strings.ToLower(strings.TrimSpace(sources.Str(item, "type"))) {
		case "usermessage":
			st.acceptPrompt(itemUserText(item), sources.Str(payload, "turn_id"), promptTm)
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

func (st *parserState) processResponseItem(payload map[string]any, tsText string, tsTime time.Time) {
	if payload == nil {
		return
	}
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
			name: name, callID: callID, input: traeArgsInput(rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "function_call_output", "custom_tool_call_output":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			callID = strings.TrimSpace(sources.Str(payload, "id"))
		}
		if callID == "" {
			return
		}
		st.recordEvent(rawEvent{typ: "result", result: rawResult{
			callID: callID, output: outputText(payload["output"]), ts: tsText, tsTime: tsTime,
		}})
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
			name: "local_shell", callID: callID, input: traeArgsInput(rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "message":
		if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "role")), "assistant") {
			if strings.TrimSpace(anyContentText(payload["content"])) != "" {
				st.sawContent = true
			}
		}
	}
}

func (st *parserState) processHistoryMutation(payload map[string]any, tsText string, tsTime, promptTm time.Time) {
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
	turnID := strings.TrimSpace(sources.Str(payload, "turn_id"))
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
			st.acceptPrompt(itemUserText(item), turnID, promptTm)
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
					st.acceptPrompt(userContentText(item["content"]), turnID, promptTm)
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
			st.recordEvent(rawEvent{typ: "call", call: rawCall{
				name: name, callID: callID, input: traeArgsInput(rawInput), ts: tsText, tsTime: tsTime,
			}})
		case "function_call_output", "custom_tool_call_output":
			callID := strings.TrimSpace(sources.Str(item, "call_id"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(item, "id"))
			}
			if callID == "" {
				continue
			}
			st.recordEvent(rawEvent{typ: "result", result: rawResult{
				callID: callID, output: outputText(item["output"]), ts: tsText, tsTime: tsTime,
			}})
		case "local_shell_call":
			callID := strings.TrimSpace(sources.Str(item, "call_id"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(item, "id"))
			}
			rawInput := item["action"]
			if rawInput == nil {
				rawInput = item["input"]
			}
			st.recordEvent(rawEvent{typ: "call", call: rawCall{
				name: "local_shell", callID: callID, input: traeArgsInput(rawInput), ts: tsText, tsTime: tsTime,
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
		st.diag.AddCount("event-limit-reached", 1, "additional trae events skipped")
		return
	}
	st.rawEvents = append(st.rawEvents, ev)
	st.sawContent = true
}

func (st *parserState) acceptPrompt(text, turnID string, ts time.Time) {
	text = strings.TrimSpace(text)
	if text == "" {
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
	tsTime time.Time
}

type actionBuilder struct {
	sessionID   string
	sourcePath  string
	startedAt   string
	actions     []contract.ActionEvent
	calls       map[string]callMeta
	seenCalls   map[string]bool
	resultSeen  map[string]bool
	resultIndex map[string]int
	pending     map[string]rawResult
	outcomes    map[string]int
	seq         int
	callSeq     int
	toolCalls   int
}

func newActionBuilder(sessionID, sourcePath, startedAt string) *actionBuilder {
	return &actionBuilder{
		sessionID:   sessionID,
		sourcePath:  sourcePath,
		startedAt:   startedAt,
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		resultSeen:  map[string]bool{},
		resultIndex: map[string]int{},
		pending:     map[string]rawResult{},
		outcomes:    map[string]int{},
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
	if len(b.actions) >= maxActions {
		return
	}
	ts := rc.ts
	if ts == "" {
		ts = b.startedAt
	}
	kind, class, input, signals := sources.Classify(traeToolName(name), rc.input)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:   b.sessionID,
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
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, tsTime: rc.tsTime}
	b.calls[key] = meta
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
		return
	}
	var exit *int
	if rr.exit != nil {
		v := *rr.exit
		exit = &v
	} else if code, ok := exitCodeFromOutput(rr.output); ok {
		v := code
		exit = &v
	} else if code, ok := b.outcomes[key]; ok {
		v := code
		exit = &v
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := rr.ts
	if ts == "" {
		ts = b.startedAt
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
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
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if !meta.tsTime.IsZero() && !rr.tsTime.IsZero() && rr.tsTime.After(meta.tsTime) {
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
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	switch lower {
	case "exec", "exec_command", "shell", "bash", "runcommand", "run_command",
		"exec_shell", "terminal/run", "local_shell", "local_shell_call":
		return "bash"
	}
	return trimmed
}

func traeArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return traeArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandline", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := commandValue(val); s != "" {
					return s
				}
			}
		}
		for _, key := range []string{
			"file_path", "filePath", "path", "notebook_path", "url", "query",
			"pattern", "patch", "oldText", "old_string", "search", "description",
			"content", "message",
		} {
			if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		if len(t) > 0 {
			if raw, err := json.Marshal(t); err == nil {
				return string(raw)
			}
		}
	}
	return ""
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
				if s := sources.Str(item, "command"); s != "" {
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
		return sources.Str(t, "text")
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
	case "failed":
		return 1, true
	case "completed":
		return 0, true
	}
	return 0, false
}

func exitCodeFromOutput(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	m := exitCodeRe.FindStringSubmatch(text)
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < -2147483648 || code > 2147483647 {
		return 0, false
	}
	return code, true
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
		return time.Unix(int64(v), 0).UTC()
	}
	return time.UnixMilli(int64(math.Round(v))).UTC()
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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
	ext := filepath.Ext(name)
	if strings.EqualFold(ext, ".jsonl") {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}
