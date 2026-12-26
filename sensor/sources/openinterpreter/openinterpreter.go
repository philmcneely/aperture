// Package openinterpreter reads Open Interpreter (the Rust Codex-family fork)
// session rollouts stored under
// ${INTERPRETER_HOME:-~/.openinterpreter}/sessions/YYYY/MM/DD and
// archived_sessions/. INTERPRETER_HOME is the only honored home override:
// the host deliberately ignores CODEX_HOME and neither expands a leading "~"
// nor shares Codex user config/session state.
//
// Rollout records are Codex-family append-only JSONL entries: session_meta
// (id/session id, git branch, model_provider, subagent/fork lineage),
// turn_context (model/provider), event_msg (user_message, item_completed,
// token_count, agent_message, task_complete/turn_aborted, legacy
// exec_command_end/mcp_tool_call_end/patch_apply_end outcomes), response_item
// (message, function_call/custom_tool_call/local_shell_call and matching
// *_output items, web_search_call, reasoning), token_usage_record, compacted,
// and ignored bookkeeping/world-state/realtime records. Live and archived
// copies are read with live winning duplicate session ids.
//
// Prompt-secret scanning is limited to genuine human prompt evidence:
// event_msg user_message and item_completed UserMessage content text (deduped
// by text + turn id or a five-second mirror window). response_item role=user
// runtime/environment injections, system/developer/assistant messages, agent
// messages/narration, reasoning, compaction summaries, tool arguments, tool
// outputs, and raw JSONL content are never prompt-scanned or emitted as prompt
// text. Tool calls become classified actions with native call_id pairing to
// function/custom/local-shell outputs; legacy end events and item_completed
// status/exit/duration enrich results, with text exit-code fallback and
// derived call-to-result durations. Per-response usage preserves input,
// output, cache read, and cache write counters (fresh input = input_tokens -
// cached - cache writes because the host's input_tokens includes both cache
// classes); token_usage_record response ids are deduped and preferred over
// token_count snapshots when both are present. Sessions without usage emit a
// zero-token session_rollup with model/tool-call metadata.
//
// Symlinked/non-regular rollout artifacts and roots are refused (with a
// content-free diagnostic for refused files); malformed JSONL emits
// content-free diagnostics. Compressed .jsonl.zst rollouts are supported via
// the shared bounded reader.
package openinterpreter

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

const slug = "open-interpreter"

const (
	maxSessions      = 2000
	maxTurns         = 2000
	maxActions       = 5000
	maxRawEvents     = 20_000
	maxDurationMS    = 31_536_000_000
	promptPairWindow = 5 * time.Second
)

var (
	rolloutSessionRe = regexp.MustCompile(`(?i)^rollout-.*-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?\.jsonl(?:\.zst)?$`)
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?)\s*(-?\d+)`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range interpreterRoots() {
		if realDir(root.path) {
			return true
		}
	}
	return false
}

type rolloutRoot struct {
	path     string
	archived bool
}

// interpreterHomeDir mirrors the host: INTERPRETER_HOME (when non-empty) wins
// verbatim and CODEX_HOME is deliberately ignored. The host does not expand a
// leading "~" in INTERPRETER_HOME, so neither do we.
func interpreterHomeDir() string {
	if configured := strings.TrimSpace(os.Getenv("INTERPRETER_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".openinterpreter")
}

func interpreterRoots() []rolloutRoot {
	base := interpreterHomeDir()
	if base == "" {
		return nil
	}
	return []rolloutRoot{
		{path: filepath.Join(base, "sessions"), archived: false},
		{path: filepath.Join(base, "archived_sessions"), archived: true},
	}
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seenLive := map[string]bool{}
	seenArchived := map[string]bool{}
	count := 0
	for _, root := range interpreterRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root.path) {
			continue
		}
		for _, fp := range sources.WalkJSONL(root.path, false, maxSessions) {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Open Interpreter sessions skipped")
				break
			}
			if !regularFile(fp) {
				opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Open Interpreter rollout refused")
				continue
			}
			lower := strings.ToLower(fp)
			if !strings.HasSuffix(lower, ".jsonl") && !strings.HasSuffix(lower, ".jsonl.zst") {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, opts.Diagnostics)
			if sess == nil {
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

// ── parser state ────────────────────────────────────────────────────

type rawCall struct {
	name   string
	callID string
	input  string
	ts     string
	tsTime time.Time
}

type rawResult struct {
	callID     string
	output     string
	exit       *int
	durationMS *int64
	ts         string
	tsTime     time.Time
}

type rawOutcome struct {
	id         string
	exit       *int
	durationMS *int64
	ts         string
	tsTime     time.Time
}

type rawEvent struct {
	typ     string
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
	fallbackID string
	fileTm     time.Time
	externalID string
	parentID   string
	gitBranch  string
	provider   string
	model      string

	isSubagent bool
	sawMeta    bool
	sawContent bool

	startedAt  string
	endedAt    string
	lastTsText string
	lastTm     time.Time

	// usage turns are kept by source so token_usage_record can replace the
	// coarser token_count snapshots without double-counting when both exist.
	tcTurns     []contract.Turn
	recordTurns []contract.Turn
	tcIdx       int
	recIdx      int
	pendingTC   int
	pendingRec  int

	prompts []promptRef
	scanner *sources.PromptScanner
	diag    *sources.Diagnostics

	rawEvents []rawEvent
	seenResp  map[string]bool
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
		st.diag.AddCount("malformed-session-header", 1, "Open Interpreter session id missing")
		return nil
	}
	if !st.sawContent && len(st.rawEvents) == 0 && len(st.tcTurns) == 0 && len(st.recordTurns) == 0 {
		return nil
	}
	startedAt := st.startedAt
	endedAt := st.endedAt
	if startedAt == "" && !st.fileTm.IsZero() {
		startedAt = formatTS(st.fileTm)
	}
	if startedAt == "" {
		st.diag.AddCount("malformed-session-header", 1, "Open Interpreter session timestamp missing")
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

	turns := st.recordTurns
	pending := st.pendingRec
	if len(turns) == 0 {
		turns = st.tcTurns
		pending = st.pendingTC
	}
	if pending > 0 && len(turns) > 0 {
		last := &turns[len(turns)-1]
		if last.ToolCallCount == nil {
			tc := pending
			last.ToolCallCount = &tc
		} else {
			*last.ToolCallCount += pending
		}
	}

	provider := strings.TrimSpace(st.provider)
	if provider == "" {
		provider = "open-interpreter"
	}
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
	return "open-interpreter"
}

func (st *parserState) processRecord(m map[string]any) {
	if m == nil {
		st.diag.AddCount("malformed-session-line", 1, "Open Interpreter rollout entry is not a JSON object")
		return
	}
	d := m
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
	typ := strings.ToLower(strings.TrimSpace(sources.Str(d, "type")))
	payload := sources.Sub(d, "payload")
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
		st.processEventMsg(payload, tsText, tsTime, promptTm)
	case "response_item":
		st.processResponseItem(payload, tsText, tsTime)
	case "token_usage_record":
		st.processTokenUsageRecord(payload, tsText)
	case "compacted":
		if payload != nil && strings.TrimSpace(sources.Str(payload, "message")) != "" {
			st.sawContent = true
		}
	}
}

func (st *parserState) processSessionMeta(payload map[string]any) {
	if st.sawMeta || payload == nil {
		return
	}
	st.sawMeta = true
	if id := strings.TrimSpace(sources.Str(payload, "id")); id != "" {
		st.externalID = id
	} else if sid := strings.TrimSpace(sources.Str(payload, "session_id")); sid != "" {
		st.externalID = sid
	}
	if git := sources.Sub(payload, "git"); git != nil {
		st.gitBranch = strings.TrimSpace(sources.Str(git, "branch"))
	}
	if provider := strings.TrimSpace(sources.Str(payload, "model_provider")); provider != "" {
		st.provider = provider
	}
	if source := sources.Sub(payload, "source"); source != nil {
		sub := sources.Sub(source, "subagent")
		if sub == nil {
			sub = sources.Sub(source, "subAgent")
		}
		if sub != nil {
			st.isSubagent = true
			spawn := sources.Sub(sub, "thread_spawn")
			if spawn == nil {
				spawn = sources.Sub(sub, "threadSpawn")
			}
			if spawn != nil {
				if parent := strings.TrimSpace(sources.Str(spawn, "parent_thread_id")); parent != "" {
					st.parentID = parent
				} else if parent := strings.TrimSpace(sources.Str(spawn, "parentThreadId")); parent != "" {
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

func (st *parserState) processEventMsg(payload map[string]any, tsText string, tsTime, promptTm time.Time) {
	if payload == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(payload, "type"))) {
	case "user_message":
		st.acceptPrompt(sources.Str(payload, "message"), sources.Str(payload, "turn_id"), promptTm)
	case "item_completed":
		threadID := strings.TrimSpace(sources.Str(payload, "thread_id"))
		ownID := st.externalID
		if ownID == "" {
			ownID = st.fallbackID
		}
		if threadID != "" && ownID != "" && !strings.EqualFold(threadID, ownID) {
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
			if strings.TrimSpace(anyContentText(item["content"])) != "" {
				st.sawContent = true
			}
		case "commandexecution", "filechange", "mcptoolcall":
			id := strings.TrimSpace(sources.Str(item, "id"))
			if id == "" {
				return
			}
			o := rawOutcome{id: id, durationMS: durationMS(item["duration"]), ts: tsText, tsTime: tsTime}
			if code, ok := toolOutcomeExit(item); ok {
				v := code
				o.exit = &v
			}
			st.recordEvent(rawEvent{typ: "outcome", outcome: o})
		case "plan", "websearch", "extension", "imageview", "imagegeneration",
			"collabagenttoolcall", "dynamictoolcall", "subagentactivity",
			"functioncalloutput", "hookprompt":
			st.sawContent = true
		case "enteredreviewmode", "exitedreviewmode", "contextcompaction":
			st.sawContent = true
		}
	case "token_count":
		info := sources.Sub(payload, "info")
		last := sources.Sub(info, "last_token_usage")
		if last == nil {
			return
		}
		in := sources.Num(last, "input_tokens")
		cached := sources.Num(last, "cached_input_tokens")
		cacheWrite := sources.Num(last, "cache_write_input_tokens")
		out := sources.Num(last, "output_tokens")
		if in == 0 && cached == 0 && cacheWrite == 0 && out == 0 {
			return
		}
		turnID := st.label() + ":tc:" + strconv.Itoa(st.tcIdx)
		st.tcIdx++
		fresh, cacheRead, cw := splitInput(in, cached, cacheWrite)
		st.addUsageTurn(&st.tcTurns, &st.pendingTC, turnID, tsText, fresh, out, cacheRead, cw, "")
	case "exec_command_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		o := rawOutcome{id: callID, durationMS: durationMS(payload["duration"]), ts: tsText, tsTime: tsTime}
		if code, ok := signedInt(payload["exit_code"]); ok && code >= -2147483648 && code <= 2147483647 {
			v := int(code)
			o.exit = &v
		} else if code, ok := statusExit(payload["status"]); ok {
			v := code
			o.exit = &v
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "mcp_tool_call_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		o := rawOutcome{id: callID, durationMS: durationMS(payload["duration"]), ts: tsText, tsTime: tsTime}
		if failed := mcpResultFailed(payload["result"]); failed != nil {
			o.exit = failed
		} else if code, ok := mcpResultExit(payload["result"]); ok {
			v := code
			o.exit = &v
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "patch_apply_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		code := 1
		if success, ok := payload["success"].(bool); ok && success {
			code = 0
		} else if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "status")), "completed") {
			code = 0
		}
		v := code
		st.recordEvent(rawEvent{typ: "outcome", outcome: rawOutcome{id: callID, exit: &v, ts: tsText, tsTime: tsTime}})
	case "web_search_end", "image_generation_end":
		st.sawContent = true
	case "agent_message", "task_complete", "turn_aborted", "context_compacted", "raw_response_completed":
		if strings.TrimSpace(sources.Str(payload, "message")) != "" ||
			strings.TrimSpace(sources.Str(payload, "last_agent_message")) != "" ||
			strings.Contains(strings.ToLower(sources.Str(payload, "type")), "compacted") {
			st.sawContent = true
		}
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
			name: name, callID: callID, input: openInterpreterArgsInput(rawInput), ts: tsText, tsTime: tsTime,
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
			name: "local_shell", callID: callID, input: openInterpreterArgsInput(rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "web_search_call":
		action := sources.Sub(payload, "action")
		id := strings.TrimSpace(sources.Str(payload, "id"))
		if id == "" {
			id = strings.TrimSpace(sources.Str(payload, "call_id"))
		}
		rawInput := openInterpreterArgsInput(action)
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: "web_search", callID: id, input: rawInput, ts: tsText, tsTime: tsTime,
		}})
	case "message":
		if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "role")), "assistant") {
			if strings.TrimSpace(anyContentText(payload["content"])) != "" {
				st.sawContent = true
			}
		}
	case "agent_message":
		if strings.TrimSpace(anyContentText(payload["content"])) != "" {
			st.sawContent = true
		}
	}
}

func (st *parserState) processTokenUsageRecord(payload map[string]any, tsText string) {
	if payload == nil {
		return
	}
	usage := sources.Sub(payload, "usage")
	if usage == nil {
		return
	}
	in := sources.Num(usage, "input_tokens")
	cached := sources.Num(usage, "cached_input_tokens")
	cacheWrite := sources.Num(usage, "cache_write_input_tokens")
	if cacheWrite == 0 {
		cacheWrite = sources.Num(usage, "cache_creation_input_tokens")
	}
	out := sources.Num(usage, "output_tokens")
	if in == 0 && cached == 0 && cacheWrite == 0 && out == 0 {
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
	turnID := respID
	if turnID == "" {
		turnID = strings.TrimSpace(sources.Str(payload, "turn_id"))
	}
	if turnID == "" {
		turnID = st.label() + ":usage:" + strconv.Itoa(st.recIdx)
	}
	model := strings.TrimSpace(sources.Str(payload, "model"))
	fresh, cacheRead, cw := splitInput(in, cached, cacheWrite)
	st.recIdx++
	st.addUsageTurn(&st.recordTurns, &st.pendingRec, turnID, tsText, fresh, out, cacheRead, cw, model)
}

// splitInput normalizes Codex-family input_tokens, which includes both cache
// reads and cache writes, into fresh input plus detail counters.
func splitInput(in, cached, cacheWrite int64) (fresh, cacheRead, cw int64) {
	if in < 0 {
		in = 0
	}
	if cached < 0 {
		cached = 0
	}
	if cacheWrite < 0 {
		cacheWrite = 0
	}
	cacheRead = cached
	if cacheRead > in {
		cacheRead = in
	}
	cw = cacheWrite
	if cw > in-cacheRead {
		cw = in - cacheRead
	}
	return in - cacheRead - cw, cacheRead, cw
}

func (st *parserState) addUsageTurn(dst *[]contract.Turn, pending *int, turnID, tsText string, in, out, cacheRead, cacheWrite int64, turnModel string) {
	if len(*dst) >= maxTurns {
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
		provider = "open-interpreter"
	}
	model := strings.TrimSpace(turnModel)
	if model == "" {
		model = strings.TrimSpace(st.model)
	}
	tc := *pending
	*pending = 0
	st.sawContent = true
	*dst = append(*dst, contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               tsText,
		ModelProvider:    redact.Cap(redact.Text(provider), 200),
		ModelSlug:        redact.Cap(redact.Text(model), 200),
		InputTokens:      nonNeg(in),
		OutputTokens:     nonNeg(out),
		CacheReadTokens:  nonNeg(cacheRead),
		CacheWriteTokens: nonNeg(cacheWrite),
		ToolCallCount:    &tc,
	})
}

func (st *parserState) recordEvent(ev rawEvent) {
	if len(st.rawEvents) >= maxRawEvents {
		st.diag.AddCount("event-limit-reached", 1, "additional Open Interpreter events skipped")
		return
	}
	st.rawEvents = append(st.rawEvents, ev)
	if ev.typ == "call" {
		st.pendingTC++
		st.pendingRec++
	}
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
	outcomes    map[string]rawOutcome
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
		outcomes:    map[string]rawOutcome{},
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
		callID = "open-interpreter:call:" + strconv.Itoa(b.callSeq)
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
	kind, class, input, signals := sources.Classify(openInterpreterToolName(name), rc.input)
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
	outcome := b.outcomes[key]
	var exit *int
	switch {
	case rr.exit != nil:
		v := *rr.exit
		exit = &v
	case len(rr.output) > 0:
		if code, ok := exitCodeFromOutput(rr.output); ok {
			v := code
			exit = &v
		} else if outcome.exit != nil {
			v := *outcome.exit
			exit = &v
		}
	case outcome.exit != nil:
		v := *outcome.exit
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
	if rr.durationMS != nil && *rr.durationMS >= 0 && *rr.durationMS <= maxDurationMS {
		v := *rr.durationMS
		a.DurationMS = &v
	} else if outcome.durationMS != nil && *outcome.durationMS >= 0 && *outcome.durationMS <= maxDurationMS {
		v := *outcome.durationMS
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
	existing, exists := b.outcomes[key]
	if !exists {
		b.outcomes[key] = o
	} else {
		if existing.exit == nil && o.exit != nil {
			existing.exit = o.exit
		}
		if existing.durationMS == nil && o.durationMS != nil {
			existing.durationMS = o.durationMS
		}
		if existing.ts == "" && o.ts != "" {
			existing.ts = o.ts
		}
		if existing.tsTime.IsZero() && !o.tsTime.IsZero() {
			existing.tsTime = o.tsTime
		}
		b.outcomes[key] = existing
	}
	if meta, ok := b.calls[key]; ok && !b.resultSeen[key] && (o.exit != nil || o.durationMS != nil) {
		b.emitResult(meta, key, rawResult{
			callID: id, exit: o.exit, durationMS: o.durationMS, ts: o.ts, tsTime: o.tsTime,
		})
		return
	}
	if idx, ok := b.resultIndex[key]; ok {
		a := &b.actions[idx]
		if a.ExitCode == nil && o.exit != nil {
			v := *o.exit
			a.ExitCode = &v
		}
		// A structured end-event duration is authoritative over the duration
		// derived from call/result record timestamps.
		if o.durationMS != nil && *o.durationMS >= 0 && *o.durationMS <= maxDurationMS {
			v := *o.durationMS
			a.DurationMS = &v
		}
	}
}

// ── content, args, and timestamp helpers ────────────────────────────

func openInterpreterToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	switch lower {
	case "exec", "exec_command", "shell", "bash", "runcommand", "run_command",
		"exec_shell", "terminal/run", "local_shell", "local_shell_call",
		"write_stdin", "container.exec":
		return "bash"
	case "web_search":
		// Classify as an egress/fetch action so hosted web searches carry
		// egress_path/untrusted_content signals rather than local-search read.
		return "web_fetch"
	}
	return trimmed
}

func openInterpreterArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return openInterpreterArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := commandValue(val); s != "" {
					return s
				}
			}
		}
		for _, key := range []string{
			"file_path", "filePath", "path", "paths", "absolute_path", "notebook_path",
			"url", "query", "queries", "pattern", "patch", "input", "oldText",
			"old_string", "search", "description", "summary", "message",
		} {
			switch val := t[key].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			case []any:
				for _, item := range val {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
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
		if s := sources.Str(t, "text"); s != "" {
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
			b.WriteString(sources.Str(item, "text"))
		}
	}
	return b.String()
}

func itemUserText(item map[string]any) string {
	return userContentText(item["content"])
}

func toolOutcomeExit(item map[string]any) (int, bool) {
	if raw, ok := item["exit_code"]; ok && raw != nil {
		if code, ok := signedInt(raw); ok && code >= -2147483648 && code <= 2147483647 {
			return int(code), true
		}
	}
	if code, ok := statusExit(item["status"]); ok {
		return code, true
	}
	return 0, false
}

func statusExit(v any) (int, bool) {
	if m, ok := v.(map[string]any); ok {
		v = m["status"]
	}
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "failed", "declined", "interrupted", "cancelled", "canceled":
		return 1, true
	case "completed", "succeeded", "success":
		return 0, true
	}
	return 0, false
}

func mcpResultFailed(v any) *int {
	if v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	code := 0
	if _, isErr := m["Err"]; isErr {
		code = 1
	} else if okVal, exists := m["Ok"]; exists {
		if body, ok := okVal.(map[string]any); ok {
			if isErr, ok := body["isError"].(bool); ok && isErr {
				code = 1
			}
		} else if s, ok := okVal.(string); ok {
			if strings.TrimSpace(s) != "" {
				code = 1
			}
		}
	} else {
		return nil
	}
	return &code
}

func mcpResultExit(v any) (int, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	if code := mcpResultFailed(m); code != nil {
		return *code, true
	}
	return 0, false
}

func exitCodeFromOutput(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return 0, false
	}
	m := matches[len(matches)-1]
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < -2147483648 || code > 2147483647 {
		return 0, false
	}
	return code, true
}

func durationMS(v any) *int64 {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t < 0 {
			return nil
		}
		ms := int64(math.Round(t * 1000))
		if ms < 0 || ms > maxDurationMS {
			return nil
		}
		return &ms
	case int64:
		if t < 0 || t > maxDurationMS/1000 {
			return nil
		}
		ms := t * 1000
		return &ms
	case string:
		s := strings.TrimSpace(strings.ToLower(t))
		if s == "" {
			return nil
		}
		if strings.HasSuffix(s, "ms") {
			if f, err := strconv.ParseFloat(strings.TrimSuffix(s, "ms"), 64); err == nil && f >= 0 {
				ms := int64(math.Round(f))
				if ms <= maxDurationMS {
					return &ms
				}
			}
			return nil
		}
		if strings.HasSuffix(s, "s") {
			if f, err := strconv.ParseFloat(strings.TrimSuffix(s, "s"), 64); err == nil && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms <= maxDurationMS {
					return &ms
				}
			}
			return nil
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 {
			ms := int64(math.Round(f * 1000))
			if ms <= maxDurationMS {
				return &ms
			}
		}
	case map[string]any:
		secs, ok1 := signedInt(t["secs"])
		nanos, ok2 := signedInt(t["nanos"])
		if ok1 && ok2 && secs >= 0 && nanos >= 0 {
			ms := secs*1000 + int64(math.Round(float64(nanos)/1e6))
			if ms >= 0 && ms <= maxDurationMS {
				return &ms
			}
		}
	}
	return nil
}

func signedInt(v any) (int64, bool) {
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
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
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
	return time.Unix(int64(v), 0).UTC()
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

func sessionIDFromPath(fp string) string {
	if m := rolloutSessionRe.FindStringSubmatch(filepath.Base(fp)); len(m) == 2 {
		return m[1]
	}
	return ""
}

func fallbackSessionID(fp string) string {
	if id := sessionIDFromPath(fp); id != "" {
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
