// Package codex reads OpenAI Codex CLI/Desktop session rollouts stored under
// ${CODEX_HOME:-~/.codex}/sessions/YYYY/MM/DD and archived_sessions/.
//
// Rollout records are append-only JSONL entries: session_meta (id/session id,
// git branch, model_provider, subagent and fork lineage), turn_context
// (model/provider), event_msg (user_message, item_completed, token_count,
// agent_message, task_complete/turn_aborted, thread_settings_applied, legacy
// exec_command_end/mcp_tool_call_end/patch_apply_end outcomes), response_item
// (message, function_call/custom_tool_call/local_shell_call and matching
// *_output items, web_search_call, reasoning), token_usage_record, compacted,
// and legacy flat lines with top-level usage. Live and archived copies are
// read with live winning duplicate session ids; the filename UUID fallback
// strips any resumed segment suffix.
//
// Prompt-secret scanning is limited to genuine human prompt evidence in root
// sessions: event_msg user_message and item_completed UserMessage content text
// (deduped by text + turn id or a five-second mirror window). response_item
// role=user runtime/environment injections, system/developer/assistant
// messages, agent messages, reasoning, compaction summaries, tool arguments,
// tool outputs, subagent/guardian-review prompts, and raw JSONL content are
// never prompt-scanned or emitted as prompt text.
//
// Tool calls become classified actions with native call_id pairing to
// function/custom/local-shell outputs; legacy end events and item_completed
// status/exit/duration enrich results, with in-memory exit-code text fallback
// and derived call-to-result durations. Inputs are reduced to safe scalars
// only (commands, paths, queries, patterns, URLs, task names/targets, MCP safe
// scalars; file contents, patches, prompts/messages, and outputs are never
// emitted). Per-response usage preserves input, output, cache read, and cache
// write counters (fresh input = input_tokens - cached - cache writes because
// the host's input_tokens includes both cache classes); token_usage_record
// response ids are deduped and preferred over token_count snapshots when both
// exist. Sessions without usage emit a zero-token session_rollup with
// model/tool-call metadata.
//
// Symlinked/non-regular rollout artifacts and roots are refused with
// content-free diagnostics; malformed JSONL/records emit content-free
// diagnostics. Compressed .jsonl.zst/.jsonl.zstd rollouts are supported via
// the shared bounded reader.
package codex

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

const slug = "codex"

const (
	maxSessions      = 2000
	maxFiles         = 5000
	maxWalkDepth     = 6
	maxTurns         = 2000
	maxActions       = 5000
	maxRawEvents     = 20_000
	maxDurationMS    = 31_536_000_000
	promptPairWindow = 5 * time.Second
)

var (
	rolloutSessionRe = regexp.MustCompile(`(?i)^rollout-.*-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?\.jsonl(?:\.zst|\.zstd)?$`)
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Script exited with code|exited with (?:exit )?(?:code|status)|Exit code|Exit status)\s*[:=]?\s*(-?\d+)`)
	patchPathRe      = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range codexRoots() {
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

func codexHomeDir() string {
	if configured := strings.TrimSpace(os.Getenv("CODEX_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".codex")
}

func codexRoots() []rolloutRoot {
	base := codexHomeDir()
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
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		opts.Diagnostics.AddCount("parse-limit-reached", 1, msg)
	}
	filesSeen := 0
	for _, root := range codexRoots() {
		if count >= maxSessions {
			reportLimit("additional Codex sessions skipped")
			break
		}
		info, err := os.Lstat(root.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			opts.Diagnostics.AddCount("unreadable-file", 1, "Codex rollout root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			opts.Diagnostics.AddCount("unsafe-codex-artifact", 1, "symlinked or non-regular Codex rollout root refused")
			continue
		}
		files := listRolloutFiles(root.path, opts.Diagnostics, &filesSeen, reportLimit)
		for _, fp := range files {
			if count >= maxSessions {
				reportLimit("additional Codex sessions skipped")
				break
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
				if key != "" && (seenLive[key] || seenArchived[key]) {
					continue
				}
				if key != "" {
					seenArchived[key] = true
				}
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

func listRolloutFiles(root string, diag *sources.Diagnostics, filesSeen *int, reportLimit func(string)) []string {
	var out []string
	var walk func(string, int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth {
			reportLimit("additional Codex rollout directories skipped")
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Codex rollout directory could not be read")
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(dir, name)
			info, err := os.Lstat(full)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Codex rollout artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-codex-artifact", 1, "symlinked Codex rollout artifact refused")
				continue
			}
			if info.IsDir() {
				walk(full, depth+1)
				continue
			}
			if !info.Mode().IsRegular() {
				if isRolloutName(name) {
					diag.AddCount("unsafe-codex-artifact", 1, "symlinked or non-regular Codex rollout refused")
				}
				continue
			}
			if !isRolloutName(name) {
				continue
			}
			if *filesSeen >= maxFiles {
				reportLimit("additional Codex rollout files skipped")
				return
			}
			*filesSeen = *filesSeen + 1
			out = append(out, full)
		}
	}
	walk(root, 0)
	sort.Strings(out)
	return out
}

func isRolloutName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// ── parser state ────────────────────────────────────────────────────

type rawCall struct {
	name      string
	namespace string
	callID    string
	input     string
	ts        string
	tsTime    time.Time
}

type rawResult struct {
	callID     string
	output     string // in-memory exit-code fallback only; never emitted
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

	tcTurns     []contract.Turn
	recordTurns []contract.Turn
	legacyTurns []contract.Turn
	tcIdx       int
	recIdx      int
	legacyIdx   int
	pendingTC   int
	pendingRec  int
	pendingLeg  int

	prompts []promptRef
	scanner *sources.PromptScanner
	diag    *sources.Diagnostics

	rawEvents     []rawEvent
	seenResp      map[string]bool
	limitReported bool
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
		st.diag.AddCount("malformed-session-header", 1, "Codex session id missing")
		return nil
	}
	if !st.sawContent && len(st.rawEvents) == 0 && len(st.tcTurns) == 0 &&
		len(st.recordTurns) == 0 && len(st.legacyTurns) == 0 {
		return nil
	}
	startedAt := st.startedAt
	endedAt := st.endedAt
	if startedAt == "" && !fileTm.IsZero() {
		startedAt = formatTS(fileTm)
	}
	if startedAt == "" {
		st.diag.AddCount("malformed-session-header", 1, "Codex session timestamp missing")
		return nil
	}
	if endedAt == "" {
		endedAt = startedAt
	}

	sessionID := sources.SessionID(slug, extID)
	b := newActionBuilder(sessionID, fp, startedAt, diag)
	if st.isSubagent {
		b.subAgentID = redact.Cap(extID, 200)
	}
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
	if len(turns) == 0 {
		turns = st.legacyTurns
		pending = st.pendingLeg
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
		provider = "openai"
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
		st.reportLimit("additional Codex turns skipped")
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

func (st *parserState) reportLimit(msg string) {
	if st.limitReported {
		return
	}
	st.limitReported = true
	st.diag.AddCount("parse-limit-reached", 1, msg)
}

func (st *parserState) label() string {
	if st.externalID != "" {
		return st.externalID
	}
	if st.fallbackID != "" {
		return st.fallbackID
	}
	return slug
}

func (st *parserState) processRecord(m map[string]any) {
	if m == nil {
		st.diag.AddCount("malformed-codex-record", 1, "Codex rollout record is not a JSON object")
		return
	}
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
	if tsText == "" {
		if !st.fileTm.IsZero() {
			tsText = formatTS(st.fileTm)
		} else {
			tsText = st.startedAt
		}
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
			if provider := firstNonEmpty(
				strings.TrimSpace(sources.Str(payload, "model_provider")),
				strings.TrimSpace(sources.Str(payload, "modelProvider")),
			); provider != "" {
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
	default:
		if usage := sources.Sub(m, "usage"); usage != nil {
			st.processLegacyUsage(m, usage, tsText)
		}
	}
}

func (st *parserState) processSessionMeta(payload map[string]any) {
	if st.sawMeta || payload == nil {
		return
	}
	st.sawMeta = true
	id := strings.TrimSpace(sources.Str(payload, "id"))
	sessionID := strings.TrimSpace(sources.Str(payload, "session_id"))
	if id != "" {
		st.externalID = id
	} else if sessionID != "" {
		st.externalID = sessionID
	}
	if git := sources.Sub(payload, "git"); git != nil {
		st.gitBranch = strings.TrimSpace(sources.Str(git, "branch"))
	}
	if provider := firstNonEmpty(
		strings.TrimSpace(sources.Str(payload, "model_provider")),
		strings.TrimSpace(sources.Str(payload, "modelProvider")),
	); provider != "" {
		st.provider = provider
	}
	if source := sources.Sub(payload, "source"); source != nil {
		if sub := sources.Sub(source, "subagent"); sub != nil {
			st.isSubagent = true
			if spawn := sources.Sub(sub, "thread_spawn"); spawn != nil {
				if parent := firstNonEmpty(
					strings.TrimSpace(sources.Str(spawn, "parent_thread_id")),
					strings.TrimSpace(sources.Str(spawn, "parentThreadId")),
					strings.TrimSpace(sources.Str(spawn, "parent_id")),
				); parent != "" {
					st.parentID = parent
				}
			}
		}
	}
	threadSource := strings.ToLower(strings.TrimSpace(sources.Str(payload, "thread_source")))
	if threadSource == "subagent" || threadSource == "guardian_review" {
		st.isSubagent = true
	}
	if st.parentID == "" {
		st.parentID = firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "parent_thread_id")),
			strings.TrimSpace(sources.Str(payload, "parentThreadId")),
			strings.TrimSpace(sources.Str(payload, "forked_from_id")),
			strings.TrimSpace(sources.Str(payload, "forkedFromId")),
		)
	}
	if st.parentID == "" && st.isSubagent && sessionID != "" && id != "" && sessionID != id {
		st.parentID = sessionID
	}
}

func (st *parserState) processEventMsg(payload map[string]any, tsText string, tsTime, promptTm time.Time) {
	if payload == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(payload, "type"))) {
	case "user_message":
		message := sources.Str(payload, "message")
		if strings.TrimSpace(message) != "" {
			st.sawContent = true
		}
		st.acceptPrompt(message, sources.Str(payload, "turn_id"), promptTm)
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
			text := itemUserText(item)
			if strings.TrimSpace(text) != "" {
				st.sawContent = true
			}
			st.acceptPrompt(text, sources.Str(payload, "turn_id"), promptTm)
		case "agentmessage":
			if strings.TrimSpace(anyContentText(item["content"])) != "" {
				st.sawContent = true
			}
		case "commandexecution", "filechange", "mcptoolcall":
			st.sawContent = true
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
		st.addUsageTurn(&st.tcTurns, &st.pendingTC, turnID, tsText, fresh, out, cacheRead, cw, "", "")
	case "thread_settings_applied":
		settings := sources.Sub(payload, "thread_settings")
		if settings == nil {
			settings = sources.Sub(payload, "threadSettings")
		}
		if settings != nil {
			if model := strings.TrimSpace(sources.Str(settings, "model")); model != "" {
				st.model = model
			}
			if provider := firstNonEmpty(
				strings.TrimSpace(sources.Str(settings, "model_provider_id")),
				strings.TrimSpace(sources.Str(settings, "model_provider")),
				strings.TrimSpace(sources.Str(settings, "modelProviderId")),
			); provider != "" {
				st.provider = provider
			}
		}
	case "exec_command_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		o := rawOutcome{id: callID, durationMS: durationMS(payload["duration"]), ts: tsText, tsTime: tsTime}
		if code, ok := signedInt(payload["exit_code"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			v := int(code)
			o.exit = &v
		} else if code, ok := signedInt(payload["exitCode"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			v := int(code)
			o.exit = &v
		} else if code, ok := statusExit(payload["status"]); ok {
			v := code
			o.exit = &v
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "mcp_tool_call_begin":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "call_id")),
			strings.TrimSpace(sources.Str(payload, "id")),
		)
		invocation := sources.Sub(payload, "invocation")
		if invocation == nil {
			invocation = payload
		}
		server := strings.TrimSpace(sources.Str(invocation, "server"))
		tool := strings.TrimSpace(sources.Str(invocation, "tool"))
		name := strings.TrimSpace(sources.Str(invocation, "name"))
		if name == "" {
			switch {
			case server != "" && tool != "":
				name = "mcp__" + server + "__" + tool
			case tool != "":
				name = "mcp__" + tool
			case server != "":
				name = "mcp__" + server
			}
		}
		if name == "" {
			return
		}
		args := invocation["arguments"]
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: name, callID: callID, input: codexCallInput(name, "", args), ts: tsText, tsTime: tsTime,
		}})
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
		} else if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "status")), "completed") ||
			strings.EqualFold(strings.TrimSpace(sources.Str(payload, "status")), "success") {
			code = 0
		}
		v := code
		o := rawOutcome{id: callID, exit: &v, durationMS: durationMS(payload["duration"]), ts: tsText, tsTime: tsTime}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "web_search_end", "image_generation_end":
		st.sawContent = true
	case "agent_message":
		if strings.TrimSpace(sources.Str(payload, "message")) != "" {
			st.sawContent = true
		}
	case "task_complete", "turn_aborted":
		if strings.TrimSpace(sources.Str(payload, "message")) != "" ||
			strings.TrimSpace(sources.Str(payload, "last_agent_message")) != "" ||
			strings.EqualFold(strings.TrimSpace(sources.Str(payload, "type")), "task_complete") ||
			strings.EqualFold(strings.TrimSpace(sources.Str(payload, "type")), "turn_aborted") {
			st.sawContent = true
		}
	case "context_compacted":
		st.sawContent = true
	}
}

func (st *parserState) processResponseItem(payload map[string]any, tsText string, tsTime time.Time) {
	if payload == nil {
		return
	}
	typ := strings.ToLower(strings.TrimSpace(sources.Str(payload, "type")))
	switch typ {
	case "function_call", "custom_tool_call":
		name := strings.TrimSpace(sources.Str(payload, "name"))
		if name == "" {
			return
		}
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "call_id")),
			strings.TrimSpace(sources.Str(payload, "id")),
		)
		namespace := strings.TrimSpace(sources.Str(payload, "namespace"))
		var rawInput any
		if typ == "custom_tool_call" {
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
			name: name, namespace: namespace, callID: callID,
			input: codexCallInput(name, namespace, rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "function_call_output", "custom_tool_call_output":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "call_id")),
			strings.TrimSpace(sources.Str(payload, "id")),
		)
		if callID == "" {
			return
		}
		output, exit, duration := codexResultPayload(payload["output"])
		st.recordEvent(rawEvent{typ: "result", result: rawResult{
			callID: callID, output: output, exit: exit, durationMS: duration,
			ts: tsText, tsTime: tsTime,
		}})
	case "local_shell_call":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "call_id")),
			strings.TrimSpace(sources.Str(payload, "id")),
		)
		rawInput := payload["action"]
		if rawInput == nil {
			rawInput = payload["input"]
		}
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: "local_shell", callID: callID,
			input: codexCallInput("local_shell", "", rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "web_search_call":
		id := firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "id")),
			strings.TrimSpace(sources.Str(payload, "call_id")),
		)
		rawInput := payload["action"]
		if rawInput == nil {
			rawInput = payload["input"]
		}
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: "web_search", callID: id,
			input: codexCallInput("web_search", "", rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "message":
		if strings.TrimSpace(anyContentText(payload["content"])) != "" {
			st.sawContent = true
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
	provider := firstNonEmpty(
		strings.TrimSpace(sources.Str(payload, "model_provider")),
		strings.TrimSpace(sources.Str(payload, "model_provider_id")),
	)
	fresh, cacheRead, cw := splitInput(in, cached, cacheWrite)
	st.recIdx++
	st.addUsageTurn(&st.recordTurns, &st.pendingRec, turnID, tsText, fresh, out, cacheRead, cw, model, provider)
}

func (st *parserState) processLegacyUsage(m, usage map[string]any, tsText string) {
	in := sources.Num(usage, "input_tokens")
	out := sources.Num(usage, "output_tokens")
	cached := sources.Num(usage, "cached_input_tokens")
	if cached == 0 {
		cached = sources.Num(usage, "cache_read_input_tokens")
	}
	cacheWrite := sources.Num(usage, "cache_write_input_tokens")
	if cacheWrite == 0 {
		cacheWrite = sources.Num(usage, "cache_creation_input_tokens")
	}
	if in == 0 && out == 0 && cached == 0 && cacheWrite == 0 {
		return
	}
	if sid := strings.TrimSpace(sources.Str(m, "session_id")); sid != "" && st.externalID == "" {
		st.externalID = sid
	}
	if st.externalID == "" && st.fallbackID != "" {
		st.externalID = st.fallbackID
	}
	if model := strings.TrimSpace(sources.Str(m, "model")); model != "" {
		st.model = model
	}
	if provider := firstNonEmpty(
		strings.TrimSpace(sources.Str(m, "model_provider")),
		strings.TrimSpace(sources.Str(m, "provider")),
	); provider != "" {
		st.provider = provider
	}
	turnID := st.label() + ":legacy:" + strconv.Itoa(st.legacyIdx)
	st.legacyIdx++
	var fresh, cacheRead, cw int64
	if cached == 0 && cacheWrite == 0 {
		fresh = nonNeg(in)
	} else {
		fresh, cacheRead, cw = splitInput(in, cached, cacheWrite)
	}
	st.addUsageTurn(&st.legacyTurns, &st.pendingLeg, turnID, tsText, fresh, out, cacheRead, cw, "", "")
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

func (st *parserState) addUsageTurn(dst *[]contract.Turn, pending *int, turnID, tsText string, in, out, cacheRead, cacheWrite int64, turnModel, turnProvider string) {
	if len(*dst) >= maxTurns {
		st.reportLimit("additional Codex usage turns skipped")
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
	provider := firstNonEmpty(strings.TrimSpace(turnProvider), strings.TrimSpace(st.provider))
	if provider == "" {
		provider = "openai"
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
		st.reportLimit("additional Codex events skipped")
		return
	}
	st.rawEvents = append(st.rawEvents, ev)
	if ev.typ == "call" {
		st.pendingTC++
		st.pendingRec++
		st.pendingLeg++
	}
	st.sawContent = true
}

func (st *parserState) acceptPrompt(text, turnID string, ts time.Time) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if st.isSubagent {
		st.sawContent = true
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
	subAgentID  string
	diag        *sources.Diagnostics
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
	limitDiag   bool
}

func newActionBuilder(sessionID, sourcePath, startedAt string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:   sessionID,
		sourcePath:  sourcePath,
		startedAt:   startedAt,
		diag:        diag,
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		resultSeen:  map[string]bool{},
		resultIndex: map[string]int{},
		pending:     map[string]rawResult{},
		outcomes:    map[string]rawOutcome{},
	}
}

func (b *actionBuilder) canEmit() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitDiag {
		b.limitDiag = true
		b.diag.AddCount("parse-limit-reached", 1, "additional Codex actions skipped")
	}
	return false
}

func (b *actionBuilder) addCall(rc rawCall) {
	b.callSeq++
	name := strings.TrimSpace(rc.name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(rc.callID)
	if callID == "" {
		callID = "codex:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	meta := callMeta{tool: name, callID: callID, tsTime: rc.tsTime}
	if b.canEmit() {
		ts := rc.ts
		if ts == "" {
			ts = b.startedAt
		}
		kind, class, input, signals := sources.Classify(codexToolName(name, rc.namespace), rc.input)
		meta.kind = kind
		meta.class = class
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
			SubAgentID:  b.subAgentID,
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
	b.calls[key] = meta
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
		return
	}
	if outcome, ok := b.outcomes[key]; ok && !b.resultSeen[key] && (outcome.exit != nil || outcome.durationMS != nil) {
		b.emitResult(meta, key, rawResult{
			callID: callID, exit: outcome.exit, durationMS: outcome.durationMS,
			ts: outcome.ts, tsTime: outcome.tsTime,
		})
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
	if !b.canEmit() {
		return
	}
	outcome := b.outcomes[key]
	exit := rr.exit
	if exit == nil && len(rr.output) > 0 {
		if code, ok := exitCodeFromOutput(rr.output); ok {
			v := code
			exit = &v
		}
	}
	if exit == nil && outcome.exit != nil {
		v := *outcome.exit
		exit = &v
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := rr.ts
	if ts == "" {
		ts = outcome.ts
	}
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
		SubAgentID: b.subAgentID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	switch {
	case rr.durationMS != nil && *rr.durationMS >= 0 && *rr.durationMS <= maxDurationMS:
		v := *rr.durationMS
		a.DurationMS = &v
	case outcome.durationMS != nil && *outcome.durationMS >= 0 && *outcome.durationMS <= maxDurationMS:
		v := *outcome.durationMS
		a.DurationMS = &v
	case !meta.tsTime.IsZero() && !rr.tsTime.IsZero() && rr.tsTime.After(meta.tsTime):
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

func codexToolName(name, namespace string) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mcp__") {
		return raw
	}
	if ns := strings.TrimSpace(namespace); ns != "" && !strings.EqualFold(ns, "collaboration") {
		nsLower := strings.ToLower(ns)
		switch {
		case strings.HasPrefix(nsLower, "mcp__"):
			if strings.HasSuffix(ns, "__") {
				return ns + raw
			}
			return ns + "__" + raw
		case strings.HasSuffix(ns, "__"):
			return "mcp__" + ns + raw
		default:
			return "mcp__" + ns + "__" + raw
		}
	}
	if !strings.HasPrefix(lower, "mcp_") && strings.Contains(lower, "__") && !strings.HasPrefix(lower, "collaboration__") {
		return "mcp__" + raw
	}
	switch lower {
	case "exec", "exec_command", "shell", "bash", "runcommand", "run_command",
		"exec_shell", "terminal/run", "local_shell", "local_shell_call",
		"write_stdin", "container.exec":
		return "bash"
	case "web_search", "web_search_call":
		return "web_fetch"
	case "apply_patch", "patch":
		return "apply_patch"
	case "read_file", "read":
		return "read"
	case "write_file", "write":
		return "write"
	case "edit_file", "edit":
		return "edit"
	}
	return raw
}

var codexMCPInputKeys = []string{
	"query", "queries", "path", "file_path", "filePath", "notebook_path", "url", "uri",
	"pattern", "regex", "glob", "description", "target", "task_name", "session_id",
	"cell_id", "command", "cmd", "cwd", "workdir", "mode", "title", "name", "id",
	"server", "tool", "tool_name", "resource", "resource_uri", "directory",
}

var codexSafeInputKeys = []string{
	"command", "cmd", "file_path", "filePath", "notebook_path", "notebookPath", "path",
	"url", "uri", "query", "queries", "pattern", "regex", "glob", "description",
	"subagent_type", "subagentType", "question", "title", "name", "id", "shell_id",
	"bash_id", "task_id", "taskId", "session_id", "cell_id", "skill", "mode", "cwd",
	"workdir", "artifact_id", "server", "tool", "tool_name", "resource", "resource_uri",
	"directory", "task_name", "target", "agent_type", "agent_role",
}

var codexShellNames = map[string]bool{
	"exec": true, "exec_command": true, "shell": true, "bash": true,
	"runcommand": true, "run_command": true, "exec_shell": true,
	"terminal/run": true, "local_shell": true, "local_shell_call": true,
	"container.exec": true,
}

func codexCallInput(rawName, namespace string, raw any) string {
	name := strings.ToLower(strings.TrimSpace(rawName))
	ns := strings.ToLower(strings.TrimSpace(namespace))
	var args map[string]any
	var rawString string
	switch v := raw.(type) {
	case map[string]any:
		args = v
	case string:
		rawString = strings.TrimSpace(v)
		if rawString != "" {
			var parsed any
			if json.Unmarshal([]byte(rawString), &parsed) == nil {
				switch p := parsed.(type) {
				case map[string]any:
					args = p
				case string:
					rawString = strings.TrimSpace(p)
				}
			}
		}
	}

	if name == "apply_patch" || strings.Contains(name, "apply_patch") || name == "patch" {
		if args != nil {
			for _, key := range []string{"file_path", "filePath", "path"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch"} {
				if s, ok := args[key].(string); ok {
					if p := patchHeaderPath(s); p != "" {
						return p
					}
				}
			}
		}
		if p := patchHeaderPath(rawString); p != "" {
			return p
		}
		return ""
	}

	if codexShellNames[name] {
		if args != nil {
			for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv"} {
				if val, ok := args[key]; ok {
					if s := commandValue(val); s != "" {
						return s
					}
				}
			}
			return ""
		}
		return rawString
	}

	if name == "write_stdin" {
		if args != nil {
			for _, key := range []string{"session_id", "shell_id", "task_id", "taskId", "id"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
		}
		return ""
	}

	isMCP := strings.HasPrefix(name, "mcp__") || strings.HasPrefix(name, "mcp_") ||
		strings.Contains(name, "__") ||
		(ns != "" && ns != "collaboration")
	if isMCP {
		if args != nil {
			for _, key := range codexMCPInputKeys {
				if s := scalarValue(args[key]); s != "" {
					return s
				}
			}
		}
		return ""
	}

	if args != nil {
		switch name {
		case "spawn_agent", "wait_agent", "list_agents", "send_message", "followup_task", "interrupt_agent":
			for _, key := range []string{"task_name", "target", "recipient", "agent_type", "agent_role", "description"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			return ""
		case "request_user_input":
			if q := firstQuestion(args); q != "" {
				return q
			}
		case "web_search", "web_search_call":
			for _, key := range []string{"query", "queries", "url", "uri"} {
				if s := scalarValue(args[key]); s != "" {
					return s
				}
			}
		}
		for _, key := range codexSafeInputKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if (name == "web_search" || name == "web_search_call") && rawString != "" {
		return rawString
	}
	return ""
}

func patchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchPathRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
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

func scalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case float64:
		if math.IsNaN(s) || math.IsInf(s, 0) || s != math.Trunc(s) {
			return ""
		}
		return strconv.FormatInt(int64(s), 10)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case json.Number:
		return strings.TrimSpace(string(s))
	}
	return ""
}

func scalarValue(v any) string {
	if s := scalarString(v); s != "" {
		return s
	}
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			if s := scalarString(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstQuestion(args map[string]any) string {
	if qs, ok := args["questions"].([]any); ok {
		for _, raw := range qs {
			if q, ok := raw.(map[string]any); ok {
				if s := strings.TrimSpace(sources.Str(q, "question")); s != "" {
					return s
				}
			}
		}
	}
	if s := scalarString(args["question"]); s != "" {
		return s
	}
	return ""
}

func codexResultPayload(v any) (string, *int, *int64) {
	text, exit, duration := flattenResultValue(v)
	return text, exit, duration
}

func flattenResultValue(v any) (string, *int, *int64) {
	switch t := v.(type) {
	case string:
		return t, nil, nil
	case []any:
		var b strings.Builder
		var exit *int
		var duration *int64
		for _, raw := range t {
			s, e, d := flattenResultValue(raw)
			if b.Len() > 0 && s != "" {
				b.WriteString("\n")
			}
			b.WriteString(s)
			if exit == nil && e != nil {
				exit = e
			}
			if duration == nil && d != nil {
				duration = d
			}
		}
		return b.String(), exit, duration
	case map[string]any:
		var b strings.Builder
		var exit *int
		var duration *int64
		if out, ok := t["output"]; ok && out != nil {
			s, e, d := flattenResultValue(out)
			b.WriteString(s)
			exit, duration = e, d
		}
		if b.Len() == 0 {
			for _, key := range []string{"text", "content", "message"} {
				if inner, ok := t[key]; ok && inner != nil {
					s, e, d := flattenResultValue(inner)
					if s != "" {
						b.WriteString(s)
					}
					if exit == nil && e != nil {
						exit = e
					}
					if duration == nil && d != nil {
						duration = d
					}
					break
				}
			}
		}
		for _, holder := range []map[string]any{t, sources.Sub(t, "metadata")} {
			if holder == nil {
				continue
			}
			if code, ok := signedInt(holder["exit_code"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				v := int(code)
				exit = &v
			} else if code, ok := signedInt(holder["exitCode"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				v := int(code)
				exit = &v
			} else if code, ok := signedInt(holder["code"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				v := int(code)
				exit = &v
			}
			if dur := durationMS(holder["duration_seconds"]); dur != nil {
				duration = dur
			} else if dur := durationMillisValue(holder["duration_ms"]); dur != nil {
				duration = dur
			} else if dur := durationMillisValue(holder["durationMs"]); dur != nil {
				duration = dur
			} else if dur := durationMS(holder["duration"]); dur != nil {
				duration = dur
			}
		}
		return b.String(), exit, duration
	}
	return "", nil, nil
}

func outputText(v any) string {
	s, _, _ := flattenResultValue(v)
	return s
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
		if typ == "input_text" || typ == "text" || typ == "" {
			b.WriteString(sources.Str(item, "text"))
		}
	}
	return b.String()
}

func itemUserText(item map[string]any) string {
	if text := userContentText(item["content"]); strings.TrimSpace(text) != "" {
		return text
	}
	return sources.Str(item, "message")
}

func toolOutcomeExit(item map[string]any) (int, bool) {
	if raw, ok := item["exit_code"]; ok && raw != nil {
		if code, ok := signedInt(raw); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			return int(code), true
		}
	}
	if raw, ok := item["exitCode"]; ok && raw != nil {
		if code, ok := signedInt(raw); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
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
	case "failed", "declined", "interrupted", "cancelled", "canceled", "error":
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
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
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
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "ms")), 64); err == nil && f >= 0 {
				ms := int64(math.Round(f))
				if ms <= maxDurationMS {
					return &ms
				}
			}
			return nil
		}
		if strings.HasSuffix(s, "s") {
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "s")), 64); err == nil && f >= 0 {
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

func durationMillisValue(v any) *int64 {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t < 0 {
			return nil
		}
		ms := int64(math.Round(t))
		if ms < 0 || ms > maxDurationMS {
			return nil
		}
		return &ms
	case int64:
		if t < 0 || t > maxDurationMS {
			return nil
		}
		ms := t
		return &ms
	case string:
		s := strings.TrimSpace(strings.ToLower(t))
		if s == "" {
			return nil
		}
		if strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ms") {
			return durationMS(s)
		}
		if f, err := strconv.ParseFloat(strings.TrimSuffix(s, "ms"), 64); err == nil && f >= 0 {
			ms := int64(math.Round(f))
			if ms <= maxDurationMS {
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
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jsonl.zstd", ".jsonl.zst", ".jsonl"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
