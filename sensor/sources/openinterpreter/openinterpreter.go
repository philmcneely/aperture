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
	maxRolloutFiles  = 2000
	maxTurns         = 2000
	maxActions       = 5000
	maxRawEvents     = 20_000
	maxWalkDepth     = 8
	maxRolloutBytes  = 64 * 1024 * 1024
	maxResultText    = 256 * 1024
	maxDurationMS    = 31_536_000_000
	promptPairWindow = 5 * time.Second
)

var (
	rolloutSessionRe = regexp.MustCompile(`(?i)^rollout-.*-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?\.jsonl(?:\.zst)?$`)
	exitCodeRe       = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command failed with (?:exit )?code|failed with (?:exit )?code|Exit code|Exit status|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe      = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_context", "environment_context_info", "environment_details",
		"environment-details", "user_info", "rules", "git_status", "attached_files",
		"memory", "memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info", "project_layout",
		"files", "folders", "external_links", "skill", "skills", "timestamp",
		"user_rules", "workspace_layout", "active_file", "current_file", "additional_data",
		"ide_state", "open_files", "workspace", "warnings", "task-notification",
	}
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
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seenLive := map[string]bool{}
	seenArchived := map[string]bool{}
	count := 0
	for _, root := range interpreterRoots() {
		if count >= maxSessions {
			break
		}
		info, err := os.Lstat(root.path)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "Open Interpreter sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Open Interpreter sessions root refused")
			continue
		}
		for _, fp := range walkRolloutFiles(root.path, diag) {
			if count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional Open Interpreter sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional Open Interpreter sessions skipped")
				break
			}
			fi, err := os.Lstat(fp)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "Open Interpreter rollout could not be inspected")
				}
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Open Interpreter rollout refused")
				continue
			}
			lower := strings.ToLower(fp)
			isZst := strings.HasSuffix(lower, ".jsonl.zst")
			if !isZst && !strings.HasSuffix(lower, ".jsonl") {
				continue
			}
			if !isZst && fi.Size() > maxRolloutBytes {
				diag.AddCount("parse-limit-reached", 1, "Open Interpreter rollout exceeds size limit")
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, diag)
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

func walkRolloutFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "Open Interpreter rollout directory could not be read")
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
				diag.AddCount("unreadable-file", 1, "Open Interpreter rollout artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked Open Interpreter rollout artifact refused")
				continue
			}
			lower := strings.ToLower(name)
			isCandidate := strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.zst")
			if info.IsDir() {
				if isCandidate {
					diag.AddCount("unsafe-session-artifact", 1, "non-regular Open Interpreter rollout refused")
					continue
				}
				walk(fp, depth+1)
				continue
			}
			if !isCandidate {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "non-regular Open Interpreter rollout refused")
				continue
			}
			if len(out) >= maxRolloutFiles {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional Open Interpreter rollout files skipped")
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

// ── parser state ────────────────────────────────────────────────────

type rawCall struct {
	name   string
	callID string
	turnID string
	input  string
	ts     string
	tsTime time.Time
}

type openOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	decision         string
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledgement  bool
	hasError         bool
	completed        bool
	markerText       string
}

type rawResult struct {
	callID string
	output string
	out    openOutcome
	ts     string
	tsTime time.Time
}

type rawOutcome struct {
	id     string
	out    openOutcome
	ts     string
	tsTime time.Time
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

	startedAt     string
	endedAt       string
	startTm       time.Time
	endTm         time.Time
	currentTurnID string
	lastTsText    string
	lastTm        time.Time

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

	rawEvents        []rawEvent
	seenResp         map[string]bool
	parseLimitReport bool
	eventLimitReport bool
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	if info, err := os.Lstat(fp); err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Open Interpreter rollout could not be inspected")
		}
		return nil
	} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Open Interpreter rollout refused")
		return nil
	} else if !strings.HasSuffix(strings.ToLower(fp), ".zst") && info.Size() > maxRolloutBytes {
		diag.AddCount("parse-limit-reached", 1, "Open Interpreter rollout exceeds size limit")
		return nil
	}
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
	startedAt, endedAt := "", ""
	if !st.startTm.IsZero() {
		startedAt = formatTS(st.startTm)
	}
	if !st.endTm.IsZero() {
		endedAt = formatTS(st.endTm)
	}
	if startedAt == "" {
		startedAt = st.startedAt
	}
	if endedAt == "" {
		endedAt = st.endedAt
	}
	if startedAt == "" && !st.fileTm.IsZero() {
		startedAt = formatTS(st.fileTm)
	}
	if endedAt == "" && !st.fileTm.IsZero() {
		endedAt = formatTS(st.fileTm)
	}
	if startedAt == "" {
		st.diag.AddCount("malformed-session-header", 1, "Open Interpreter session timestamp missing")
		return nil
	}
	if endedAt == "" {
		endedAt = startedAt
	}
	if startedTm, err := time.Parse(time.RFC3339Nano, startedAt); err == nil {
		if endedTm, err := time.Parse(time.RFC3339Nano, endedAt); err == nil && endedTm.Before(startedTm) {
			endedAt = startedAt
		}
	}

	sessionID := sources.SessionID(slug, extID)
	subAgentID := ""
	if st.isSubagent {
		subAgentID = extID
	}
	b := newActionBuilder(sessionID, fp, startedAt, subAgentID, diag)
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
		st.diag.AddCount("parse-limit-reached", 1, "additional Open Interpreter turns skipped")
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
		if st.startTm.IsZero() || recTm.Before(st.startTm) {
			st.startTm = recTm
			st.startedAt = tsText
		}
		if st.endTm.IsZero() || recTm.After(st.endTm) {
			st.endTm = recTm
			st.endedAt = tsText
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
	typ := strings.ToLower(strings.TrimSpace(sources.Str(d, "type")))
	payload := sources.Sub(d, "payload")
	if payload != nil {
		if tid := strings.TrimSpace(sources.Str(payload, "turn_id")); tid != "" {
			st.currentTurnID = tid
		}
	}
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
		threadID := strings.TrimSpace(sources.Str(payload, "thread_id"))
		ownID := st.externalID
		if ownID == "" {
			ownID = st.fallbackID
		}
		if threadID != "" && ownID != "" && !strings.EqualFold(threadID, ownID) {
			return
		}
		rawText := sources.Str(payload, "message")
		if strings.TrimSpace(rawText) != "" {
			st.sawContent = true
		}
		if !st.isSubagent && promptEligibleMaps(payload) {
			st.acceptPrompt(rawText, sources.Str(payload, "turn_id"), promptTm)
		}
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
			rawText := itemUserText(item)
			if strings.TrimSpace(rawText) != "" {
				st.sawContent = true
			}
			if !st.isSubagent && promptEligibleMaps(payload, item) {
				st.acceptPrompt(rawText, sources.Str(payload, "turn_id"), promptTm)
			}
		case "agentmessage":
			if strings.TrimSpace(anyContentText(item["content"])) != "" {
				st.sawContent = true
			}
		case "commandexecution", "filechange", "mcptoolcall":
			id := strings.TrimSpace(sources.Str(item, "id"))
			if id == "" {
				return
			}
			o := rawOutcome{id: id, ts: tsText, tsTime: tsTime}
			inspectOutcomeValue(item, &o.out, 0)
			if dm := durationMS(item["duration"]); dm != nil && o.out.explicitDuration == nil {
				o.out.explicitDuration = dm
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
		o := rawOutcome{id: callID, ts: tsText, tsTime: tsTime}
		inspectOutcomeValue(payload, &o.out, 0)
		if dm := durationMS(payload["duration"]); dm != nil && o.out.explicitDuration == nil {
			o.out.explicitDuration = dm
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "mcp_tool_call_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		o := rawOutcome{id: callID, ts: tsText, tsTime: tsTime}
		inspectOutcomeValue(payload, &o.out, 0)
		if failed := mcpResultFailed(payload["result"]); failed != nil {
			v := *failed
			o.out.explicitExit = &v
		} else if code, ok := mcpResultExit(payload["result"]); ok {
			v := code
			o.out.explicitExit = &v
		}
		if dm := durationMS(payload["duration"]); dm != nil && o.out.explicitDuration == nil {
			o.out.explicitDuration = dm
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
	case "patch_apply_end":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			return
		}
		o := rawOutcome{id: callID, ts: tsText, tsTime: tsTime}
		inspectOutcomeValue(payload, &o.out, 0)
		if o.out.explicitExit == nil && !o.out.denied && !o.out.timedOut && !o.out.cancelled && !o.out.background && !o.out.inProgress && !o.out.acknowledgement {
			if success, ok := payload["success"].(bool); ok {
				if !success {
					o.out.hasError = true
				} else {
					v := 0
					o.out.explicitExit = &v
				}
			} else if strings.EqualFold(strings.TrimSpace(sources.Str(payload, "status")), "completed") {
				v := 0
				o.out.explicitExit = &v
			}
		}
		st.recordEvent(rawEvent{typ: "outcome", outcome: o})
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
			name: name, callID: callID, turnID: st.currentTurnID,
			input: openInterpreterToolInput(name, rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "function_call_output", "custom_tool_call_output":
		callID := strings.TrimSpace(sources.Str(payload, "call_id"))
		if callID == "" {
			callID = strings.TrimSpace(sources.Str(payload, "id"))
		}
		if callID == "" {
			return
		}
		output := outputText(payload["output"])
		if len(output) > maxResultText {
			output = output[:maxResultText]
		}
		rr := rawResult{
			callID: callID, output: output, ts: tsText, tsTime: tsTime,
		}
		inspectOutcomeValue(payload, &rr.out, 0)
		if dm := durationMS(payload["duration"]); dm != nil && rr.out.explicitDuration == nil {
			rr.out.explicitDuration = dm
		}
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
			name: "local_shell", callID: callID, turnID: st.currentTurnID,
			input: openInterpreterToolInput("local_shell", rawInput), ts: tsText, tsTime: tsTime,
		}})
	case "web_search_call":
		action := sources.Sub(payload, "action")
		id := strings.TrimSpace(sources.Str(payload, "id"))
		if id == "" {
			id = strings.TrimSpace(sources.Str(payload, "call_id"))
		}
		rawInput := openInterpreterToolInput("web_search", action)
		st.recordEvent(rawEvent{typ: "call", call: rawCall{
			name: "web_search", callID: id, turnID: st.currentTurnID, input: rawInput, ts: tsText, tsTime: tsTime,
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
		if !st.parseLimitReport {
			st.parseLimitReport = true
			st.diag.AddCount("parse-limit-reached", 1, "additional Open Interpreter turns skipped")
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
		if !st.eventLimitReport {
			st.eventLimitReport = true
			st.diag.AddCount("event-limit-reached", 1, "additional Open Interpreter events skipped")
			st.diag.AddCount("parse-limit-reached", 1, "additional Open Interpreter events skipped")
		}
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
	if st.isSubagent {
		return
	}
	text = strings.TrimSpace(stripReminderBlocks(text))
	if text == "" || strings.HasPrefix(text, "<") || isSystemText(text) || looksLikeRawJSON(text) {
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

// ── prompt gating ───────────────────────────────────────────────────

func promptEligibleMaps(maps ...map[string]any) bool {
	for _, m := range maps {
		if m == nil {
			continue
		}
		if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
			return false
		}
		for _, key := range []string{
			"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
			"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
			"is_auto", "isAuto", "is_automated", "isAutomated",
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
		for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
		}
		for _, key := range []string{"userMessageSource", "user_message_source"} {
			if source := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); source != "" {
				switch source {
				case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
					"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
				default:
					return false
				}
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
			switch source {
			case "system", "automation", "automated", "scheduled", "cron", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected":
				return false
			}
		}
	}
	return true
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
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		"<environment_context", "<environment_details", "<user_info", "<rules>",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(trimmed))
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
	actionLimit bool
}

func newActionBuilder(sessionID, sourcePath, startedAt, subAgentID string, diag *sources.Diagnostics) *actionBuilder {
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
		outcomes:    map[string]rawOutcome{},
	}
}

func (b *actionBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *actionBuilder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.limitDiag("parse-limit-reached", "additional Open Interpreter actions skipped")
}

func (b *actionBuilder) limitDiag(kind, message string) {
	if b.diag != nil {
		b.diag.AddCount(kind, 1, message)
	}
}

func (b *actionBuilder) addCall(rc rawCall) {
	name := strings.TrimSpace(rc.name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(rc.callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.callSeq++
			callID = "open-interpreter:call:" + strconv.Itoa(b.callSeq)
			if !b.seenCalls[strings.ToLower(callID)] {
				break
			}
		}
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
	kind, class, input, signals := sources.Classify(openInterpreterToolName(name), rc.input)
	meta := callMeta{
		tool: name, kind: kind, class: class, callID: callID,
		turnID: rc.turnID, tsTime: rc.tsTime,
	}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(rc.turnID), 200),
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(name, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SubAgentID:  redact.Cap(b.subAgentID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   b.sourceRef(),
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
		return
	}
	if stored, ok := b.outcomes[key]; ok && !b.resultSeen[key] && stored.out.hasOutcome() {
		b.emitResult(meta, key, rawResult{
			callID: callID, out: stored.out, ts: stored.ts, tsTime: stored.tsTime,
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
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	stored := b.outcomes[key]
	out := mergeOpenOutcomes(rr.out, stored.out)
	text := rr.output
	if out.markerText != "" {
		if text != "" {
			text += "\n" + out.markerText
		} else {
			text = out.markerText
		}
	}
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lower := strings.ToLower(text)
	if containsAny(lower, []string{
		"the user has declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied",
		"request was rejected", "user denied permission",
	}) {
		out.denied = true
	}
	if containsAny(lower, []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"}) {
		out.timedOut = true
	}
	if containsAny(lower, []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	}) {
		out.cancelled = true
	}
	if containsAny(lower, []string{"background shell started", "moved to background", "running in background", "backgrounded", "command running in background"}) {
		out.background = true
	}
	exit := computeOpenInterpreterExit(meta.kind, out, text)
	decision := out.decision
	if out.denied {
		decision = "deny"
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := firstNonEmpty(rr.ts, stored.ts, b.startedAt)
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
		SubAgentID: redact.Cap(b.subAgentID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   decision,
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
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
	stored, exists := b.outcomes[key]
	if !exists {
		stored = o
	} else {
		stored.out = mergeOpenOutcomes(o.out, stored.out)
		if stored.ts == "" && o.ts != "" {
			stored.ts = o.ts
			stored.tsTime = o.tsTime
		}
	}
	b.outcomes[key] = stored
	if meta, ok := b.calls[key]; ok && !b.resultSeen[key] && stored.out.hasOutcome() {
		b.emitResult(meta, key, rawResult{
			callID: id, out: stored.out, ts: stored.ts, tsTime: stored.tsTime,
		})
		return
	}
	if idx, ok := b.resultIndex[key]; ok {
		a := &b.actions[idx]
		meta := b.calls[key]
		switch {
		case stored.out.explicitExit != nil:
			a.ExitCode = clampExit(stored.out.explicitExit)
		case stored.out.denied || stored.out.timedOut || stored.out.cancelled ||
			stored.out.background || stored.out.inProgress || stored.out.acknowledgement ||
			stored.out.hasError:
			a.ExitCode = computeOpenInterpreterExit(meta.kind, stored.out, stored.out.markerText)
		case stored.out.completed && a.ExitCode == nil:
			a.ExitCode = computeOpenInterpreterExit(meta.kind, stored.out, stored.out.markerText)
		}
		if stored.out.denied {
			a.Decision = "deny"
		} else if stored.out.decision != "" {
			a.Decision = stored.out.decision
		}
		// A structured end-event duration is authoritative over the duration
		// derived from call/result record timestamps.
		if stored.out.explicitDuration != nil && *stored.out.explicitDuration >= 0 && *stored.out.explicitDuration <= maxDurationMS {
			v := *stored.out.explicitDuration
			a.DurationMS = &v
		}
	}
}

func mergeOpenOutcomes(primary, fallback openOutcome) openOutcome {
	out := primary
	if out.explicitExit == nil {
		out.explicitExit = fallback.explicitExit
	}
	if out.explicitDuration == nil {
		out.explicitDuration = fallback.explicitDuration
	}
	if out.decision == "" {
		out.decision = fallback.decision
	}
	out.denied = out.denied || fallback.denied
	out.timedOut = out.timedOut || fallback.timedOut
	out.cancelled = out.cancelled || fallback.cancelled
	out.background = out.background || fallback.background
	out.inProgress = out.inProgress || fallback.inProgress
	out.acknowledgement = out.acknowledgement || fallback.acknowledgement
	out.hasError = out.hasError || fallback.hasError
	out.completed = out.completed || fallback.completed
	if out.markerText == "" {
		out.markerText = fallback.markerText
	} else if fallback.markerText != "" && out.markerText != fallback.markerText {
		merged := out.markerText + "\n" + fallback.markerText
		if len(merged) > maxResultText {
			merged = merged[:maxResultText]
		}
		out.markerText = merged
	}
	return out
}

func (o openOutcome) hasExitSignal() bool {
	return o.explicitExit != nil || o.denied || o.timedOut || o.cancelled ||
		o.background || o.inProgress || o.acknowledgement || o.hasError || o.completed
}

func (o openOutcome) hasOutcome() bool {
	return o.hasExitSignal() || o.explicitDuration != nil || o.decision != ""
}

func clampExit(v *int) *int {
	if v == nil || *v < -2147483648 || *v > 2147483647 {
		return nil
	}
	cv := *v
	return &cv
}

func computeOpenInterpreterExit(kind string, out openOutcome, text string) *int {
	if out.explicitExit != nil {
		if v := clampExit(out.explicitExit); v != nil {
			return v
		}
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledgement {
		return nil
	}
	if kind == "bash" {
		if code, ok := exitCodeFromOutput(text); ok {
			v := code
			return &v
		}
		if noExitAcknowledgement(strings.ToLower(text)) {
			return nil
		}
		if out.hasError {
			v := 1
			return &v
		}
		v := 0
		return &v
	}
	if out.hasError {
		v := 1
		return &v
	}
	return nil
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"unknown exit code", "exit code: <undefined", "pending approval", "waiting for approval",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func containsAny(lower string, markers []string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func appendMarker(out *openOutcome, text string) {
	if text == "" {
		return
	}
	if out.markerText == "" {
		if len(text) > maxResultText {
			text = text[:maxResultText]
		}
		out.markerText = text
		return
	}
	merged := out.markerText + "\n" + text
	if len(merged) > maxResultText {
		merged = merged[:maxResultText]
	}
	out.markerText = merged
}

func inspectOutcomeValue(v any, out *openOutcome, depth int) {
	if v == nil || depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for key, raw := range t {
			lk := strings.ToLower(strings.TrimSpace(key))
			switch lk {
			case "content", "body", "diff", "patch", "old_string", "new_string", "oldtext", "newtext",
				"code", "code_content", "new_content", "original_content", "prompt", "arguments", "args",
				"command", "cmd", "stderr_output", "raw":
				continue
			case "output", "stdout", "stderr", "message", "text", "aggregated_output", "aggregatedoutput",
				"formatted_output", "formattedoutput", "combined_output", "combinedoutput":
				if s, ok := raw.(string); ok {
					appendMarker(out, s)
				}
				continue
			}
			switch lk {
			case "exit_code", "exitcode", "exitstatus", "exit_status", "returncode", "return_code", "exit":
				if n, ok := signedInt(raw); ok && n >= -2147483648 && n <= 2147483647 {
					cv := int(n)
					out.explicitExit = &cv
				}
			case "duration_ms", "durationms", "elapsed_ms", "elapsedms", "elapsed_time_ms", "elapsedtimems",
				"elapsed", "total_duration_ms", "totaldurationms", "duration":
				if n, ok := signedInt(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			case "duration_seconds", "durationseconds", "elapsed_seconds", "elapsedseconds", "wall_time_seconds", "walltimeseconds":
				if f, ok := floatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						out.explicitDuration = &ms
					}
				}
			case "status", "outcome", "state", "terminal_status", "terminalstatus":
				if s, ok := raw.(string); ok {
					applyOpenOutcomeStatus(out, strings.ToLower(strings.TrimSpace(s)))
				} else if sm := mapValueAny(raw); sm != nil {
					if s, ok := sm["status"].(string); ok {
						applyOpenOutcomeStatus(out, strings.ToLower(strings.TrimSpace(s)))
					}
				}
			case "is_error", "iserror", "error", "failure":
				if truthyValue(raw) || mapValueAny(raw) != nil {
					out.hasError = true
				}
				if s, ok := raw.(string); ok && s != "" {
					appendMarker(out, s)
				}
			case "success":
				if b, ok := raw.(bool); ok && !b {
					out.hasError = true
				}
			case "user_rejected", "userrejected", "user_denied", "userdenied", "denied", "rejected", "permission_denied", "permissiondenied":
				if truthyValue(raw) || mapValueAny(raw) != nil {
					out.denied = true
					out.decision = "deny"
				}
			case "cancelled", "canceled", "interrupted", "aborted":
				if truthyValue(raw) || mapValueAny(raw) != nil {
					out.cancelled = true
				}
			case "timed_out", "timedout", "timeout":
				if truthyValue(raw) || mapValueAny(raw) != nil {
					out.timedOut = true
				}
			case "background", "is_background", "isbackground", "backgrounded", "runinbackground", "run_in_background":
				if truthyValue(raw) {
					out.background = true
				}
			case "acknowledgement_type", "acknowledgment_type", "acknowledgementtype", "acknowledgmenttype":
				if strings.TrimSpace(anyScalarString(raw)) != "" {
					out.acknowledgement = true
				}
			case "acknowledgement", "acknowledgment":
				if truthyValue(raw) || mapValueAny(raw) != nil {
					out.acknowledgement = true
				}
			case "in_progress", "inprogress", "pending":
				if truthyValue(raw) {
					out.inProgress = true
				}
			case "metadata", "tool_user_result", "tooluseresult", "tool_result", "toolresult", "result", "details", "info":
				inspectOutcomeContainer(raw, out, depth+1)
			default:
				switch raw.(type) {
				case map[string]any, []any:
					inspectOutcomeValue(raw, out, depth+1)
				}
			}
		}
	case string:
		inspectOutcomeContainer(t, out, depth)
	case []any:
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				inspectOutcomeValue(m, out, depth+1)
			}
		}
	}
}

func inspectOutcomeContainer(v any, out *openOutcome, depth int) {
	if v == nil || depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		inspectOutcomeValue(t, out, depth)
	case string:
		trimmed := strings.TrimSpace(t)
		if len(trimmed) == 0 || len(trimmed) > maxResultText || !strings.HasPrefix(trimmed, "{") {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil && m != nil {
			inspectOutcomeValue(m, out, depth)
		}
	}
}

func applyOpenOutcomeStatus(out *openOutcome, status string) {
	switch status {
	case "denied", "rejected", "declined", "blocked", "permission_denied", "permissiondenied":
		out.denied = true
		out.decision = "deny"
	case "cancelled", "canceled", "interrupted", "aborted":
		out.cancelled = true
	case "timeout", "timed_out", "timedout":
		out.timedOut = true
	case "background", "backgrounded":
		out.background = true
	case "in_progress", "in-progress", "running", "pending", "pending_approval", "pendingapproval",
		"queued", "started", "waiting", "awaiting_approval", "acknowledged", "acknowledgement", "acknowledgment":
		out.inProgress = true
	case "error", "failed", "failure":
		out.hasError = true
	case "completed", "succeeded", "success", "done":
		out.completed = true
	}
}

func anyScalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	case json.Number:
		return t.String()
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return ""
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func mapValueAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func floatValue(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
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

var openInterpreterPathKeys = []string{
	"file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "directory",
	"directory_path_uri", "directoryPathUri", "resource_uri", "resource_uri_uri",
	"uri", "filename", "file",
}

var openInterpreterSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "q", "search_term", "searchTerm", "pattern", "patterns",
	"regex", "include", "glob", "glob_pattern", "globPattern", "filePattern",
	"description", "name", "title", "id", "target", "agent_type", "agentType",
	"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
	"toolName", "resource", "resource_uri", "skill", "skill_name", "mode",
	"operation", "question", "questionnaire", "questions", "task_id", "taskId",
	"session_id", "shell_id", "document_id", "documentId",
}

var openInterpreterMCPSafeKeys = []string{
	"query", "queries", "q", "search_term", "searchTerm", "path", "paths",
	"file_path", "filePath", "url", "uri", "pattern", "patterns", "regex",
	"glob", "description", "name", "id", "title", "target", "command", "cmd",
	"cwd", "workdir", "directory", "mode", "resource", "resource_uri",
	"operation", "skill", "server", "serverName", "tool", "tool_name", "toolName",
	"document_id", "documentId", "domain",
}

func openInterpreterArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) != nil {
				return nil, ""
			}
			switch p := parsed.(type) {
			case map[string]any:
				return p, ""
			case string:
				return nil, strings.TrimSpace(p)
			default:
				return nil, ""
			}
		}
		return nil, raw
	}
	return nil, ""
}

func openInterpreterScalar(v any) string {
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
			if s := openInterpreterScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func openInterpreterFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := openInterpreterScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func patchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func openInterpreterPatchPath(m map[string]any) string {
	if m == nil {
		return ""
	}
	if p := openInterpreterFirstScalar(m, openInterpreterPathKeys...); p != "" {
		return p
	}
	for _, key := range []string{"patch", "patchText", "patch_text", "patchContent", "patch_content", "input", "diff"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		if text, ok := v.(string); ok {
			if p := patchHeaderPath(text); p != "" {
				return p
			}
		}
	}
	return ""
}

func isOpenInterpreterCommandName(lower, norm string) bool {
	if norm == "bash" {
		return true
	}
	switch lower {
	case "exec", "exec_command", "shell", "bash", "runcommand", "run_command",
		"exec_shell", "terminal/run", "local_shell", "local_shell_call",
		"write_stdin", "container.exec":
		return true
	}
	return strings.Contains(lower, "bash") || strings.Contains(lower, "shell") || strings.Contains(lower, "terminal")
}

func isOpenInterpreterPatchName(lower string) bool {
	return lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch")
}

func isOpenInterpreterMCPName(lower, norm string) bool {
	return strings.HasPrefix(lower, "mcp__") || lower == "mcp" || strings.Contains(lower, "mcp_tool") ||
		strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp:") ||
		strings.HasPrefix(norm, "mcp__") || strings.HasPrefix(norm, "mcp")
}

func openInterpreterRawAllowed(lower, norm string) bool {
	return isOpenInterpreterCommandName(lower, norm) ||
		isOpenInterpreterPatchName(lower) ||
		strings.Contains(lower, "read") || lower == "view" || lower == "cat" ||
		strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "list") ||
		strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "url") || strings.Contains(lower, "browse") ||
		lower == "find" || lower == "ls"
}

func openInterpreterToolInput(toolName string, v any) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	norm := strings.ToLower(openInterpreterToolName(toolName))
	args, rawString := openInterpreterArgsMap(v)
	if isOpenInterpreterPatchName(lower) {
		if args != nil {
			return openInterpreterPatchPath(args)
		}
		return patchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if openInterpreterRawAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	if isOpenInterpreterMCPName(lower, norm) || strings.HasPrefix(norm, "mcp__") {
		if s := openInterpreterMCPSafeInput(args); s != "" {
			return s
		}
		return ""
	}
	if isOpenInterpreterCommandName(lower, norm) {
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "script", "argv"} {
			if val, ok := args[key]; ok {
				if s := commandValue(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	get := func(keys ...string) string { return openInterpreterFirstScalar(args, keys...) }
	switch {
	case strings.Contains(lower, "web") || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "browse"):
		if strings.Contains(lower, "search") {
			if s := get("query", "queries", "q", "search_term", "searchTerm", "url", "uri"); s != "" {
				return s
			}
		}
		if s := get("url", "Url", "URI", "uri", "query", "queries", "q", "search_term", "searchTerm"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "read") || lower == "view" || lower == "cat" || lower == "view_file":
		if s := get(openInterpreterPathKeys...); s != "" {
			return s
		}
		return get("uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case strings.Contains(lower, "write") || strings.Contains(lower, "create_file"):
		if s := get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "edit") || strings.Contains(lower, "replace") || strings.Contains(lower, "patch"):
		if p := openInterpreterPatchPath(args); p != "" {
			return p
		}
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile")
	case strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "find"):
		if strings.Contains(lower, "find_files") || strings.Contains(lower, "glob") {
			if s := get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory"); s != "" {
				return s
			}
		}
		if s := get("pattern", "patterns", "query", "queries", "regex", "search_term", "searchTerm", "include", "glob", "path", "directory"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "list") || lower == "ls" || strings.Contains(lower, "glob"):
		if s := get("path", "paths", "directory", "dir", "pattern", "glob"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "question") || strings.Contains(lower, "ask"):
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(sources.Str(q, "question"), sources.Str(q, "title"), sources.Str(q, "name")); s != "" {
						return s
					}
				}
			}
		}
		if s := get("questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if s := get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId"); s != "" {
			return s
		}
		return ""
	}
	if s := get(openInterpreterSafeInputKeys...); s != "" {
		return s
	}
	return ""
}

// openInterpreterArgsInput retains the legacy generic scalar extractor for
// callers that classify without a tool name; it never falls back to raw JSON.
func openInterpreterArgsInput(v any) string {
	return openInterpreterToolInput("", v)
}

func openInterpreterMCPSafeInput(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range openInterpreterMCPSafeKeys {
		if s := openInterpreterScalar(m[key]); s != "" {
			return s
		}
	}
	for _, container := range []string{"arguments", "args", "params", "input", "parameters"} {
		if nested, _ := openInterpreterArgsMap(m[container]); nested != nil {
			for _, key := range openInterpreterMCPSafeKeys {
				if s := openInterpreterScalar(nested[key]); s != "" {
					return s
				}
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
				if s := firstNonEmpty(sources.Str(item, "command"), sources.Str(item, "value"), sources.Str(item, "text")); s != "" {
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
		if reduced := reduceOpenInterpreterShell(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func reduceOpenInterpreterShell(parts []string) string {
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
		if !promptEligibleMaps(item) {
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
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && len(trimmed) <= maxResultText {
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
				if raw, ok := m[key]; ok && raw != nil {
					if n, ok := signedInt(raw); ok && n >= -2147483648 && n <= 2147483647 {
						return int(n), true
					}
				}
			}
		}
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
	switch {
	case v >= 1e17:
		return time.Unix(0, int64(math.Round(v))).UTC()
	case v >= 1e14:
		return time.Unix(0, int64(math.Round(v*1000))).UTC()
	case v >= 1e11:
		return time.UnixMilli(int64(math.Round(v))).UTC()
	default:
		sec, frac := math.Modf(v)
		nsec := int64(math.Round(frac * 1e9))
		nsec = int64(math.Round(float64(nsec)/1000)) * 1000
		return time.Unix(int64(sec), nsec).UTC()
	}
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
