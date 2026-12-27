// Package openhands reads OpenHands V1/V0 conversation event stores under
// ~/.openhands/conversations/<conversation-id>/events/*.json(.zst).
//
// Event files are individually JSON-encoded events sorted by filename
// sequence (event-00000-*.json, ...). Supported event kinds:
//   - MessageEvent: prompt-secret scanning is limited to genuine human user
//     messages (source=user) visible text content; agent/environment messages,
//     synthetic framework messages, images/attachments, system prompts,
//     condensation summaries, thoughts/reasoning, and raw JSON are never
//     scanned or emitted as prompts;
//   - ActionEvent: tool calls become classified actions with native tool
//     names/IDs and safe scalar inputs only. TerminalAction commands map to
//     bash; FileEditorAction maps to read/write/edit with only the path
//     (file_text/old_str/new_str never emitted); MCPToolAction keeps safe MCP
//     names; DelegateAction maps to agent; ThinkAction/FinishAction/
//     TaskTrackerAction are skipped. Thoughts/reasoning/security risk payloads
//     are never prompt-scanned or emitted.
//   - ObservationEvent / UserRejectObservation / AgentErrorEvent: pair to
//     pending calls by tool_call_id/action_id/tool_name with structured
//     observation/metadata/extras exit codes, in-memory exit-code text
//     fallback, foreground shell success 0, errors/denials/rejections 1,
//     timeout/cancelled acknowledgements without invented exit codes, and
//     durations derived only from explicit action/observation event
//     timestamps. Observation outputs are never emitted.
//   - ConversationStateUpdateEvent stats usage_to_metrics.<component>
//     token_usages (or the latest event llm_metrics snapshot) become turns
//     preserving prompt/completion/cache read/cache write counters with fresh
//     input = prompt_tokens - cache_read_tokens - cache_write_tokens clamped;
//     reasoning_tokens is never double-added. When token_usages are absent,
//     accumulated_token_usage becomes one rollup turn per component; sessions
//     without metrics emit a zero-token session_rollup with tool-call count.
//
// Event timestamps accept RFC3339 with or without fractional seconds and
// naive UTC ISO timestamps (OpenHands writes timestamps without timezone).
// Symlinked/non-regular conversation roots/directories/event files are
// refused; malformed JSON events, read failures, symlink refusals, and parse
// limits emit content-free diagnostics.
package openhands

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
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "openhands"

const (
	maxConversations = 500
	maxEvents        = 20000
	maxEventBytes    = 16 * 1024 * 1024
	maxTurns         = 2000
	maxActions       = 5000
	maxDurationMS    = 31_536_000_000
	maxExitCodeText  = 256 * 1024
	maxExitCodeMatch = 64
)

var openhandsExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("openhands.conversations") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type pendingCall struct {
	callID      string
	actionID    string
	toolName    string
	kind        string
	class       string
	input       string
	ts          string
	tsMS        int64
	hasTS       bool
	actionIndex int
}

type openhandsBuilder struct {
	sessionID        string
	externalID       string
	sourcePath       string
	attribution      contract.Attribution
	diag             *sources.Diagnostics
	prompts          *sources.PromptScanner
	fallbackTS       string
	startedAt        string
	endedAt          string
	turns            []contract.Turn
	actions          []contract.ActionEvent
	calls            map[string]*pendingCall
	resultsSeen      map[string]bool
	latestLLMMetrics map[string]any
	latestStats      map[string]map[string]any
	latestMetricsTS  string
	pendingOrder     []string
	seq              int
	toolCalls        int
	turnLimit        bool
	actionLimit      bool
	sawEvent         bool
	events           int
	model            string
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}

	for _, root := range paths.ResolveAll("openhands.conversations") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "OpenHands conversations root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-openhands-artifact", 1, "symlinked or non-regular OpenHands conversations root refused")
			continue
		}
		convs, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-openhands-store", 1, "OpenHands conversations directory could not be read")
			continue
		}
		sort.Slice(convs, func(i, j int) bool { return convs[i].Name() < convs[j].Name() })
		for _, conv := range convs {
			if strings.HasPrefix(conv.Name(), ".") || !conv.IsDir() {
				continue
			}
			convDir := filepath.Join(root, conv.Name())
			convInfo, err := os.Lstat(convDir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "OpenHands conversation directory could not be inspected")
				continue
			}
			if convInfo.Mode()&os.ModeSymlink != 0 || !convInfo.IsDir() {
				diag.AddCount("unsafe-openhands-artifact", 1, "symlinked or non-regular OpenHands conversation directory refused")
				continue
			}
			evDir := filepath.Join(convDir, "events")
			evInfo, err := os.Lstat(evDir)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "OpenHands events directory could not be inspected")
				}
				continue
			}
			if evInfo.Mode()&os.ModeSymlink != 0 || !evInfo.IsDir() {
				diag.AddCount("unsafe-openhands-artifact", 1, "symlinked or non-regular OpenHands events directory refused")
				continue
			}
			entries, err := os.ReadDir(evDir)
			if err != nil {
				diag.AddCount("unreadable-openhands-store", 1, "OpenHands events directory could not be read")
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			var files []string
			newestMS := int64(0)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".") || e.IsDir() || !isEventFile(e.Name()) {
					continue
				}
				fp := filepath.Join(evDir, e.Name())
				fi, err := os.Lstat(fp)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "OpenHands event file could not be inspected")
					continue
				}
				if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
					diag.AddCount("unsafe-openhands-artifact", 1, "symlinked or non-regular OpenHands event file refused")
					continue
				}
				files = append(files, fp)
				if fi.ModTime().UnixMilli() > newestMS {
					newestMS = fi.ModTime().UnixMilli()
				}
			}
			if len(files) == 0 {
				continue
			}
			if newestMS > 0 && newestMS < opts.SinceMillis {
				continue
			}
			if len(out) >= maxConversations {
				reportLimit("additional OpenHands sessions skipped")
				return out, nil
			}
			sess := scanConversation(conv.Name(), files, newestMS, opts, diag, reportLimit)
			if sess != nil && !beforeSince(sess, opts.SinceMillis) {
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

func isEventFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") ||
		strings.HasSuffix(lower, ".json.zst") ||
		strings.HasSuffix(lower, ".json.zstd")
}

func scanConversation(extID string, eventFiles []string, mtimeMS int64, opts sources.ScanOpts, diag *sources.Diagnostics, reportLimit func(string)) *contract.Session {
	fallbackTS := msToRFC3339(mtimeMS)
	if mtimeMS <= 0 {
		fallbackTS = time.Now().UTC().Format(time.RFC3339)
	}
	b := &openhandsBuilder{
		sessionID:   sources.SessionID(slug, extID),
		externalID:  extID,
		sourcePath:  eventFiles[0],
		attribution: opts.Attribution,
		diag:        diag,
		prompts:     sources.NewPromptScanner(),
		fallbackTS:  fallbackTS,
		calls:       map[string]*pendingCall{},
		resultsSeen: map[string]bool{},
		latestStats: map[string]map[string]any{},
	}
	for _, fp := range eventFiles {
		if b.events >= maxEvents {
			reportLimit("additional OpenHands events skipped")
			break
		}
		data, err := sources.ReadFileBounded(fp, maxEventBytes)
		if err != nil {
			lower := strings.ToLower(fp)
			if strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd") {
				diag.AddCount("zstd-decode-failed", 1, "compressed OpenHands event skipped")
			} else {
				diag.AddCount("unreadable-file", 1, "OpenHands event file skipped")
			}
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil || m == nil {
			diag.AddCount("malformed-event-json", 1, "OpenHands event JSON skipped")
			continue
		}
		b.events++
		b.sourcePath = fp
		ts := normalizeOpenHandsTS(m["timestamp"])
		if ts != "" {
			b.noteTS(ts)
		}
		b.sawEvent = true
		processEvent(b, m, ts)
	}
	if !b.sawEvent {
		return nil
	}
	return finalizeBuilder(b)
}

func (b *openhandsBuilder) noteTS(ts string) {
	if ts == "" {
		return
	}
	ms := parseTSMS(ts)
	if b.startedAt == "" || ms < parseTSMS(b.startedAt) {
		b.startedAt = ts
	}
	if b.endedAt == "" || ms > parseTSMS(b.endedAt) {
		b.endedAt = ts
	}
}

func (b *openhandsBuilder) currentTS() string {
	if b.endedAt != "" {
		return b.endedAt
	}
	return b.fallbackTS
}

func processEvent(b *openhandsBuilder, m map[string]any, ts string) {
	b.collectMetrics(m, ts)
	kind := strings.ToLower(strings.TrimSpace(stringValue(m["kind"])))
	switch kind {
	case "messageevent":
		processMessage(b, m, ts)
	case "actionevent":
		processAction(b, m, ts)
	case "observationevent":
		processObservation(b, m, ts)
	case "userrejectobservation":
		processRejection(b, m, ts)
	case "agenterrorevent":
		processAgentError(b, m, ts)
	case "conversationstateupdateevent":
		processStateUpdate(b, m)
	case "systempromptevent", "condensationsummaryevent", "conversationerrorevent":
		// Never prompt-scanned or emitted.
	default:
		// Legacy V0 message events.
		if strings.EqualFold(strings.TrimSpace(stringValue(m["action"])), "message") {
			processLegacyMessage(b, m, ts)
		}
	}
}

func (b *openhandsBuilder) collectMetrics(m map[string]any, ts string) {
	if lm := asMap(m["llm_metrics"]); lm != nil {
		b.latestLLMMetrics = lm
		if ts != "" {
			b.latestMetricsTS = ts
		}
		if model := strings.TrimSpace(stringValue(lmModel(lm))); model != "" {
			b.model = model
		}
	}
}

func lmModel(lm map[string]any) any {
	if lm == nil {
		return nil
	}
	if s := strings.TrimSpace(stringValue(lm["model_name"])); s != "" {
		return s
	}
	return lm["model"]
}

func processStateUpdate(b *openhandsBuilder, m map[string]any) {
	key := strings.ToLower(strings.TrimSpace(stringValue(m["key"])))
	value := asMap(m["value"])
	if value == nil {
		return
	}
	var stats map[string]any
	switch key {
	case "full_state":
		stats = asMap(value["stats"])
	case "stats":
		stats = value
	default:
		stats = asMap(value["stats"])
		if stats == nil && value["usage_to_metrics"] != nil {
			stats = value
		}
	}
	if stats == nil {
		return
	}
	usageToMetrics := asMap(stats["usage_to_metrics"])
	if usageToMetrics == nil {
		return
	}
	for component, raw := range usageToMetrics {
		metrics := asMap(raw)
		if metrics == nil {
			continue
		}
		b.latestStats[component] = metrics
		if model := strings.TrimSpace(stringValue(metrics["model_name"])); model != "" && b.model == "" {
			b.model = model
		}
	}
	if ts := normalizeOpenHandsTS(m["timestamp"]); ts != "" {
		b.latestMetricsTS = ts
	}
}

func processMessage(b *openhandsBuilder, m map[string]any, ts string) {
	source := strings.ToLower(strings.TrimSpace(stringValue(m["source"])))
	if source != "user" {
		return
	}
	llm := asMap(m["llm_message"])
	if llm == nil {
		return
	}
	if role := strings.ToLower(strings.TrimSpace(stringValue(llm["role"]))); role != "" && role != "user" {
		return
	}
	if text := visibleText(llm["content"]); strings.TrimSpace(text) != "" {
		b.prompts.ScanText(text)
	}
}

func processLegacyMessage(b *openhandsBuilder, m map[string]any, ts string) {
	source := strings.ToLower(strings.TrimSpace(stringValue(m["source"])))
	if source != "" && source != "user" {
		return
	}
	if llm := asMap(m["llm_message"]); llm != nil {
		if text := visibleText(llm["content"]); strings.TrimSpace(text) != "" {
			b.prompts.ScanText(text)
			return
		}
	}
	if args := asMap(m["args"]); args != nil {
		if text := visibleText(args["content"]); strings.TrimSpace(text) != "" {
			b.prompts.ScanText(text)
		}
	}
}

func visibleText(content any) string {
	switch x := content.(type) {
	case string:
		return x
	case []any:
		var out strings.Builder
		for _, raw := range x {
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(stringValue(block["type"])))
			if typ != "" && typ != "text" {
				continue
			}
			if s, ok := block["text"].(string); ok && strings.TrimSpace(s) != "" {
				out.WriteString(s)
				out.WriteByte('\n')
			}
		}
		return out.String()
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(stringValue(x["type"])))
		if typ == "" || typ == "text" {
			if s, ok := x["text"].(string); ok {
				return s
			}
		}
	}
	return ""
}

func processAction(b *openhandsBuilder, m map[string]any, ts string) {
	actionMap := asMap(m["action"])
	toolCallMap := asMap(m["tool_call"])
	if actionMap == nil && toolCallMap == nil {
		return
	}
	actionKind := strings.ToLower(strings.TrimSpace(stringValue(actionMap["kind"])))
	rawToolName := strings.TrimSpace(stringValue(m["tool_name"]))
	eventID := strings.TrimSpace(stringValue(m["id"]))
	callID := firstNonEmpty(stringValue(m["tool_call_id"]), stringValue(toolCallMap["id"]))
	var classifyName, input, displayName string
	switch actionKind {
	case "thinkaction", "finishaction", "tasktrackeraction":
		return
	case "terminalaction":
		classifyName = "Bash"
		input = scalarString(actionMap["command"])
		displayName = firstNonEmpty(rawToolName, "Bash")
	case "fileeditoraction":
		cmd := strings.ToLower(strings.TrimSpace(stringValue(actionMap["command"])))
		switch cmd {
		case "view", "read":
			classifyName = "Read"
		case "create":
			classifyName = "Write"
		default:
			classifyName = "Edit"
		}
		input = firstNonEmpty(scalarString(actionMap["path"]), scalarString(actionMap["file_path"]))
		displayName = firstNonEmpty(rawToolName, "file_editor")
	case "mcptoolaction":
		server := strings.TrimSpace(stringValue(actionMap["server_name"]))
		tool := strings.TrimSpace(stringValue(actionMap["tool_name"]))
		classifyName = "mcp"
		input = firstNonEmpty(server+"/"+tool, firstNonEmpty(server, tool))
		displayName = firstNonEmpty(rawToolName, tool)
		if displayName == "" {
			displayName = "mcp"
		}
	case "delegateaction":
		classifyName = "Agent"
		input = firstNonEmpty(scalarString(actionMap["command"]), scalarString(actionMap["description"]))
		displayName = firstNonEmpty(rawToolName, "Delegate")
	default:
		classifyName = firstNonEmpty(rawToolName, actionKind)
		input = genericActionInput(actionMap, toolCallMap)
		displayName = firstNonEmpty(rawToolName, actionKind, classifyName)
	}
	if displayName == "" || classifyName == "" {
		return
	}
	kind, class, redactedInput, signals := sources.Classify(classifyName, input)
	if callID == "" {
		callID = "openhands:call:" + strconv.Itoa(b.seq)
	}
	actionEventID := firstNonEmpty(eventID, callID)
	call := &pendingCall{
		callID: redact.Cap(redact.Text(callID), 200), actionID: actionEventID,
		toolName: redact.Cap(redact.Text(displayName), 200), kind: kind, class: class,
		input: redactedInput, actionIndex: -1,
		ts: ts, tsMS: parseTSMS(ts), hasTS: parseTSMS(ts) > 0,
	}
	if call.ts == "" {
		call.ts = b.currentTS()
		call.tsMS, call.hasTS = parseTSMS(call.ts), parseTSMS(call.ts) > 0
	}
	key := strings.ToLower(call.callID)
	b.calls[key] = call
	b.calls["action:"+strings.ToLower(call.actionID)] = call
	b.pendingOrder = append(b.pendingOrder, key)
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional OpenHands actions skipped")
		}
		b.toolCalls++
		return
	}
	seq := b.seq
	action := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "openhands", seq),
		SessionID:   b.sessionID,
		Seq:         seq,
		TS:          call.ts,
		ToolName:    call.toolName,
		Kind:        kind,
		ToolClass:   class,
		Input:       redactedInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  call.callID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if kind == "fetch" {
		action.TargetHost = sources.TargetHost(redactedInput)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		action.TargetPath = sources.TargetPath(redactedInput)
	}
	call.actionIndex = len(b.actions)
	b.actions = append(b.actions, action)
	b.seq++
	b.toolCalls++
}

func genericActionInput(actionMap, toolCallMap map[string]any) string {
	argsMap := map[string]any{}
	if toolCallMap != nil {
		switch a := toolCallMap["arguments"].(type) {
		case map[string]any:
			for k, v := range a {
				argsMap[k] = v
			}
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(a)), &m) == nil {
				for k, v := range m {
					argsMap[k] = v
				}
			}
		}
	}
	for k, v := range actionMap {
		argsMap[k] = v
	}
	for _, key := range []string{
		"command", "cmd", "path", "file_path", "filePath", "target_file",
		"url", "uri", "query", "pattern", "glob", "filePattern", "name",
		"description", "mode", "server", "tool", "tool_name", "language",
		"directory", "dir_path", "search_term",
	} {
		if s := scalarString(argsMap[key]); s != "" {
			return s
		}
	}
	return ""
}

func processObservation(b *openhandsBuilder, m map[string]any, ts string) {
	obsMap := asMap(m["observation"])
	if obsMap == nil {
		obsMap = map[string]any{}
	}
	call, callKey := lookupCall(b, m, obsMap)
	if call != nil {
		seenKey := strings.ToLower(call.callID)
		if b.resultsSeen[seenKey] {
			return
		}
		b.resultsSeen[seenKey] = true
	} else {
		seenKey := strings.ToLower(firstNonEmpty(stringValue(m["tool_call_id"]), stringValue(m["action_id"]), stringValue(m["id"]), "unknown"))
		if b.resultsSeen[seenKey] {
			return
		}
		b.resultsSeen[seenKey] = true
	}
	obsKind := strings.ToLower(strings.TrimSpace(stringValue(obsMap["kind"])))
	timeout := boolValue(obsMap["timeout"]) || boolValue(extrasMap(obsMap)["timeout"])
	cancelled := strings.Contains(obsKind, "cancel") || strings.Contains(obsKind, "interrupt")
	errorObs := strings.Contains(obsKind, "error") ||
		boolValue(obsMap["is_error"]) ||
		strings.TrimSpace(stringValue(obsMap["error"])) != ""
	explicitExit, hasExplicitExit := observationExitCode(obsMap)
	output := observationText(obsMap)
	shell := false
	toolName := firstNonEmpty(stringValue(m["tool_name"]), stringValue(obsMap["tool_name"]))
	kind, class := "other", "write"
	if call != nil {
		shell = call.kind == "bash"
		toolName = call.toolName
		kind, class = call.kind, call.class
	} else {
		if strings.Contains(obsKind, "terminal") {
			shell = true
		}
		if toolName == "" {
			toolName = "Tool"
		}
		kind, class, _, _ = sources.Classify(normalizeOpenHandsTool(toolName, obsKind), "")
	}
	exit := openhandsResultExit(explicitExit, hasExplicitExit, output, shell, errorObs, cancelled, timeout)
	var duration *int64
	resultTS := ts
	if resultTS == "" && call != nil && call.ts != "" {
		resultTS = call.ts
	}
	if resultTS == "" {
		resultTS = b.currentTS()
	}
	if call != nil && call.hasTS && parseTSMS(resultTS) > call.tsMS && parseTSMS(resultTS)-call.tsMS <= maxDurationMS {
		v := parseTSMS(resultTS) - call.tsMS
		duration = &v
	}
	emitResult(b, call, callKey, toolName, kind, class, resultTS, exit, duration)
}

func processRejection(b *openhandsBuilder, m map[string]any, ts string) {
	call, callKey := lookupCall(b, m, nil)
	if call != nil {
		seenKey := strings.ToLower(call.callID)
		if b.resultsSeen[seenKey] {
			return
		}
		b.resultsSeen[seenKey] = true
	}
	toolName := firstNonEmpty(stringValue(m["tool_name"]), "Tool")
	kind, class := "other", "write"
	if call != nil {
		toolName = call.toolName
		kind, class = call.kind, call.class
	}
	one := 1
	resultTS := ts
	if resultTS == "" {
		if call != nil {
			resultTS = call.ts
		}
		if resultTS == "" {
			resultTS = b.currentTS()
		}
	}
	var duration *int64
	if call != nil && call.hasTS && parseTSMS(resultTS) > call.tsMS && parseTSMS(resultTS)-call.tsMS <= maxDurationMS {
		v := parseTSMS(resultTS) - call.tsMS
		duration = &v
	}
	emitResult(b, call, callKey, toolName, kind, class, resultTS, &one, duration)
}

func processAgentError(b *openhandsBuilder, m map[string]any, ts string) {
	call, callKey := lookupCall(b, m, nil)
	if call == nil && strings.TrimSpace(stringValue(m["tool_call_id"])) == "" {
		return
	}
	if call != nil {
		seenKey := strings.ToLower(call.callID)
		if b.resultsSeen[seenKey] {
			return
		}
		b.resultsSeen[seenKey] = true
	}
	toolName := firstNonEmpty(stringValue(m["tool_name"]), "Tool")
	kind, class := "other", "write"
	if call != nil {
		toolName = call.toolName
		kind, class = call.kind, call.class
	}
	one := 1
	resultTS := ts
	if resultTS == "" {
		if call != nil {
			resultTS = call.ts
		}
		if resultTS == "" {
			resultTS = b.currentTS()
		}
	}
	emitResult(b, call, callKey, toolName, kind, class, resultTS, &one, nil)
}

func lookupCall(b *openhandsBuilder, m, obsMap map[string]any) (*pendingCall, string) {
	var ids []string
	ids = append(ids, strings.TrimSpace(stringValue(m["tool_call_id"])))
	if obsMap != nil {
		ids = append(ids, strings.TrimSpace(stringValue(obsMap["tool_call_id"])))
	}
	ids = append(ids, strings.TrimSpace(stringValue(m["action_id"])))
	if obsMap != nil {
		ids = append(ids, strings.TrimSpace(stringValue(obsMap["action_id"])))
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		if c := b.calls[strings.ToLower(id)]; c != nil {
			return c, strings.ToLower(id)
		}
		if c := b.calls["action:"+strings.ToLower(id)]; c != nil {
			return c, "action:" + strings.ToLower(id)
		}
	}
	name := strings.ToLower(strings.TrimSpace(firstNonEmpty(stringValue(m["tool_name"]), stringValue(obsMap["tool_name"]))))
	if name != "" {
		for _, key := range b.pendingOrder {
			if c := b.calls[key]; c != nil && !b.resultsSeen[strings.ToLower(c.callID)] && strings.ToLower(c.toolName) == name {
				return c, key
			}
		}
	}
	return nil, ""
}

func emitResult(b *openhandsBuilder, call *pendingCall, callKey, toolName, kind, class, ts string, exit *int, duration *int64) {
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional OpenHands actions skipped")
		}
		return
	}
	callID := ""
	if call != nil {
		callID = call.callID
	} else {
		callID = "openhands:result:" + strconv.Itoa(b.seq)
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	seq := b.seq
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "openhands", seq),
		SessionID:  b.sessionID,
		Seq:        seq,
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(toolName), 200),
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: callID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
		ExitCode:   exit,
		DurationMS: duration,
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func observationExitCode(obsMap map[string]any) (int, bool) {
	for _, m := range []map[string]any{obsMap, asMap(obsMap["metadata"]), extrasMap(obsMap)} {
		if m == nil {
			continue
		}
		for _, key := range []string{"exit_code", "exitCode", "exitCodeV2", "returnCode", "returncode"} {
			if n, ok := intFromAny(m[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				return int(n), true
			}
		}
	}
	return 0, false
}

func observationText(obsMap map[string]any) string {
	var out string
	for _, key := range []string{"content", "text", "output", "message", "error", "stdout", "stderr"} {
		if v, ok := obsMap[key]; ok {
			if s := visibleText(v); s != "" {
				out += "\n" + s
			} else if s := scalarString(v); s != "" {
				out += "\n" + s
			}
		}
	}
	if len(out) > maxExitCodeText {
		out = out[:maxExitCodeText]
	}
	return out
}

func openhandsResultExit(explicit int, hasExplicit bool, output string, shell, errorObs, cancelled, timeout bool) *int {
	if hasExplicit && !timeout && !cancelled {
		v := explicit
		return &v
	}
	if timeout || cancelled {
		return nil
	}
	if code, ok := lastExitCode(output); ok {
		return &code
	}
	if errorObs {
		v := 1
		return &v
	}
	if shell {
		if noExitAcknowledgement(strings.ToLower(output)) {
			return nil
		}
		v := 0
		return &v
	}
	return nil
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := openhandsExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatch)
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

func noExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "terminated by signal",
		"process terminated by signal", "command was interrupted", "interrupted",
		"canceled", "cancelled", "killed", "exit code: <undefined",
		"exit code is undefined", "exit status: unknown",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func extrasMap(obsMap map[string]any) map[string]any {
	if obsMap == nil {
		return nil
	}
	return asMap(obsMap["extras"])
}

func normalizeOpenHandsTool(toolName, obsKind string) string {
	l := strings.ToLower(strings.TrimSpace(toolName))
	if l == "" {
		l = strings.ToLower(obsKind)
	}
	switch {
	case strings.Contains(l, "terminal") || strings.Contains(l, "bash") || strings.Contains(l, "shell") || strings.Contains(l, "command"):
		return "Bash"
	case strings.Contains(l, "file") || strings.Contains(l, "edit"):
		return "file_editor"
	case strings.Contains(l, "mcp"):
		return "mcp"
	case strings.Contains(l, "delegate") || strings.Contains(l, "agent"):
		return "Agent"
	}
	return toolName
}

func finalizeBuilder(b *openhandsBuilder) *contract.Session {
	if b == nil || !b.sawEvent {
		return nil
	}
	// Build token turns from latest stats snapshots, else latest llm_metrics.
	if len(b.latestStats) > 0 {
		components := make([]string, 0, len(b.latestStats))
		for c := range b.latestStats {
			components = append(components, c)
		}
		sort.Strings(components)
		for _, component := range components {
			b.appendMetricsTurns(component, b.latestStats[component])
		}
	}
	if len(b.turns) == 0 && b.latestLLMMetrics != nil {
		b.appendMetricsTurns("llm", b.latestLLMMetrics)
	}
	if len(b.turns) == 0 {
		ts := b.endedAt
		if ts == "" {
			ts = b.startedAt
		}
		if ts == "" {
			ts = b.fallbackTS
		}
		turn := contract.Turn{TurnID: "session_rollup", TS: ts}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			turn.ToolCallCount = &tc
		}
		b.turns = []contract.Turn{turn}
	}
	if len(b.turns) > maxTurns {
		b.turns = b.turns[:maxTurns]
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(actions) > maxActions {
		actions = actions[:maxActions]
	}
	started := b.startedAt
	if started == "" {
		started = b.fallbackTS
	}
	ended := b.endedAt
	if ended == "" {
		ended = started
	}
	if parseTSMS(ended) < parseTSMS(started) {
		ended = started
	}
	return &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.externalID, 200),
		Attribution:       b.attribution,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
}

func (b *openhandsBuilder) appendMetricsTurns(component string, metrics map[string]any) {
	if metrics == nil {
		return
	}
	ts := firstNonEmpty(b.latestMetricsTS, b.endedAt, b.startedAt, b.fallbackTS)
	tokenUsages, _ := metrics["token_usages"].([]any)
	seen := map[string]bool{}
	added := false
	for idx, raw := range tokenUsages {
		tu := asMap(raw)
		if tu == nil {
			continue
		}
		model := firstNonEmpty(stringValue(tu["model"]), stringValue(metrics["model_name"]), b.model)
		responseID := strings.TrimSpace(stringValue(tu["response_id"]))
		if responseID != "" {
			if seen[responseID] {
				continue
			}
			seen[responseID] = true
		}
		turn, ok := b.tokenTurn(component, idx, model, tu, ts, responseID)
		if !ok {
			continue
		}
		if len(b.turns) >= maxTurns {
			return
		}
		b.turns = append(b.turns, turn)
		added = true
	}
	if added {
		return
	}
	if acc := asMap(metrics["accumulated_token_usage"]); acc != nil {
		model := firstNonEmpty(stringValue(metrics["model_name"]), stringValue(acc["model"]), b.model)
		if turn, ok := b.tokenTurn(component, 0, model, acc, ts, ""); ok {
			turn.TurnID = redact.Cap(b.externalID+":"+component+":rollup", 200)
			b.turns = append(b.turns, turn)
		}
	}
}

func (b *openhandsBuilder) tokenTurn(component string, idx int, model string, tu map[string]any, ts, responseID string) (contract.Turn, bool) {
	prompt := intFromAnyOrZero(tu["prompt_tokens"])
	completion := intFromAnyOrZero(tu["completion_tokens"])
	cacheRead := intFromAnyOrZero(tu["cache_read_tokens"])
	cacheWrite := intFromAnyOrZero(tu["cache_write_tokens"])
	if prompt <= 0 && completion <= 0 && cacheRead <= 0 && cacheWrite <= 0 {
		prompt = intFromAnyOrZero(tu["promptTokens"])
		completion = intFromAnyOrZero(tu["completionTokens"])
		cacheRead = intFromAnyOrZero(tu["cacheReadTokens"])
		cacheWrite = intFromAnyOrZero(tu["cacheWriteTokens"])
	}
	if prompt <= 0 && completion <= 0 && cacheRead <= 0 && cacheWrite <= 0 {
		return contract.Turn{}, false
	}
	fresh := prompt - cacheRead - cacheWrite
	if fresh < 0 {
		fresh = 0
	}
	provider, modelSlug := providerAndSlug(model)
	id := firstNonEmpty(responseID, strconv.Itoa(idx))
	turn := contract.Turn{
		TurnID:           redact.Cap(b.externalID+":"+component+":"+id, 200),
		TS:               ts,
		ModelProvider:    provider,
		ModelSlug:        redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:      fresh,
		OutputTokens:     nonNeg(completion),
		CacheReadTokens:  nonNeg(cacheRead),
		CacheWriteTokens: nonNeg(cacheWrite),
	}
	return turn, true
}

func normalizeOpenHandsTS(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if ms, ok := epochFloat(f); ok {
				return msToRFC3339(ms)
			}
		}
		layouts := []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999",
			"2006-01-02T15:04:05.999999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05.999999",
			"2006-01-02 15:04:05",
		}
		for _, layout := range layouts {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC().Format(time.RFC3339)
			}
		}
	case float64:
		if ms, ok := epochFloat(x); ok {
			return msToRFC3339(ms)
		}
	case int64:
		if ms, ok := epochFloat(float64(x)); ok {
			return msToRFC3339(ms)
		}
	case int:
		if ms, ok := epochFloat(float64(x)); ok {
			return msToRFC3339(ms)
		}
	case json.Number:
		if f, err := x.Float64(); err == nil {
			if ms, ok := epochFloat(f); ok {
				return msToRFC3339(ms)
			}
		}
	}
	return ""
}

func epochFloat(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < 1e12 {
		f *= 1000
	}
	return int64(math.Round(f)), true
}

func parseTSMS(ts string) int64 {
	if ts == "" {
		return 0
	}
	if tm, err := time.Parse(time.RFC3339, ts); err == nil {
		return tm.UnixMilli()
	}
	return 0
}

func msToRFC3339(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	tm, err := time.Parse(time.RFC3339, sess.EndedAt)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func providerAndSlug(model string) (provider, slugName string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "openhands", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "qwen"):
		return "qwen", model
	case strings.Contains(l, "claude"):
		return "anthropic", model
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai", model
	case strings.Contains(l, "gemini"):
		return "google", model
	case strings.Contains(l, "deepseek"):
		return "deepseek", model
	default:
		return "openhands", model
	}
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		var parts []string
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return ""
			}
			if strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, " ")
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return ""
}

func intFromAny(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func intFromAnyOrZero(v any) int64 {
	n, _ := intFromAny(v)
	if n < 0 {
		return 0
	}
	return n
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func boolValue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes":
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
