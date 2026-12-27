// Package copilotcli reads GitHub Copilot CLI session event logs
// (${COPILOT_HOME:-~/.copilot}/session-state/<session-id>/events.jsonl,
// rotated events.*.jsonl parts, and legacy flat <session-id>.jsonl logs).
//
// Event logs are append-only JSONL envelopes ({type, timestamp, id, parentId,
// agentId?, checkpoint?, ephemeral?, data}). The adapter parses:
//   - session.start / session.resume: session identity, format version check,
//     startTime, context branch/repository, selectedModel;
//   - session.model_change / assistant.turn_start / assistant.message: model
//     fallback and per-assistant message toolRequests (extracted once by native
//     toolCallId, deduplicated against later tool.execution_start records);
//   - tool.execution_start / tool.user_requested / tool.execution_complete:
//     paired call/result actions with safe scalar inputs only (commands,
//     paths, URLs/queries/patterns/names; file contents, patches/diffs,
//     prompts, and tool output excluded), structured shellExecution/exit code
//     (or shell_exit/terminal result content block), shell foreground success 0,
//     error/denied/rejected 1, in-memory exit-code text fallback, no invented
//     exit codes for cancelled/background/timeout acknowledgements, and
//     durations derived from explicit start/complete event timestamps;
//   - session.usage_record per-call usage (deduped by accounting source+usage id,
//     apiCallId, or event id) with fresh input = inputTokens - cacheRead -
//     cacheWrite (clamped) and cache read/write preserved (reasoningTokens is a
//     subset of outputTokens and never added again); when no usage records
//     exist, the last cumulative session.shutdown modelMetrics snapshot is the
//     fallback (never double-counted), then assistant.message.outputTokens
//     fallback turns, then a zero-token session_rollup with tool-call count.
//   - subagent-tagged records (top-level agentId) become child sessions with
//     ParentSessionId/SubAgentId lineage and their prompts are never scanned.
//
// Prompt-secret scanning is limited to genuine human user.message content in
// root sessions: source absent or "user" and not an autopilot continuation;
// transformedContent, attachments, runtime notices, skill/agent/command/
// schedule/autopilot sources, assistant text/reasoning, system messages, tool
// arguments, and tool outputs are never prompt-scanned or emitted as prompts.
//
// Rotated-log replay checkpoints and ephemeral records are skipped; duplicate
// event IDs are deduped. Symlinked/non-regular roots/log files are refused.
// Malformed JSONL/events, unsupported future format versions, read failures,
// symlink refusals, and parse limits emit content-free diagnostics.
package copilotcli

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

const slug = "copilot-cli"

const (
	maxSessionFiles     = 2000
	maxSessions         = 500
	maxEvents           = 200000
	maxTurns            = 2000
	maxActions          = 5000
	maxDurationMS       = 31_536_000_000
	maxExitCodeText     = 256 * 1024
	maxExitCodeMatches  = 64
	copilotFormatJSONV1 = 1
)

var copilotExitCodeRe = regexp.MustCompile(`(?i)(?:completed with exit code|exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("copilot-cli.sessions") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type copilotCall struct {
	callID      string
	toolName    string
	kind        string
	class       string
	input       string
	signals     []string
	actionIndex int
	turnID      string
	background  bool
	ts          string
	tsMS        int64
	hasTS       bool
	done        bool
}

type copilotUsageRecord struct {
	id         string
	apiCallID  string
	model      string
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
	ts         string
	tsMS       int64
}

type copilotBuilder struct {
	sessionID       string
	externalID      string
	parentID        string
	subAgentID      string
	sourcePath      string
	diag            *sources.Diagnostics
	prompts         *sources.PromptScanner
	promptEligible  bool
	model           string
	gitBranch       string
	repoRemote      string
	startedAt       string
	endedAt         string
	turns           []contract.Turn
	actions         []contract.ActionEvent
	calls           map[string]*copilotCall
	resultsSeen     map[string]bool
	usageRecords    []copilotUsageRecord
	usageSeen       map[string]bool
	fallbackUsage   []copilotUsageRecord
	shutdownMetrics map[string]map[string]any
	shutdownTS      string
	toolCallsByAPI  map[string]int
	seq             int
	toolCalls       int
	turnLimit       bool
	actionLimit     bool
	sawEvent        bool
}

type logContext struct {
	root       *copilotBuilder
	rootID     string
	children   map[string]*copilotBuilder
	childOrder []string
	diag       *sources.Diagnostics
	attr       contract.Attribution
	filePaths  []string
	fallbackTS string
	events     int
	limitHit   bool
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	filesSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}

	for _, root := range paths.ResolveAll("copilot-cli.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Copilot CLI session-state root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-copilot-artifact", 1, "symlinked or non-regular Copilot CLI session-state root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-copilot-store", 1, "Copilot CLI session-state directory could not be read")
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") || e.Name() == "workspace.yaml" {
				continue
			}
			entryPath := filepath.Join(root, e.Name())
			entryInfo, err := os.Lstat(entryPath)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Copilot CLI session entry could not be inspected")
				continue
			}
			if entryInfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-copilot-artifact", 1, "symlinked Copilot CLI session artifact refused")
				continue
			}
			var sessionID string
			var eventFiles []string
			if entryInfo.IsDir() {
				sessionID = e.Name()
				children, err := os.ReadDir(entryPath)
				if err != nil {
					diag.AddCount("unreadable-copilot-store", 1, "Copilot CLI session directory could not be read")
					continue
				}
				sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
				for _, f := range children {
					if f.IsDir() || !isEventLogName(f.Name()) {
						continue
					}
					fp := filepath.Join(entryPath, f.Name())
					fi, err := os.Lstat(fp)
					if err != nil {
						diag.AddCount("unreadable-file", 1, "Copilot CLI event log could not be inspected")
						continue
					}
					if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
						diag.AddCount("unsafe-copilot-artifact", 1, "symlinked or non-regular Copilot CLI event log refused")
						continue
					}
					eventFiles = append(eventFiles, fp)
				}
			} else if entryInfo.Mode().IsRegular() && isJSONLName(e.Name()) {
				sessionID = flatSessionID(e.Name())
				eventFiles = []string{entryPath}
			} else {
				continue
			}
			if sessionID == "" || len(eventFiles) == 0 {
				continue
			}
			// Skip stale sessions when all part files are older than the watermark.
			newestMS := int64(0)
			for _, fp := range eventFiles {
				if fi, err := os.Lstat(fp); err == nil && fi.ModTime().UnixMilli() > newestMS {
					newestMS = fi.ModTime().UnixMilli()
				}
			}
			if newestMS > 0 && newestMS < opts.SinceMillis {
				continue
			}
			if filesSeen >= maxSessionFiles {
				reportLimit("additional Copilot CLI session files skipped")
				return out, nil
			}
			filesSeen++
			sessions := parseSession(sessionID, eventFiles, newestMS, opts, diag, reportLimit)
			for i := range sessions {
				sess := &sessions[i]
				if beforeSince(sess, opts.SinceMillis) || seen[sess.SessionID] {
					continue
				}
				if len(out) >= maxSessions {
					reportLimit("additional Copilot CLI sessions skipped")
					return out, nil
				}
				seen[sess.SessionID] = true
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

func isJSONLName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func isEventLogName(name string) bool {
	return isJSONLName(name) && strings.HasPrefix(strings.ToLower(name), "events")
}

func flatSessionID(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jsonl.zstd", ".jsonl.zst", ".jsonl"} {
		if strings.HasSuffix(lower, suffix) {
			return strings.TrimSpace(name[:len(name)-len(suffix)])
		}
	}
	return strings.TrimSpace(name)
}

func parseSession(sessionID string, eventFiles []string, mtimeMS int64, opts sources.ScanOpts, diag *sources.Diagnostics, reportLimit func(string)) []contract.Session {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil
	}
	fallbackTS := msToRFC3339(mtimeMS)
	if mtimeMS <= 0 {
		fallbackTS = time.Now().UTC().Format(time.RFC3339)
	}
	ctx := &logContext{
		rootID:     sessionID,
		children:   map[string]*copilotBuilder{},
		diag:       diag,
		attr:       opts.Attribution,
		filePaths:  eventFiles,
		fallbackTS: fallbackTS,
	}
	ctx.root = newCopilotBuilder(sessionID, "", "", eventFiles[0], diag, true, fallbackTS)
	seenEventIDs := map[string]bool{}
	unsupported := false

	for _, fp := range eventFiles {
		if unsupported {
			break
		}
		_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
			ctx.events++
			if ctx.events > maxEvents {
				if !ctx.limitHit {
					ctx.limitHit = true
					reportLimit("additional Copilot CLI events skipped")
				}
				return false
			}
			if boolField(m, "ephemeral") || boolField(m, "checkpoint") {
				return true
			}
			if eid := strings.TrimSpace(stringValue(m["id"])); eid != "" {
				if seenEventIDs[eid] {
					return true
				}
				seenEventIDs[eid] = true
			}
			if processEvent(ctx, m, fp) {
				unsupported = true
				return false
			}
			return true
		})
	}
	if unsupported {
		return nil
	}

	var out []contract.Session
	if sess := finalizeBuilder(ctx.root, ctx); sess != nil {
		out = append(out, *sess)
	}
	for _, agentID := range ctx.childOrder {
		if child := ctx.children[agentID]; child != nil {
			if sess := finalizeBuilder(child, ctx); sess != nil {
				out = append(out, *sess)
			}
		}
	}
	return out
}

func newCopilotBuilder(externalID, parentExtID, subAgentID, sourcePath string, diag *sources.Diagnostics, promptEligible bool, fallbackTS string) *copilotBuilder {
	parentSessionID := ""
	if parentExtID != "" {
		parentSessionID = sources.SessionID(slug, parentExtID)
	}
	sessionID := sources.SessionID(slug, externalID)
	if parentExtID != "" {
		sessionID = sources.SessionID(slug, parentExtID+"#"+subAgentID)
	}
	return &copilotBuilder{
		sessionID:       sessionID,
		externalID:      externalID,
		parentID:        parentSessionID,
		subAgentID:      subAgentID,
		sourcePath:      sourcePath,
		diag:            diag,
		prompts:         sources.NewPromptScanner(),
		promptEligible:  promptEligible,
		calls:           map[string]*copilotCall{},
		resultsSeen:     map[string]bool{},
		usageSeen:       map[string]bool{},
		shutdownMetrics: map[string]map[string]any{},
		toolCallsByAPI:  map[string]int{},
	}
}

func (ctx *logContext) builderFor(agentID string) *copilotBuilder {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return ctx.root
	}
	if b, ok := ctx.children[agentID]; ok {
		return b
	}
	childExtID := redact.Cap(ctx.rootID+":"+agentID, 200)
	b := newCopilotBuilder(childExtID, ctx.rootID, redact.Cap(agentID, 200), ctx.filePaths[0], ctx.diag, false, ctx.fallbackTS)
	ctx.children[agentID] = b
	ctx.childOrder = append(ctx.childOrder, agentID)
	return b
}

func processEvent(ctx *logContext, m map[string]any, fp string) bool {
	typ := sources.Str(m, "type")
	if typ == "" {
		return false
	}
	ts, tsMS, hasTS := parseEventTimestamp(m["timestamp"], ctx.fallbackTS)
	agentID := sources.Str(m, "agentId")
	data := sources.Sub(m, "data")
	if data == nil {
		data = map[string]any{}
	}
	b := ctx.builderFor(agentID)
	b.sawEvent = true
	if fp != "" {
		b.sourcePath = fp
	}
	if hasTS {
		b.noteTS(ts, tsMS)
	}

	switch typ {
	case "session.start":
		if !b.promptEligible {
			return false
		}
		if v, ok := intValue(data["version"]); ok && v > copilotFormatJSONV1 {
			ctx.diag.AddCount("unsupported-copilot-version", 1, "Copilot CLI session format version refused")
			return true
		}
		if st := parseTimestampAny(data["startTime"]); st != "" {
			b.noteTS(st, parseTSMS(st))
		}
		if model := firstNonEmpty(stringValue(data["selectedModel"]), stringValue(data["model"])); model != "" {
			b.model = model
		}
		b.applyContext(data)
	case "session.resume":
		b.applyContext(data)
		if model := stringValue(data["selectedModel"]); model != "" {
			b.model = model
		}
	case "session.model_change":
		if model := stringValue(data["newModel"]); model != "" {
			b.model = model
		}
	case "assistant.turn_start":
		if model := stringValue(data["model"]); model != "" {
			b.model = model
		}
	case "user.message":
		if b.promptEligible && isHumanPrompt(data) {
			if content := stringValue(data["content"]); strings.TrimSpace(content) != "" {
				b.prompts.ScanText(content)
			}
		}
	case "assistant.message":
		if model := stringValue(data["model"]); model != "" {
			b.model = model
		}
		apiCallID := strings.TrimSpace(stringValue(data["apiCallId"]))
		msgTurnID := firstNonEmpty(stringValue(data["turnId"]), apiCallID)
		reqs, _ := data["toolRequests"].([]any)
		toolCount := 0
		for _, rawReq := range reqs {
			req, ok := rawReq.(map[string]any)
			if !ok {
				continue
			}
			name := firstNonEmpty(stringValue(req["name"]), stringValue(req["toolName"]))
			if name == "" {
				continue
			}
			callID := firstNonEmpty(stringValue(req["toolCallId"]), stringValue(req["id"]))
			if callID == "" {
				callID = "copilot:call:" + strconv.Itoa(b.seq)
			}
			b.addToolCall(callID, name, req["arguments"], ts, tsMS, hasTS, msgTurnID)
			toolCount++
		}
		if apiCallID != "" && toolCount > 0 {
			b.toolCallsByAPI[apiCallID] = toolCount
		}
		if outTokens := amplitudeNonNeg(data["outputTokens"]); outTokens > 0 && b.promptEligible {
			id := firstNonEmpty(apiCallID, sources.Str(m, "id"))
			if id == "" {
				id = "assistant:" + strconv.Itoa(len(b.fallbackUsage))
			}
			b.fallbackUsage = append(b.fallbackUsage, copilotUsageRecord{
				id: id, apiCallID: apiCallID, model: firstNonEmpty(stringValue(data["model"]), b.model),
				output: outTokens, ts: ts, tsMS: tsMS,
			})
		}
	case "tool.execution_start":
		callID := stringValue(data["toolCallId"])
		name := firstNonEmpty(stringValue(data["toolName"]), stringValue(data["name"]))
		if callID == "" {
			return false
		}
		b.updateToolStart(callID, name, data["arguments"], ts, tsMS, hasTS, stringValue(data["turnId"]), data)
	case "tool.user_requested":
		callID := stringValue(data["toolCallId"])
		name := firstNonEmpty(stringValue(data["toolName"]), "Bash")
		if callID == "" {
			callID = "copilot:user:" + strconv.Itoa(b.seq)
		}
		b.addToolCall(callID, name, data["arguments"], ts, tsMS, hasTS, "")
	case "tool.execution_complete":
		callID := stringValue(data["toolCallId"])
		if callID != "" {
			b.addToolResult(callID, data, ts, tsMS, hasTS, stringValue(data["turnId"]))
		}
	case "session.usage_record":
		usage := sources.Sub(data, "usage")
		if usage == nil {
			return false
		}
		b.addUsageRecord(usage, sources.Str(m, "id"), ts, tsMS, hasTS)
	case "session.shutdown":
		if b == ctx.root {
			if mm := sources.Sub(data, "modelMetrics"); mm != nil {
				metrics := map[string]map[string]any{}
				for model, raw := range mm {
					if entry := asMap(raw); entry != nil {
						if usage := asMap(entry["usage"]); usage != nil {
							metrics[model] = usage
						}
					}
				}
				if len(metrics) > 0 {
					b.shutdownMetrics = metrics
					b.shutdownTS = ts
				}
			}
			if model := stringValue(data["currentModel"]); model != "" {
				b.model = model
			}
		}
	case "subagent.started", "subagent.completed":
		// Child events are routed by their top-level agentId; parent-side
		// subagent markers carry no conversation text of their own.
	default:
		// Unknown/bookkeeping events ignored.
	}
	return false
}

func (b *copilotBuilder) noteTS(ts string, tsMS int64) {
	if ts == "" {
		return
	}
	if b.startedAt == "" || tsMS < parseTSMS(b.startedAt) {
		b.startedAt = ts
	}
	if b.endedAt == "" || tsMS > parseTSMS(b.endedAt) {
		b.endedAt = ts
	}
}

func (b *copilotBuilder) applyContext(data map[string]any) {
	ctx := sources.Sub(data, "context")
	if ctx == nil {
		return
	}
	if branch := strings.TrimSpace(stringValue(ctx["branch"])); branch != "" && b.gitBranch == "" {
		b.gitBranch = branch
	}
	if repo := strings.TrimSpace(stringValue(ctx["repository"])); repo != "" && b.repoRemote == "" {
		b.repoRemote = repo
	}
}

func (b *copilotBuilder) addToolCall(callID, rawName string, args any, ts string, tsMS int64, hasTS bool, turnID string) {
	callID = strings.TrimSpace(callID)
	rawName = strings.TrimSpace(rawName)
	if callID == "" || rawName == "" {
		return
	}
	key := strings.ToLower(callID)
	if _, ok := b.calls[key]; ok {
		return
	}
	call := &copilotCall{
		callID: callID, toolName: redact.Cap(redact.Text(rawName), 200),
		turnID: turnID, actionIndex: -1,
		ts: ts, tsMS: tsMS, hasTS: hasTS,
	}
	b.prepareCall(call, args)
	b.calls[key] = call
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Copilot CLI actions skipped")
		}
		return
	}
	seq := b.seq
	action := b.callAction(call, ts, seq)
	call.actionIndex = len(b.actions)
	b.actions = append(b.actions, action)
	b.seq++
	b.toolCalls++
}

func (b *copilotBuilder) updateToolStart(callID, rawName string, args any, ts string, tsMS int64, hasTS bool, turnID string, data map[string]any) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	call, ok := b.calls[key]
	if !ok {
		if rawName == "" {
			return
		}
		b.addToolCall(callID, rawName, args, ts, tsMS, hasTS, turnID)
		call = b.calls[key]
		if call == nil {
			return
		}
	}
	if rawName != "" {
		call.toolName = redact.Cap(redact.Text(rawName), 200)
	}
	if args != nil {
		b.prepareCall(call, args)
	}
	if hasTS {
		call.ts, call.tsMS, call.hasTS = ts, tsMS, true
	}
	if turnID != "" && call.turnID == "" {
		call.turnID = turnID
	}
	if call.actionIndex >= 0 && call.actionIndex < len(b.actions) {
		oldSeq := b.actions[call.actionIndex].Seq
		b.actions[call.actionIndex] = b.callAction(call, call.ts, oldSeq)
	}
}

func (b *copilotBuilder) prepareCall(call *copilotCall, args any) {
	input := copilotToolInput(call.toolName, args)
	kind, class, redactedInput, signals := sources.Classify(copilotClassifyName(call.toolName), input)
	call.kind, call.class, call.input, call.signals = kind, class, redactedInput, signals
	argsMap := argsAsMap(args)
	call.background = boolValue(argsMap["background"]) || boolValue(argsMap["run_in_background"]) || boolValue(argsMap["runInBackground"])
}

func (b *copilotBuilder) callAction(call *copilotCall, ts string, seq int) contract.ActionEvent {
	action := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "copilot", seq),
		SessionID:   b.sessionID,
		TurnID:      call.turnID,
		Seq:         seq,
		TS:          ts,
		ToolName:    call.toolName,
		Kind:        call.kind,
		ToolClass:   call.class,
		Input:       call.input,
		RiskSignals: call.signals,
		EventType:   contract.DefaultEventType(call.kind),
		ToolCallID:  redact.Cap(redact.Text(call.callID), 200),
		SubAgentID:  b.subAgentID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if action.TS == "" {
		action.TS = b.startedAt
	}
	if call.kind == "fetch" {
		action.TargetHost = sources.TargetHost(call.input)
	}
	if call.kind == "read" || call.kind == "edit" || call.kind == "write" {
		action.TargetPath = sources.TargetPath(call.input)
	}
	return action
}

func (b *copilotBuilder) addToolResult(callID string, data map[string]any, ts string, tsMS int64, hasTS bool, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultsSeen[key] {
		return
	}
	b.resultsSeen[key] = true
	call, matched := b.calls[key]
	if matched {
		call.done = true
	}
	if matched && call.actionIndex >= 0 {
		// Assign the action's real sequence/event id once emitted.
	}
	// Determine call metadata.
	toolName := "Tool"
	kind, class := "other", "write"
	if matched && call != nil && call.toolName != "" {
		toolName = call.toolName
		kind, class = call.kind, call.class
	}
	if !matched {
		if n := firstNonEmpty(stringValue(data["toolName"]), stringValue(data["name"])); n != "" {
			toolName = redact.Cap(redact.Text(n), 200)
			kind, class, _, _ = sources.Classify(copilotClassifyName(n), "")
		}
	}
	// Result exit, output text, cancellation/background checks.
	resultMap := asMap(data["result"])
	errorMap := asMap(data["error"])
	errorStr := stringValue(data["error"])
	success, hasSuccess := boolPtr(data["success"])
	successVal := success
	if !hasSuccess {
		successVal = !hasContent(errorMap) && strings.TrimSpace(errorStr) == ""
	}
	cancelled := boolValue(data["cancelled"]) || boolValue(data["canceled"])
	background := boolValue(data["background"])
	if matched && call != nil {
		background = background || call.background
	}
	output := copilotResultText(resultMap, data["result"], errorMap, errorStr)
	shellExit, hasShellExit := copilotShellExit(data, resultMap)
	exit := copilotResultExit(shellExit, hasShellExit, resultMap, output, kind == "bash", successVal, cancelled, background, errorMap, errorStr)
	resultTS := ts
	if !hasTS && matched && call != nil && call.ts != "" {
		resultTS = call.ts
	}
	var duration *int64
	if matched && call != nil && call.hasTS && hasTS && tsMS > call.tsMS && tsMS-call.tsMS <= maxDurationMS {
		v := tsMS - call.tsMS
		duration = &v
	}
	if resultTS == "" {
		if matched && call != nil && call.ts != "" {
			resultTS = call.ts
		} else {
			resultTS = b.startedAt
		}
	}
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Copilot CLI actions skipped")
		}
		return
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	resultSeq := b.seq
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "copilot", resultSeq),
		SessionID:  b.sessionID,
		TurnID:     firstNonEmpty(turnID, turnIDOf(call)),
		Seq:        resultSeq,
		TS:         resultTS,
		ToolName:   toolName,
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(callID), 200),
		SubAgentID: b.subAgentID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
		ExitCode:   exit,
		DurationMS: duration,
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func turnIDOf(call *copilotCall) string {
	if call == nil {
		return ""
	}
	return call.turnID
}

func (b *copilotBuilder) addUsageRecord(usage map[string]any, eventID, ts string, tsMS int64, hasTS bool) {
	model := strings.TrimSpace(stringValue(usage["model"]))
	acc := asMap(usage["accounting"])
	accKey := ""
	if acc != nil {
		src := strings.TrimSpace(stringValue(acc["sourceSessionId"]))
		uid := strings.TrimSpace(stringValue(acc["usageId"]))
		seq := intOrZero(acc["sequence"])
		if uid != "" {
			accKey = src + "|" + uid
		} else if seq > 0 {
			accKey = src + "|" + strconv.FormatInt(seq, 10)
		}
	}
	apiCallID := strings.TrimSpace(stringValue(usage["apiCallId"]))
	key := firstNonEmpty(accKey, apiCallID, eventID)
	if key == "" {
		key = "usage:" + strconv.Itoa(len(b.usageRecords))
	}
	dedupe := "usage:" + key
	if b.usageSeen[dedupe] {
		return
	}
	b.usageSeen[dedupe] = true
	rec := copilotUsageRecord{
		id: key, apiCallID: apiCallID, model: firstNonEmpty(model, b.model),
		input:      intOrZero(usage["inputTokens"]),
		output:     intOrZero(usage["outputTokens"]),
		cacheRead:  intOrZero(usage["cacheReadTokens"]),
		cacheWrite: intOrZero(usage["cacheWriteTokens"]),
		ts:         ts, tsMS: tsMS,
	}
	if model != "" && b.model == "" {
		b.model = model
	}
	if rec.ts == "" {
		rec.ts = b.startedAt
	}
	b.usageRecords = append(b.usageRecords, rec)
}

func finalizeBuilder(b *copilotBuilder, ctx *logContext) *contract.Session {
	if b == nil || !b.sawEvent {
		return nil
	}
	// Build usage turns.
	if len(b.usageRecords) > 0 {
		for _, rec := range b.usageRecords {
			b.appendUsageTurn(rec)
		}
	}
	if len(b.turns) == 0 && len(b.shutdownMetrics) > 0 {
		models := make([]string, 0, len(b.shutdownMetrics))
		for model := range b.shutdownMetrics {
			models = append(models, model)
		}
		sort.Strings(models)
		for _, model := range models {
			b.appendModelMetricsTurn(model, b.shutdownMetrics[model])
		}
	}
	if len(b.turns) == 0 && len(b.fallbackUsage) > 0 {
		for _, rec := range b.fallbackUsage {
			b.appendFallbackTurn(rec)
		}
	}
	if len(b.turns) == 0 {
		ts := b.endedAt
		if ts == "" {
			ts = b.startedAt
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
		if !b.turnLimit {
			b.turnLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Copilot CLI turns skipped")
		}
	}
	if len(b.actions) > maxActions {
		b.actions = b.actions[:maxActions]
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	started, ended := b.startedAt, b.endedAt
	if started == "" {
		started = ctx.fallbackTS
	}
	if ended == "" {
		ended = started
	}
	return &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.externalID, 200),
		Attribution:       ctx.attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.gitBranch, 250),
		RepoRemote:        redact.Cap(b.repoRemote, 500),
		ParentSessionID:   b.parentID,
		SubAgentID:        b.subAgentID,
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
}

func (b *copilotBuilder) appendUsageTurn(rec copilotUsageRecord) {
	if len(b.turns) >= maxTurns {
		if !b.turnLimit {
			b.turnLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Copilot CLI turns skipped")
		}
		return
	}
	in := freshInput(rec.input, rec.cacheRead, rec.cacheWrite)
	provider, slugName := providerAndSlug(rec.model)
	turn := contract.Turn{
		TurnID:           redact.Cap(b.externalID+":"+rec.id, 200),
		TS:               firstNonEmpty(rec.ts, b.endedAt, b.startedAt),
		ModelProvider:    provider,
		ModelSlug:        redact.Cap(redact.Text(slugName), 200),
		InputTokens:      nonNeg(in),
		OutputTokens:     nonNeg(rec.output),
		CacheReadTokens:  nonNeg(rec.cacheRead),
		CacheWriteTokens: nonNeg(rec.cacheWrite),
	}
	if rec.apiCallID != "" {
		if count := b.toolCallsByAPI[rec.apiCallID]; count > 0 {
			tc := count
			turn.ToolCallCount = &tc
		}
	}
	b.turns = append(b.turns, turn)
}

func (b *copilotBuilder) appendModelMetricsTurn(model string, usage map[string]any) {
	if len(b.turns) >= maxTurns {
		return
	}
	in := intOrZero(usage["inputTokens"])
	out := intOrZero(usage["outputTokens"])
	cr := intOrZero(usage["cacheReadTokens"])
	cw := intOrZero(usage["cacheWriteTokens"])
	provider, slugName := providerAndSlug(model)
	ts := firstNonEmpty(b.shutdownTS, b.endedAt, b.startedAt)
	b.turns = append(b.turns, contract.Turn{
		TurnID:           redact.Cap(b.externalID+":"+model, 200),
		TS:               ts,
		ModelProvider:    provider,
		ModelSlug:        redact.Cap(redact.Text(slugName), 200),
		InputTokens:      nonNeg(freshInput(in, cr, cw)),
		OutputTokens:     nonNeg(out),
		CacheReadTokens:  nonNeg(cr),
		CacheWriteTokens: nonNeg(cw),
	})
}

func (b *copilotBuilder) appendFallbackTurn(rec copilotUsageRecord) {
	if len(b.turns) >= maxTurns {
		return
	}
	provider, slugName := providerAndSlug(rec.model)
	turn := contract.Turn{
		TurnID:        redact.Cap(b.externalID+":"+rec.id, 200),
		TS:            firstNonEmpty(rec.ts, b.endedAt, b.startedAt),
		ModelProvider: provider,
		ModelSlug:     redact.Cap(redact.Text(slugName), 200),
		OutputTokens:  nonNeg(rec.output),
	}
	if rec.apiCallID != "" {
		if count := b.toolCallsByAPI[rec.apiCallID]; count > 0 {
			tc := count
			turn.ToolCallCount = &tc
		}
	}
	b.turns = append(b.turns, turn)
}

// ── event/data helpers ─────────────────────────────────────────────

func isHumanPrompt(data map[string]any) bool {
	if boolValue(data["isAutopilotContinuation"]) {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(stringValue(data["source"])))
	if src != "" && src != "user" {
		return false
	}
	content := strings.TrimSpace(stringValue(data["content"]))
	if content == "" {
		return false
	}
	// Autopilot/runtime notices are not human prompts even when source is absent.
	for _, prefix := range []string{"<system", "<runtime", "[SYSTEM]", "system:", "runtime:"} {
		if strings.HasPrefix(strings.ToLower(content), prefix) {
			return false
		}
	}
	return true
}

func copilotShellExit(data map[string]any, resultMap map[string]any) (int, bool) {
	if se := asMap(data["shellExecution"]); se != nil {
		if code, ok := intValue(se["exitCode"]); ok {
			return int(code), true
		}
	}
	if resultMap != nil {
		for _, key := range []string{"exitCode", "exit_code", "returnCode", "returncode"} {
			if code, ok := intValue(resultMap[key]); ok {
				return int(code), true
			}
		}
		if contents, ok := resultMap["contents"].([]any); ok {
			for _, raw := range contents {
				block := asMap(raw)
				if block == nil {
					continue
				}
				typ := strings.ToLower(stringValue(block["type"]))
				if typ == "shell_exit" || typ == "terminal" {
					if code, ok := intValue(block["exitCode"]); ok {
						return int(code), true
					}
				}
			}
		}
	}
	return 0, false
}

func copilotResultExit(shellExit int, hasShellExit bool, resultMap map[string]any, output string, isShell, success, cancelled, background bool, errorMap map[string]any, errorStr string) *int {
	if hasShellExit && !background && !cancelled {
		v := shellExit
		return &v
	}
	if background || cancelled {
		return nil
	}
	errCode := strings.ToLower(strings.TrimSpace(stringValue(errorMap["code"])))
	denied := strings.Contains(errCode, "denied") || strings.Contains(errCode, "rejected") || strings.Contains(errCode, "permission")
	if isShell {
		if code, ok := lastExitCode(output); ok {
			return &code
		}
		if denied || !success || hasContent(errorMap) || strings.TrimSpace(errorStr) != "" {
			v := 1
			return &v
		}
		if noExitAcknowledgement(strings.ToLower(output)) {
			return nil
		}
		v := 0
		return &v
	}
	if denied || !success || hasContent(errorMap) || strings.TrimSpace(errorStr) != "" {
		v := 1
		return &v
	}
	return nil
}

func copilotResultText(resultMap map[string]any, resultRaw any, errorMap map[string]any, errorStr string) string {
	var out string
	if s, ok := resultRaw.(string); ok {
		out = s
	}
	if resultMap != nil {
		for _, key := range []string{"content", "detailedContent", "output", "stdout", "stderr", "text"} {
			if s := scalarString(resultMap[key]); s != "" {
				out += "\n" + s
			}
		}
		if contents, ok := resultMap["contents"].([]any); ok {
			for _, raw := range contents {
				if block := asMap(raw); block != nil {
					for _, key := range []string{"outputPreview", "text"} {
						if s := scalarString(block[key]); s != "" {
							out += "\n" + s
						}
					}
				}
			}
		}
	}
	if errorMap != nil {
		if s := scalarString(errorMap["message"]); s != "" {
			out += "\n" + s
		}
	}
	if strings.TrimSpace(errorStr) != "" {
		out += "\n" + errorStr
	}
	if len(out) > maxExitCodeText {
		out = out[:maxExitCodeText]
	}
	return out
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := copilotExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatches)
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

func copilotClassifyName(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp_") || l == "mcp" {
		return raw
	}
	switch {
	case strings.Contains(l, "bash") || strings.Contains(l, "shell") ||
		strings.Contains(l, "powershell") || strings.Contains(l, "pwsh") ||
		strings.Contains(l, "terminal") || strings.Contains(l, "command") || l == "exec":
		return "Bash"
	case l == "web_fetch" || l == "web_search" || l == "fetch" || l == "fetch_url" || l == "web.run" || l == "web":
		return "FetchURL"
	case strings.Contains(l, "grep") || strings.Contains(l, "glob") ||
		strings.Contains(l, "search") || strings.Contains(l, "find"):
		return "Search"
	case strings.Contains(l, "edit") || strings.Contains(l, "patch") || strings.Contains(l, "replace"):
		return "Edit"
	case strings.Contains(l, "write") || strings.Contains(l, "create"):
		return "Write"
	case strings.Contains(l, "read") || strings.Contains(l, "view"):
		return "Read"
	case strings.Contains(l, "task") || strings.Contains(l, "agent") || strings.Contains(l, "subagent"):
		return "Agent"
	}
	return raw
}

func copilotToolInput(rawName string, args any) string {
	m := argsAsMap(args)
	if len(m) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarString(m[key]); s != "" {
				return s
			}
		}
		return ""
	}
	l := strings.ToLower(strings.TrimSpace(rawName))
	switch {
	case strings.Contains(l, "bash") || strings.Contains(l, "shell") ||
		strings.Contains(l, "powershell") || strings.Contains(l, "pwsh") ||
		strings.Contains(l, "terminal") || strings.Contains(l, "command") || l == "exec":
		return get("command", "cmd", "script")
	case l == "web_fetch" || l == "web_search" || l == "fetch" || l == "fetch_url":
		return get("url", "uri", "query", "search_term")
	case strings.Contains(l, "grep") || strings.Contains(l, "glob") ||
		strings.Contains(l, "search") || strings.Contains(l, "find"):
		return get("pattern", "query", "glob", "filePattern", "path", "directory")
	case strings.Contains(l, "edit") || strings.Contains(l, "write") ||
		strings.Contains(l, "create") || strings.Contains(l, "patch") ||
		strings.Contains(l, "replace") || strings.Contains(l, "read") ||
		strings.Contains(l, "view") || strings.Contains(l, "delete"):
		return get("path", "file_path", "filePath", "target_file", "targetFile")
	case strings.Contains(l, "task") || strings.Contains(l, "agent") || strings.Contains(l, "subagent"):
		return get("description", "name", "agent_type", "subagent_type", "mode")
	}
	for _, key := range []string{
		"command", "cmd", "cwd", "workdir", "path", "file_path", "filePath",
		"target_file", "url", "uri", "query", "pattern", "filePattern", "glob",
		"name", "description", "mode", "server", "tool", "tool_name", "language",
		"directory", "dir_path", "search_term",
	} {
		if s := scalarString(m[key]); s != "" {
			return s
		}
	}
	return ""
}

func argsAsMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" || !strings.HasPrefix(s, "{") {
			return nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			return m
		}
	}
	return nil
}

func parseEventTimestamp(v any, fallback string) (string, int64, bool) {
	switch x := v.(type) {
	case string:
		if ts := normalizeTime(x); ts != "" {
			return ts, parseTSMS(ts), true
		}
	case float64:
		if ms, ok := epochFloat(x); ok {
			return msToRFC3339(ms), ms, true
		}
	}
	return fallback, parseTSMS(fallback), false
}

func parseTimestampAny(v any) string {
	switch x := v.(type) {
	case string:
		return normalizeTime(x)
	case float64:
		if ms, ok := epochFloat(x); ok {
			return msToRFC3339(ms)
		}
	}
	return ""
}

func normalizeTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return tm.UTC().Format(time.RFC3339)
	}
	return ""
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

func epochFloat(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < 1e12 {
		f *= 1000
	}
	return int64(math.Round(f)), true
}

func freshInput(input, cacheRead, cacheWrite int64) int64 {
	if input < 0 {
		input = 0
	}
	if cacheRead < 0 {
		cacheRead = 0
	}
	if cacheWrite < 0 {
		cacheWrite = 0
	}
	v := input - cacheRead - cacheWrite
	if v < 0 {
		return 0
	}
	return v
}

func providerAndSlug(model string) (provider, slugName string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "github", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "claude"):
		return "anthropic", model
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai", model
	case strings.Contains(l, "gemini"):
		return "google", model
	default:
		return "github", model
	}
}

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

func msToRFC3339(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func boolPtr(v any) (bool, bool) {
	if b, ok := v.(bool); ok {
		return b, true
	}
	return false, false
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

func intValue(v any) (int64, bool) {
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

func intOrZero(v any) int64 {
	n, _ := intValue(v)
	return n
}

func amplitudeNonNeg(v any) int64 {
	n, _ := intValue(v)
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

func stringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		parts := make([]string, 0, len(x))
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

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func hasContent(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case bool:
		return x
	}
	return true
}
