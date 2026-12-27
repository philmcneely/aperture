// Package amp reads Amp local thread documents
// (${AMP_THREADS_DIR:-~/.local/share/amp/threads}/T-<uuid>.json and bounded
// .json.zst/.json.zstd variants).
//
// Thread documents follow Amp's Anthropic-style message schema:
//   - thread metadata: v revision, id, created epoch ms, title (never emitted),
//     env.initial.trees[].repository.ref GitBranch, relationships[] lineage
//     (handoff/fork child role -> ParentSessionId);
//   - user messages carry text/image/tool_result blocks (meta.sentAt epoch ms);
//   - assistant messages carry text/thinking/redacted_thinking/tool_use blocks,
//     state, and usage (model, input/output/cache read/cache write tokens,
//     RFC3339 usage.timestamp). usageLedger.events is used only as an aggregate
//     fallback when assistant messages carry no usage, never double-counted.
//
// Prompt-secret scanning is limited to genuine human user text blocks (or
// legacy string content) in user messages that are not tool-result carriers.
// Images, attachments, env/metadata/title values, thinking/redacted thinking,
// assistant text, tool inputs, tool results/outputs, and raw JSON are never
// prompt-scanned or emitted as prompt text.
//
// Assistant usage turns preserve Amp's stored input/output/cache read/cache
// write counters (no totalInputTokens splitting or invented cache buckets) with
// model/provider inference and per-turn tool-call counts. tool_use blocks become
// classified actions with native call IDs and safe scalar inputs only (commands,
// workdirs, paths, patterns/queries/URLs/names; file contents, edit hunks,
// prompts, and tool output excluded). Following user tool_result blocks pair by
// toolUseID with call/result actions; structured exit codes (exitCode/exitCodeV2)
// are preserved, bash foreground completed calls emit 0, errors/rejections 1,
// exit-code text fallback is parsed in memory, cancelled/timeout/background
// acknowledgements invent no exit code, and durations are derived only when
// both call and result messages have explicit timestamps. Cancelled/streaming
// state, unknown block kinds, and bookkeeping fields are ignored. Sessions
// without usage emit a zero-token session_rollup with model/tool-call metadata.
//
// Symlinked/non-regular roots and thread files are refused. Malformed JSON/
// messages, compressed/read failures, symlink refusals, and parse limits emit
// content-free diagnostics. Amp remains forensic-only for local parsing; the
// existing live/pre-action plugin remains independent.
package amp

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

const slug = "amp"

const (
	maxThreadFiles   = 2000
	maxThreadBytes   = 32 * 1024 * 1024
	maxMessages      = 20000
	maxSessions      = 500
	maxTurns         = 2000
	maxActions       = 5000
	maxDurationMS    = 31_536_000_000
	maxExitCodeText  = 256 * 1024
	maxExitCodeMatch = 64
)

var ampExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("amp.threads") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type ampThread struct {
	ID            string            `json:"id"`
	Created       json.RawMessage   `json:"created"`
	Title         string            `json:"title"`
	Env           json.RawMessage   `json:"env"`
	Messages      []json.RawMessage `json:"messages"`
	UsageLedger   json.RawMessage   `json:"usageLedger"`
	Relationships []ampRelationship `json:"relationships"`
}

type ampRelationship struct {
	ThreadID string `json:"threadID"`
	Type     string `json:"type"`
	Role     string `json:"role"`
}

type ampMessage struct {
	Role      string          `json:"role"`
	MessageID json.RawMessage `json:"messageId"`
	Content   json.RawMessage `json:"content"`
	Usage     json.RawMessage `json:"usage"`
	State     json.RawMessage `json:"state"`
	Meta      json.RawMessage `json:"meta"`
	Timestamp json.RawMessage `json:"timestamp"`
	Model     string          `json:"model"`
}

type ampPending struct {
	callID        string
	callTS        string
	toolName      string
	kind          string
	class         string
	turnID        string
	tsMS          int64
	hasExplicitTS bool
	background    bool
}

type ampBuilder struct {
	sessionID      string
	extID          string
	subAgentID     string
	sourcePath     string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner
	promptEligible bool
	turns          []contract.Turn
	actions        []contract.ActionEvent
	pending        map[string]ampPending
	pendingOrder   []string
	seq            int
	toolCalls      int
	turnLimit      bool
	actionLimit    bool
	lastTSMS       int64
	fallbackTS     string
	latestExplicit int64
	earliestMs     int64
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

	for _, root := range paths.ResolveAll("amp.threads") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Amp threads root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-amp-artifact", 1, "symlinked or non-regular Amp threads root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-amp-store", 1, "Amp threads directory could not be read")
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") || !strings.HasPrefix(name, "T-") || !isThreadName(name) {
				continue
			}
			fp := filepath.Join(root, name)
			fileInfo, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Amp thread file could not be inspected")
				continue
			}
			if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				diag.AddCount("unsafe-amp-artifact", 1, "symlinked or non-regular Amp thread file refused")
				continue
			}
			mtimeMS := fileInfo.ModTime().UnixMilli()
			if mtimeMS < opts.SinceMillis {
				continue
			}
			if filesSeen >= maxThreadFiles {
				reportLimit("additional Amp thread files skipped")
				return out, nil
			}
			filesSeen++
			sess := parseThreadFile(fp, mtimeMS, opts, diag, reportLimit)
			if sess == nil {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if seen[sess.SessionID] {
				continue
			}
			if len(out) >= maxSessions {
				reportLimit("additional Amp sessions skipped")
				return out, nil
			}
			seen[sess.SessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func isThreadName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") ||
		strings.HasSuffix(lower, ".json.zst") ||
		strings.HasSuffix(lower, ".json.zstd")
}

func threadStem(name string) string {
	base := filepath.Base(name)
	lower := strings.ToLower(base)
	for _, suffix := range []string{".zstd", ".zst", ".json"} {
		if strings.HasSuffix(lower, suffix) {
			base = base[:len(base)-len(suffix)]
			lower = lower[:len(lower)-len(suffix)]
		}
	}
	return strings.TrimSpace(base)
}

func parseThreadFile(fp string, mtimeMS int64, opts sources.ScanOpts, diag *sources.Diagnostics, reportLimit func(string)) *contract.Session {
	data, err := sources.ReadFileBounded(fp, maxThreadBytes)
	if err != nil {
		lower := strings.ToLower(fp)
		if strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd") {
			diag.AddCount("zstd-decode-failed", 1, "compressed Amp thread skipped")
		} else {
			diag.AddCount("unreadable-file", 1, "Amp thread unreadable or oversized")
		}
		return nil
	}
	var thread ampThread
	if err := json.Unmarshal(data, &thread); err != nil {
		diag.AddCount("malformed-amp-thread", 1, "Amp thread JSON skipped")
		return nil
	}
	extID := strings.TrimSpace(thread.ID)
	if extID == "" {
		extID = threadStem(filepath.Base(fp))
	}
	if extID == "" {
		diag.AddCount("malformed-amp-thread", 1, "Amp thread missing identity skipped")
		return nil
	}

	createdMS, hasCreated := parseEpochAny(decodeJSONValue(thread.Created))
	startMS := createdMS
	if startMS <= 0 {
		startMS = mtimeMS
	}
	fallbackTS := msToRFC3339(startMS)

	parentID := ""
	for _, rel := range thread.Relationships {
		if strings.EqualFold(strings.TrimSpace(rel.Role), "child") {
			typ := strings.ToLower(strings.TrimSpace(rel.Type))
			if typ == "handoff" || typ == "fork" {
				if tid := strings.TrimSpace(rel.ThreadID); tid != "" && tid != extID {
					parentID = tid
					break
				}
			}
		}
	}
	parentSessionID := ""
	subAgentID := ""
	if parentID != "" {
		parentSessionID = sources.SessionID(slug, parentID)
		subAgentID = redact.Cap(extID, 200)
	}

	builder := &ampBuilder{
		sessionID:      sources.SessionID(slug, extID),
		extID:          extID,
		subAgentID:     subAgentID,
		sourcePath:     fp,
		diag:           diag,
		prompts:        sources.NewPromptScanner(),
		promptEligible: parentSessionID == "",
		pending:        map[string]ampPending{},
		fallbackTS:     fallbackTS,
		lastTSMS:       createdMS,
	}
	if hasCreated {
		builder.earliestMs = createdMS
		builder.latestExplicit = createdMS
	}

	if len(thread.Messages) > maxMessages {
		reportLimit("additional Amp messages skipped")
	}
	cacheByMessage := map[string][2]int64{}
	for idx, rawMsg := range thread.Messages {
		if idx >= maxMessages {
			break
		}
		var msg ampMessage
		if err := json.Unmarshal(rawMsg, &msg); err != nil {
			diag.AddCount("malformed-amp-message", 1, "Amp message skipped")
			continue
		}
		processAmpMessage(builder, msg, idx, cacheByMessage)
	}

	if len(builder.turns) == 0 {
		processAmpLedger(builder, thread.UsageLedger, cacheByMessage, reportLimit)
	}

	if !hasCreated && builder.earliestMs > 0 {
		startMS = builder.earliestMs
	}
	endedMS := builder.latestExplicit
	if endedMS <= 0 {
		endedMS = mtimeMS
	}
	if endedMS < startMS {
		endedMS = startMS
	}
	endedTS := msToRFC3339(endedMS)
	builder.fallbackTS = endedTS

	if len(builder.turns) == 0 {
		turn := contract.Turn{TurnID: "session_rollup", TS: endedTS}
		if builder.toolCalls > 0 {
			tc := builder.toolCalls
			turn.ToolCallCount = &tc
		}
		builder.turns = []contract.Turn{turn}
	}
	actions := builder.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	branch := ampBranch(thread.Env)
	return &contract.Session{
		SessionID:         builder.sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         msToRFC3339(startMS),
		EndedAt:           endedTS,
		GitBranch:         redact.Cap(branch, 250),
		ParentSessionID:   parentSessionID,
		SubAgentID:        subAgentID,
		Turns:             builder.turns,
		Actions:           actions,
		PromptSecrets:     builder.prompts.Hits(),
	}
}

func processAmpMessage(b *ampBuilder, msg ampMessage, idx int, cacheByMessage map[string][2]int64) {
	role := strings.ToLower(strings.TrimSpace(msg.Role))
	if role != "user" && role != "assistant" {
		return
	}
	blocks, text, ok := decodeAmpContent(msg.Content)
	if !ok {
		b.diag.AddCount("malformed-amp-message", 1, "Amp message content skipped")
		return
	}
	msgTSMS, hasMsgTS := ampMessageTimestamp(msg)
	if hasMsgTS {
		b.noteExplicit(msgTSMS)
	}
	messageID := ampMessageID(msg.MessageID, idx)
	msgTS := b.timestampFor(hasMsgTS, msgTSMS)

	if role == "user" {
		hasToolResult := false
		var promptParts []string
		for _, block := range blocks {
			switch strings.ToLower(strings.TrimSpace(stringValue(block["type"]))) {
			case "tool_result":
				hasToolResult = true
				b.addToolResult(block, msgTS, hasMsgTS, msgTSMS)
			case "text":
				if s := stringValue(block["text"]); strings.TrimSpace(s) != "" {
					promptParts = append(promptParts, s)
				}
			}
		}
		if text != "" && strings.TrimSpace(text) != "" {
			promptParts = append(promptParts, text)
		}
		if !hasToolResult && b.promptEligible && len(promptParts) > 0 {
			b.prompts.ScanText(strings.Join(promptParts, "\n"))
		}
		return
	}

	// Assistant message: parse usage and count tool-use blocks.
	usage := parseAmpUsage(msg.Usage)
	if usage.hasTimestamp {
		b.noteExplicit(usage.timestampMS)
	}
	toolCount := 0
	for _, block := range blocks {
		if strings.EqualFold(strings.TrimSpace(stringValue(block["type"])), "tool_use") {
			if strings.TrimSpace(stringValue(block["name"])) != "" {
				toolCount++
			}
		}
	}
	model := firstNonEmpty(usage.model, strings.TrimSpace(msg.Model))
	turnID := ""
	if usage.hasTokens() {
		turnID = b.addTurn(messageID, usage, model, msgTS, hasMsgTS, msgTSMS, toolCount)
		if id := ampMessageIDRaw(msg.MessageID); id != "" {
			cacheByMessage[id] = [2]int64{usage.cacheRead, usage.cacheWrite}
		}
	}
	callTS := msgTS
	callHasExplicit := hasMsgTS
	callTSMS := msgTSMS
	if usage.hasTimestamp && (!callHasExplicit || usage.timestampMS > callTSMS) {
		callTS = msToRFC3339(usage.timestampMS)
		callHasExplicit = true
		callTSMS = usage.timestampMS
	}
	for _, block := range blocks {
		if !strings.EqualFold(strings.TrimSpace(stringValue(block["type"])), "tool_use") {
			continue
		}
		b.addToolCall(block, messageID, callTS, callHasExplicit, callTSMS, turnID)
	}
}

func (b *ampBuilder) noteExplicit(ms int64) {
	if ms <= 0 {
		return
	}
	if b.earliestMs == 0 || ms < b.earliestMs {
		b.earliestMs = ms
	}
	if ms > b.latestExplicit {
		b.latestExplicit = ms
	}
}

func (b *ampBuilder) timestampFor(hasExplicit bool, ms int64) string {
	if hasExplicit && ms > 0 {
		b.lastTSMS = ms
		return msToRFC3339(ms)
	}
	if b.lastTSMS > 0 {
		return msToRFC3339(b.lastTSMS)
	}
	return b.fallbackTS
}

func (b *ampBuilder) addTurn(messageID string, usage ampUsage, model, fallbackTS string, hasExplicit bool, explicitMS int64, toolCount int) string {
	ts := fallbackTS
	if usage.hasTimestamp && usage.timestampMS > 0 {
		ts = msToRFC3339(usage.timestampMS)
	} else if hasExplicit && explicitMS > 0 {
		ts = msToRFC3339(explicitMS)
	}
	turnID := redact.Cap(b.extID+":"+messageID, 200)
	if len(b.turns) >= maxTurns {
		if !b.turnLimit {
			b.turnLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Amp turns skipped")
		}
		return turnID
	}
	provider, modelSlug := providerAndSlug(model)
	turn := contract.Turn{
		TurnID:           turnID,
		TS:               ts,
		ModelProvider:    provider,
		ModelSlug:        redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:      nonNeg(usage.input),
		OutputTokens:     nonNeg(usage.output),
		CacheReadTokens:  nonNeg(usage.cacheRead),
		CacheWriteTokens: nonNeg(usage.cacheWrite),
	}
	if toolCount > 0 {
		tc := toolCount
		turn.ToolCallCount = &tc
	}
	b.turns = append(b.turns, turn)
	return turnID
}

func (b *ampBuilder) addToolCall(block map[string]any, messageID, callTS string, hasExplicit bool, explicitMS int64, turnID string) {
	rawName := strings.TrimSpace(stringValue(block["name"]))
	if rawName == "" {
		return
	}
	inputAny := decodeJSONValueFromAny(block["input"])
	inputMap := asMap(inputAny)
	if inputMap == nil {
		if s, ok := inputAny.(string); ok {
			inputMap = parseJSONMap(s)
		}
	}
	input := ampToolInput(rawName, inputMap)
	classifyName := normalizeAmpToolName(rawName)
	kind, class, redactedInput, signals := sources.Classify(classifyName, input)
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Amp actions skipped")
		}
		return
	}
	callID := strings.TrimSpace(stringValue(block["id"]))
	if callID == "" {
		callID = "amp:call:" + strconv.Itoa(b.seq)
	}
	capCallID := redact.Cap(redact.Text(callID), 200)
	toolName := redact.Cap(redact.Text(rawName), 200)
	call := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "amp", b.seq),
		SessionID:   b.sessionID,
		TurnID:      turnID,
		Seq:         b.seq,
		TS:          callTS,
		ToolName:    toolName,
		Kind:        kind,
		ToolClass:   class,
		Input:       redactedInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  capCallID,
		SubAgentID:  b.subAgentID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if kind == "fetch" {
		call.TargetHost = sources.TargetHost(redactedInput)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		call.TargetPath = sources.TargetPath(redactedInput)
	}
	b.actions = append(b.actions, call)
	b.seq++
	b.toolCalls++
	background := boolFromAny(inputMap["background"]) ||
		boolFromAny(inputMap["run_in_background"]) ||
		boolFromAny(inputMap["runInBackground"]) ||
		boolFromAny(inputMap["isBackground"])
	key := strings.ToLower(capCallID)
	if _, exists := b.pending[key]; !exists {
		b.pendingOrder = append(b.pendingOrder, key)
	}
	b.pending[key] = ampPending{
		callID: capCallID, callTS: callTS, toolName: toolName, kind: kind, class: class,
		turnID: turnID, tsMS: explicitMS, hasExplicitTS: hasExplicit, background: background,
	}
}

func (b *ampBuilder) addToolResult(block map[string]any, msgTS string, hasExplicit bool, explicitMS int64) {
	runMap := asMap(decodeJSONValueFromAny(block["run"]))
	status := ""
	var resultVal, errorVal any
	if runMap != nil {
		status = strings.ToLower(strings.TrimSpace(stringValue(runMap["status"])))
		resultVal = decodeJSONValueFromAny(runMap["result"])
		errorVal = decodeJSONValueFromAny(runMap["error"])
	}
	resultMap := asMap(resultVal)
	if resultMap == nil {
		resultMap = asMap(errorVal)
	}
	toolUseID := firstNonEmpty(stringValue(block["toolUseID"]), stringValue(block["tool_use_id"]))
	key := strings.ToLower(redact.Cap(redact.Text(toolUseID), 200))
	if key == "" && len(b.pendingOrder) > 0 {
		key = b.pendingOrder[len(b.pendingOrder)-1]
	}
	pending, matched := b.pending[key]
	if matched {
		delete(b.pending, key)
		for i, k := range b.pendingOrder {
			if k == key {
				b.pendingOrder = append(b.pendingOrder[:i], b.pendingOrder[i+1:]...)
				break
			}
		}
	}
	toolName := pending.toolName
	kind := pending.kind
	class := pending.class
	turnID := pending.turnID
	callID := pending.callID
	callTS := pending.callTS
	if !matched {
		toolName = "Tool"
		kind = "other"
		class = "write"
		callID = firstNonEmpty(toolUseID, "amp:result:"+strconv.Itoa(b.seq))
		if hasExplicit && explicitMS > 0 {
			callTS = msToRFC3339(explicitMS)
		} else {
			callTS = msgTS
		}
	}
	callID = redact.Cap(redact.Text(callID), 200)
	if status == "" {
		if resultVal != nil || errorVal != nil {
			status = "done"
		}
	}
	output := ampResultText(resultVal, resultMap, errorVal)
	background := boolFromAny(runMap["background"]) || boolFromAny(runMap["run_in_background"]) || pending.background
	exit := ampResultExit(status, resultMap, output, kind == "bash", background)

	resultTS := callTS
	var duration *int64
	if hasExplicit && explicitMS > 0 {
		resultTS = msToRFC3339(explicitMS)
		if matched && pending.hasExplicitTS && explicitMS > pending.tsMS && explicitMS-pending.tsMS <= maxDurationMS {
			v := explicitMS - pending.tsMS
			duration = &v
		}
	}
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Amp actions skipped")
		}
		return
	}
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "amp", b.seq),
		SessionID:  b.sessionID,
		TurnID:     turnID,
		Seq:        b.seq,
		TS:         resultTS,
		ToolName:   toolName,
		Kind:       kind,
		ToolClass:  class,
		EventType:  eventType,
		ToolCallID: callID,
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

func processAmpLedger(b *ampBuilder, raw json.RawMessage, cacheByMessage map[string][2]int64, reportLimit func(string)) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return
	}
	ledgerMap := mapFromRaw(raw)
	if ledgerMap == nil {
		return
	}
	events, _ := ledgerMap["events"].([]any)
	for idx, rawEvent := range events {
		if idx >= maxMessages {
			reportLimit("additional Amp usage ledger events skipped")
			break
		}
		event, ok := rawEvent.(map[string]any)
		if !ok {
			continue
		}
		tokens := asMap(event["tokens"])
		in := nonNeg(intOrZero(tokens["input"]))
		out := nonNeg(intOrZero(tokens["output"]))
		if in == 0 && out == 0 {
			continue
		}
		model := stringValue(event["model"])
		ts := b.fallbackTS
		hasTS := false
		if ms, ok := parseEpochAny(event["timestamp"]); ok {
			hasTS = true
			b.noteExplicit(ms)
			ts = msToRFC3339(ms)
		}
		if !hasTS && b.lastTSMS > 0 {
			ts = msToRFC3339(b.lastTSMS)
		}
		var cacheRead, cacheWrite int64
		if toID := messageIDAny(event["toMessageId"]); toID != "" {
			if c, ok := cacheByMessage[toID]; ok {
				cacheRead, cacheWrite = c[0], c[1]
			}
		}
		if len(b.turns) >= maxTurns {
			if !b.turnLimit {
				b.turnLimit = true
				b.diag.AddCount("parse-limit-reached", 1, "additional Amp turns skipped")
			}
			break
		}
		provider, modelSlug := providerAndSlug(model)
		turnID := firstNonEmpty(stringValue(event["id"]), "ledger:"+strconv.Itoa(idx))
		b.turns = append(b.turns, contract.Turn{
			TurnID:           redact.Cap(b.extID+":"+turnID, 200),
			TS:               ts,
			ModelProvider:    provider,
			ModelSlug:        redact.Cap(redact.Text(modelSlug), 200),
			InputTokens:      in,
			OutputTokens:     out,
			CacheReadTokens:  nonNeg(cacheRead),
			CacheWriteTokens: nonNeg(cacheWrite),
		})
	}
}

// ── usage/content/input helpers ────────────────────────────────────

type ampUsage struct {
	model        string
	input        int64
	output       int64
	cacheRead    int64
	cacheWrite   int64
	timestampMS  int64
	hasTimestamp bool
}

func (u ampUsage) hasTokens() bool {
	return nonNeg(u.input) > 0 || nonNeg(u.output) > 0 || nonNeg(u.cacheRead) > 0 || nonNeg(u.cacheWrite) > 0
}

func parseAmpUsage(raw json.RawMessage) ampUsage {
	u := ampUsage{}
	m := mapFromRaw(raw)
	if m == nil {
		return u
	}
	u.model = strings.TrimSpace(stringValue(m["model"]))
	u.input = intOrZero(m["inputTokens"])
	u.output = intOrZero(m["outputTokens"])
	u.cacheRead = intOrZero(m["cacheReadInputTokens"])
	u.cacheWrite = intOrZero(m["cacheCreationInputTokens"])
	if ms, ok := parseEpochAny(m["timestamp"]); ok {
		u.timestampMS, u.hasTimestamp = ms, true
	}
	return u
}

func ampMessageTimestamp(msg ampMessage) (int64, bool) {
	if ms, ok := parseEpochAny(decodeJSONValue(msg.Timestamp)); ok {
		return ms, true
	}
	if meta := mapFromRaw(msg.Meta); meta != nil {
		if ms, ok := parseEpochAny(meta["sentAt"]); ok {
			return ms, true
		}
	}
	return 0, false
}

func ampMessageID(raw json.RawMessage, idx int) string {
	if id := ampMessageIDRaw(raw); id != "" {
		return id
	}
	return "m" + strconv.Itoa(idx)
}

func ampMessageIDRaw(raw json.RawMessage) string {
	return messageIDAny(decodeJSONValue(raw))
}

func messageIDAny(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == math.Trunc(x) {
			return strconv.FormatInt(int64(x), 10)
		}
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case json.Number:
		return string(x)
	}
	return ""
}

// decodeAmpContent returns content blocks (maps), legacy string text, and
// whether the shape was recognized.
func decodeAmpContent(raw json.RawMessage) ([]map[string]any, string, bool) {
	if len(strings.TrimSpace(string(raw))) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil, "", true
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, "", false
	}
	switch x := v.(type) {
	case string:
		return nil, x, true
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out, "", true
	case nil:
		return nil, "", true
	}
	return nil, "", false
}

func ampToolInput(rawName string, input map[string]any) string {
	if len(input) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarString(input[key]); s != "" {
				return s
			}
		}
		return ""
	}
	l := strings.ToLower(strings.TrimSpace(rawName))
	switch {
	case strings.Contains(l, "bash") || strings.Contains(l, "shell") ||
		strings.Contains(l, "command") || strings.Contains(l, "terminal") ||
		strings.Contains(l, "exec") || l == "run":
		return get("command", "cmd", "script")
	case strings.Contains(l, "web") || strings.Contains(l, "fetch") || strings.Contains(l, "url") || l == "read_web_page":
		return get("url", "uri", "query", "search_term")
	case strings.Contains(l, "edit") || strings.Contains(l, "write") ||
		strings.Contains(l, "create") || strings.Contains(l, "patch") ||
		strings.Contains(l, "replace") || strings.Contains(l, "read") ||
		strings.Contains(l, "delete"):
		return get("path", "file_path", "filePath", "target_file", "targetFile")
	case strings.Contains(l, "glob") || strings.Contains(l, "finder") ||
		strings.Contains(l, "search") || strings.Contains(l, "grep") ||
		strings.Contains(l, "find"):
		return get("filePattern", "pattern", "query", "glob", "path", "directory")
	case strings.Contains(l, "task") || strings.Contains(l, "agent") || strings.Contains(l, "subagent"):
		return get("description", "mode", "subagent_type")
	}
	for _, key := range []string{
		"command", "cmd", "cwd", "workdir", "path", "file_path", "filePath",
		"target_file", "url", "uri", "query", "pattern", "filePattern", "glob",
		"name", "description", "mode", "server", "tool", "tool_name", "language",
		"directory", "dir_path", "search_term",
	} {
		if s := scalarString(input[key]); s != "" {
			return s
		}
	}
	return ""
}

func normalizeAmpToolName(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp_") || l == "mcp" {
		return raw
	}
	switch {
	case strings.Contains(l, "bash") || strings.Contains(l, "shell") ||
		strings.Contains(l, "command") || strings.Contains(l, "terminal") || l == "exec" || l == "run":
		return "Bash"
	case l == "read_web_page" || l == "read_url" || strings.Contains(l, "web_search") ||
		strings.Contains(l, "web_fetch") || l == "fetch" || l == "fetch_url":
		return "FetchURL"
	case strings.Contains(l, "search") || strings.Contains(l, "grep") ||
		strings.Contains(l, "glob") || strings.Contains(l, "find") || l == "finder":
		return "Search"
	case strings.Contains(l, "edit") || strings.Contains(l, "patch") || strings.Contains(l, "replace"):
		return "Edit"
	case strings.Contains(l, "create") || strings.Contains(l, "write"):
		return "Write"
	case strings.Contains(l, "read") || strings.Contains(l, "view"):
		return "Read"
	}
	return raw
}

func ampResultText(resultVal any, resultMap map[string]any, errorVal any) string {
	var out string
	if s, ok := resultVal.(string); ok {
		out = s
	}
	if resultMap != nil {
		for _, key := range []string{"output", "stdout", "stderr", "error", "message"} {
			if s := scalarString(resultMap[key]); s != "" {
				out += "\n" + s
			}
		}
	}
	if s, ok := errorVal.(string); ok && strings.TrimSpace(s) != "" {
		out += "\n" + s
	}
	if len(out) > maxExitCodeText {
		out = out[:maxExitCodeText]
	}
	return out
}

func ampResultExit(status string, resultMap map[string]any, output string, isBash, background bool) *int {
	if resultMap != nil && !background {
		for _, key := range []string{"exitCode", "exit_code", "exitCodeV2", "exit_code_v2", "returnCode", "returncode"} {
			if n, ok := intFromAny(resultMap[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				v := int(n)
				return &v
			}
		}
	}
	if background {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "cancelled", "canceled", "timeout", "timed_out", "timedout", "interrupted", "blocked-on-user", "pending":
		return nil
	case "error", "failed", "failure", "rejected-by-user", "rejected", "denied", "denied-by-user":
		if isBash {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
		}
		v := 1
		return &v
	case "done", "completed", "complete", "success", "":
		if isBash {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
			if noExitAcknowledgement(strings.ToLower(output)) {
				return nil
			}
			v := 0
			return &v
		}
		return nil
	default:
		return nil
	}
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := ampExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatch)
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

func ampBranch(raw json.RawMessage) string {
	env := mapFromRaw(raw)
	if env == nil {
		return ""
	}
	initial := asMap(env["initial"])
	if initial == nil {
		return ""
	}
	trees, _ := initial["trees"].([]any)
	if len(trees) == 0 {
		return ""
	}
	tree := asMap(trees[0])
	if tree == nil {
		return ""
	}
	repo := asMap(tree["repository"])
	if repo == nil {
		return ""
	}
	ref := firstNonEmpty(stringValue(repo["ref"]), stringValue(repo["branch"]), stringValue(repo["branchName"]))
	ref = strings.TrimPrefix(ref, "refs/heads/")
	return ref
}

func mapFromRaw(raw json.RawMessage) map[string]any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func decodeJSONValue(raw json.RawMessage) any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	if s, ok := v.(string); ok {
		ts := strings.TrimSpace(s)
		if ts == "" {
			return nil
		}
		var inner any
		if json.Unmarshal([]byte(ts), &inner) == nil {
			return inner
		}
		return s
	}
	return v
}

func decodeJSONValueFromAny(v any) any {
	switch x := v.(type) {
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil
		}
		if (strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}")) ||
			(strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]")) {
			var inner any
			if json.Unmarshal([]byte(raw), &inner) == nil {
				return inner
			}
		}
		return x
	default:
		return v
	}
}

func parseJSONMap(s string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(s)), &m) != nil {
		return nil
	}
	return m
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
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
	case json.Number:
		return strings.TrimSpace(string(x))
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

func intOrZero(v any) int64 {
	n, _ := intFromAny(v)
	return n
}

func boolFromAny(v any) bool {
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

func parseEpochAny(v any) (int64, bool) {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseEpochFloat(f)
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UnixMilli(), true
		}
		return 0, false
	case float64:
		return parseEpochFloat(x)
	case int64:
		return parseEpochFloat(float64(x))
	case int:
		return parseEpochFloat(float64(x))
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return parseEpochFloat(f)
		}
	}
	return 0, false
}

func parseEpochFloat(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, false
	}
	if f < 1e12 {
		f *= 1000
	}
	return int64(math.Round(f)), true
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func providerAndSlug(model string) (provider, modelSlug string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "amp", ""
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
		return "amp", model
	}
}

func msToRFC3339(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	tm, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}
