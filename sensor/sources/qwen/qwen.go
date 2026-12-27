// Package qwen reads Qwen Code chat-recording transcripts.
//
// Current layout (${QWEN_HOME:-~/.qwen}):
//   - projects/<sanitized-cwd>/chats/<sessionId>.jsonl (+ archive/*.jsonl)
//   - projects/<sanitized-cwd>/subagents/<parentSessionId>/agent-<agentId>.jsonl
//   - legacy tmp/<projectHash>/chats/*.jsonl (ChatRecord-shaped records)
//
// Records are append-only ChatRecord JSONL objects:
// {uuid, parentUuid, sessionId, timestamp, type, subtype, gitBranch, message,
// usageMetadata, model, toolCallResult, ...}. message.parts uses Gemini/GenAI
// shapes: text, thought, functionCall, functionResponse, inlineData/fileData.
// System records (slash commands, telemetry, compression, snapshots,
// notifications, rewinds, bootstrap/launch prompts) are never conversation
// text and are ignored. Sidecar *.ledger.jsonl/*.runtime.json/*.title.json
// files are not transcripts.
//
// Prompt-secret scanning is limited to genuine human user records in root
// sessions: visible non-thought text parts of type=user records (tool_result
// records, functionResponse/inlineData/fileData/thought parts, assistant text,
// tool arguments, tool outputs, system records, and subagent prompts are never
// scanned or emitted as prompts).
//
// Assistant records with usageMetadata emit turns preserving Qwen/Gemini
// counters (promptTokenCount includes cached content: fresh input =
// promptTokenCount - cachedContentTokenCount, outputTokens =
// candidatesTokenCount + thoughtsTokenCount, cacheRead =
// cachedContentTokenCount, cacheWrite = 0) with model/provider inference and
// per-record tool-call counts. functionCall parts become classified actions
// with native call IDs and safe scalar inputs only (commands, paths, URLs,
// queries/patterns/names; file contents, edit hunks/patches, prompts, and tool
// output excluded), paired with tool_result records' functionResponse parts by
// call ID, tool name/order fallback, and toolCallResult metadata. Structured
// result exit codes and shell/prefixed exit-code text fallback are parsed in
// memory; foreground successes emit 0, failed/error/denied results 1, and
// cancelled/background/timeout acknowledgements invent no exit code; explicit
// toolCallResult.durationMs is preserved and durations are otherwise derived
// only from explicit call/result record timestamps. Subagent transcript files
// become child sessions with ParentSessionId/SubAgentId lineage (child action
// SubAgentId). Sessions without usage turns emit a zero-token session_rollup
// with tool-call count.
//
// Symlinked/non-regular roots, project/chat/subagent directories and file
// artifacts are refused. Malformed JSONL/records, unsupported shapes, read
// failures, symlink refusals, and parse limits emit content-free diagnostics.
package qwen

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

const slug = "qwen-code"

const (
	maxChatFiles     = 2000
	maxSessions      = 500
	maxMessages      = 20000
	maxTurns         = 2000
	maxActions       = 5000
	maxDurationMS    = 31_536_000_000
	maxExitCodeText  = 256 * 1024
	maxExitCodeMatch = 64
)

var qwenExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("qwen-code.chats") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type qwenCall struct {
	callID      string
	toolName    string
	kind        string
	class       string
	input       string
	signals     []string
	actionIndex int
	turnID      string
	ts          string
	tsMS        int64
	hasTS       bool
	completed   bool
}

type qwenBuilder struct {
	key            string
	sessionID      string
	externalID     string
	parentID       string
	subAgentID     string
	sourcePath     string
	attribution    contract.Attribution
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner
	promptEligible bool
	gitBranch      string
	modelFallback  string
	fallbackTS     string
	startedAt      string
	endedAt        string
	turns          []contract.Turn
	actions        []contract.ActionEvent
	calls          map[string]*qwenCall
	pendingOrder   []string
	resultsSeen    map[string]bool
	seq            int
	toolCalls      int
	turnLimit      bool
	actionLimit    bool
	sawRecord      bool
	messages       int
}

type qwenState struct {
	opts          sources.ScanOpts
	diag          *sources.Diagnostics
	builders      map[string]*qwenBuilder
	order         []string
	filesSeen     int
	limitReported bool
	malformedRecs int
	unreadable    int
	reportLimit   func(string)
}

type fileTask struct {
	path       string
	defaultID  string
	parentID   string
	subAgentID string
	mtimeMS    int64
	legacy     bool
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	state := &qwenState{
		opts: opts, diag: opts.Diagnostics,
		builders: map[string]*qwenBuilder{},
	}
	reportLimit := func(msg string) {
		if state.limitReported {
			return
		}
		state.limitReported = true
		state.diag.AddCount("parse-limit-reached", 1, msg)
	}
	state.reportLimit = reportLimit

	for _, root := range paths.ResolveAll("qwen-code.chats") {
		info, err := os.Lstat(root)
		if err != nil {
			state.diag.AddCount("unreadable-file", 1, "Qwen Code root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			state.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code root refused")
			continue
		}
		if strings.EqualFold(filepath.Base(root), "tmp") {
			state.scanLegacyRoot(root)
		} else {
			state.scanProjectsRoot(root)
		}
	}

	var out []contract.Session
	for _, key := range state.order {
		b := state.builders[key]
		if b == nil || !b.sawRecord {
			continue
		}
		if len(out) >= maxSessions {
			reportLimit("additional Qwen Code sessions skipped")
			break
		}
		sess := finalizeBuilder(b)
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		out = append(out, *sess)
	}
	state.diag.AddCount("malformed-qwen-record", state.malformedRecs, "Qwen Code records skipped")
	state.diag.AddCount("unreadable-file", state.unreadable, "Qwen Code files skipped")
	return out, nil
}

func (s *qwenState) scanProjectsRoot(root string) {
	projects, err := os.ReadDir(root)
	if err != nil {
		s.diag.AddCount("unreadable-qwen-store", 1, "Qwen Code projects directory could not be read")
		return
	}
	sort.Slice(projects, func(i, j int) bool { return projects[i].Name() < projects[j].Name() })
	for _, proj := range projects {
		if strings.HasPrefix(proj.Name(), ".") || !proj.IsDir() {
			continue
		}
		projDir := filepath.Join(root, proj.Name())
		projInfo, err := os.Lstat(projDir)
		if err != nil {
			s.diag.AddCount("unreadable-file", 1, "Qwen Code project directory could not be inspected")
			continue
		}
		if projInfo.Mode()&os.ModeSymlink != 0 || !projInfo.IsDir() {
			s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code project directory refused")
			continue
		}
		chatsDir := filepath.Join(projDir, "chats")
		s.scanChatDir(chatsDir, false)
		s.scanChatDir(filepath.Join(chatsDir, "archive"), false)
		s.scanSubagents(filepath.Join(projDir, "subagents"))
	}
}

func (s *qwenState) scanChatDir(dir string, legacy bool) {
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.diag.AddCount("unreadable-file", 1, "Qwen Code chats directory could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code chats directory refused")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.diag.AddCount("unreadable-qwen-store", 1, "Qwen Code chats directory could not be read")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() || !isChatFileName(e.Name()) {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(fp)
		if err != nil {
			s.unreadable++
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code chat file refused")
			continue
		}
		if fi.ModTime().UnixMilli() < s.opts.SinceMillis {
			continue
		}
		if s.filesSeen >= maxChatFiles {
			s.reportLimit("additional Qwen Code chat files skipped")
			return
		}
		s.filesSeen++
		s.scanChatFile(fileTask{
			path: fp, defaultID: chatStem(e.Name()), mtimeMS: fi.ModTime().UnixMilli(), legacy: legacy,
		})
	}
}

func (s *qwenState) scanSubagents(dir string) {
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.diag.AddCount("unreadable-file", 1, "Qwen Code subagents directory could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code subagents directory refused")
		return
	}
	parents, err := os.ReadDir(dir)
	if err != nil {
		s.diag.AddCount("unreadable-qwen-store", 1, "Qwen Code subagents directory could not be read")
		return
	}
	sort.Slice(parents, func(i, j int) bool { return parents[i].Name() < parents[j].Name() })
	for _, p := range parents {
		if strings.HasPrefix(p.Name(), ".") || !p.IsDir() {
			continue
		}
		parentDir := filepath.Join(dir, p.Name())
		pInfo, err := os.Lstat(parentDir)
		if err != nil || pInfo.Mode()&os.ModeSymlink != 0 || !pInfo.IsDir() {
			if err != nil {
				s.diag.AddCount("unreadable-file", 1, "Qwen Code subagent parent directory could not be inspected")
			} else {
				s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code subagent directory refused")
			}
			continue
		}
		files, err := os.ReadDir(parentDir)
		if err != nil {
			s.diag.AddCount("unreadable-qwen-store", 1, "Qwen Code subagent directory could not be read")
			continue
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
		for _, f := range files {
			if f.IsDir() || !isAgentFileName(f.Name()) {
				continue
			}
			fp := filepath.Join(parentDir, f.Name())
			fi, err := os.Lstat(fp)
			if err != nil {
				s.unreadable++
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				s.diag.AddCount("unsafe-qwen-artifact", 1, "symlinked or non-regular Qwen Code subagent file refused")
				continue
			}
			if fi.ModTime().UnixMilli() < s.opts.SinceMillis {
				continue
			}
			if s.filesSeen >= maxChatFiles {
				s.reportLimit("additional Qwen Code chat files skipped")
				return
			}
			s.filesSeen++
			s.scanChatFile(fileTask{
				path: fp, defaultID: p.Name() + ":" + agentIDFromName(f.Name()),
				parentID: p.Name(), subAgentID: agentIDFromName(f.Name()),
				mtimeMS: fi.ModTime().UnixMilli(),
			})
		}
	}
}

func (s *qwenState) scanLegacyRoot(root string) {
	projects, err := os.ReadDir(root)
	if err != nil {
		s.diag.AddCount("unreadable-qwen-store", 1, "Qwen Code legacy tmp root could not be read")
		return
	}
	sort.Slice(projects, func(i, j int) bool { return projects[i].Name() < projects[j].Name() })
	for _, proj := range projects {
		if strings.HasPrefix(proj.Name(), ".") || !proj.IsDir() {
			continue
		}
		projDir := filepath.Join(root, proj.Name())
		if pInfo, err := os.Lstat(projDir); err != nil || pInfo.Mode()&os.ModeSymlink != 0 || !pInfo.IsDir() {
			continue
		}
		s.scanChatDir(filepath.Join(projDir, "chats"), true)
	}
}

func isChatFileName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".ledger.jsonl") || strings.HasSuffix(lower, ".ledger.jsonl.zst") {
		return false
	}
	return strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.zst") || strings.HasSuffix(lower, ".jsonl.zstd")
}

func isAgentFileName(name string) bool {
	if strings.HasPrefix(name, ".") || !strings.HasPrefix(strings.ToLower(name), "agent-") {
		return false
	}
	return isChatFileName(name)
}

func chatStem(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jsonl.zstd", ".jsonl.zst", ".jsonl"} {
		if strings.HasSuffix(lower, suffix) {
			return strings.TrimSpace(name[:len(name)-len(suffix)])
		}
	}
	return strings.TrimSpace(name)
}

func agentIDFromName(name string) string {
	stem := chatStem(name)
	if len(stem) >= len("agent-") && strings.EqualFold(stem[:len("agent-")], "agent-") {
		return strings.TrimSpace(stem[len("agent-"):])
	}
	return stem
}

func (s *qwenState) getBuilder(key, externalID, parentExtID, subAgentID, sourcePath, fallbackTS string, promptEligible bool) *qwenBuilder {
	if b, ok := s.builders[key]; ok {
		if sourcePath != "" {
			b.sourcePath = sourcePath
		}
		return b
	}
	parentSessionID := ""
	sessionID := sources.SessionID(slug, externalID)
	if parentExtID != "" {
		parentSessionID = sources.SessionID(slug, parentExtID)
		sessionID = sources.SessionID(slug, parentExtID+"#"+subAgentID)
	}
	b := &qwenBuilder{
		key: key, sessionID: sessionID, externalID: externalID,
		parentID: parentSessionID, subAgentID: subAgentID,
		sourcePath: sourcePath, attribution: s.opts.Attribution,
		diag: s.diag, prompts: sources.NewPromptScanner(),
		promptEligible: promptEligible, fallbackTS: fallbackTS,
		calls: map[string]*qwenCall{}, resultsSeen: map[string]bool{},
	}
	s.builders[key] = b
	s.order = append(s.order, key)
	return b
}

func (s *qwenState) scanChatFile(task fileTask) {
	fallbackTS := msToRFC3339(task.mtimeMS)
	if task.mtimeMS <= 0 {
		fallbackTS = time.Now().UTC().Format(time.RFC3339)
	}
	isSubagent := task.parentID != ""
	fileFail := 0
	_ = sources.EachLineWithDiagnostics(task.path, s.diag, func(m map[string]any) bool {
		recSessionID := strings.TrimSpace(sources.Str(m, "sessionId"))
		extID := recSessionID
		if !isSubagent {
			if extID == "" {
				extID = task.defaultID
			}
		} else {
			if extID == "" {
				extID = task.defaultID
			}
		}
		if extID == "" {
			fileFail++
			return true
		}
		key := "root:" + extID
		parentExt := ""
		subAgent := ""
		if isSubagent {
			key = "sub:" + task.parentID + ":" + task.subAgentID
			parentExt = task.parentID
			subAgent = task.subAgentID
		}
		b := s.getBuilder(key, extID, parentExt, subAgent, task.path, fallbackTS, !isSubagent)
		typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
		if typ == "user" || typ == "assistant" || typ == "tool_result" {
			b.sawRecord = true
		}
		b.messages++
		if b.messages > maxMessages {
			s.reportLimit("additional Qwen Code records skipped")
			return false
		}
		if ts := sources.NormalizeTS(m["timestamp"]); ts != "" {
			b.noteTS(ts)
		}
		if branch := strings.TrimSpace(sources.Str(m, "gitBranch")); branch != "" && b.gitBranch == "" {
			b.gitBranch = branch
		}
		s.processRecord(b, m, extID)
		return true
	})
	if fileFail > 0 {
		s.malformedRecs += fileFail
	}
}

func (b *qwenBuilder) noteTS(ts string) {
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

func (s *qwenState) processRecord(b *qwenBuilder, m map[string]any, fallbackID string) bool {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	if typ == "" {
		return true
	}
	recordUUID := strings.TrimSpace(sources.Str(m, "uuid"))
	if recordUUID == "" {
		recordUUID = "r:" + strconv.Itoa(b.messages)
	}
	ts := sources.NormalizeTS(m["timestamp"])
	if ts == "" {
		ts = b.currentTS()
	}
	msg := sources.Sub(m, "message")
	parts, _ := msg["parts"].([]any)
	switch typ {
	case "system":
		return true
	case "user":
		if b.promptEligible {
			text := qwenVisibleText(parts)
			if strings.TrimSpace(text) != "" {
				b.prompts.ScanText(text)
			}
		}
		return true
	case "assistant":
		promptModel := strings.TrimSpace(sources.Str(m, "model"))
		if promptModel == "" {
			promptModel = b.modelFallback
		}
		if promptModel != "" {
			b.modelFallback = promptModel
		}
		usage := sources.Sub(m, "usageMetadata")
		calls := qwenExtractCalls(parts)
		turnID := ""
		if usage != nil {
			turnID = b.addUsageTurn(recordUUID, ts, promptModel, usage, len(calls))
		}
		for _, c := range calls {
			b.addToolCall(c, recordUUID, ts, turnID)
		}
		return msg != nil || len(calls) > 0
	case "tool_result":
		b.addToolResults(m, msg, parts, recordUUID, ts)
		return true
	default:
		return true
	}
}

func (b *qwenBuilder) currentTS() string {
	if b.endedAt != "" {
		return b.endedAt
	}
	return b.fallbackTS
}

func (b *qwenBuilder) addUsageTurn(recordUUID, ts, model string, usage map[string]any, toolCount int) string {
	if len(b.turns) >= maxTurns {
		if !b.turnLimit {
			b.turnLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Qwen Code turns skipped")
		}
		return redact.Cap(recordUUID, 200)
	}
	in := sources.Num(usage, "promptTokenCount")
	cached := sources.Num(usage, "cachedContentTokenCount")
	if in >= cached {
		in -= cached
	} else {
		in = 0
	}
	out := sources.Num(usage, "candidatesTokenCount") + sources.Num(usage, "thoughtsTokenCount")
	provider, modelSlug := providerAndSlug(model)
	turn := contract.Turn{
		TurnID:          redact.Cap(recordUUID, 200),
		TS:              ts,
		ModelProvider:   provider,
		ModelSlug:       redact.Cap(redact.Text(modelSlug), 200),
		InputTokens:     in,
		OutputTokens:    out,
		CacheReadTokens: cached,
	}
	if toolCount > 0 {
		tc := toolCount
		turn.ToolCallCount = &tc
	}
	b.turns = append(b.turns, turn)
	return turn.TurnID
}

type qwenCallPart struct {
	id   string
	name string
	args any
}

func qwenExtractCalls(parts []any) []qwenCallPart {
	var out []qwenCallPart
	for _, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		fc := sources.Sub(part, "functionCall")
		if fc == nil {
			continue
		}
		name := strings.TrimSpace(sources.Str(fc, "name"))
		if name == "" {
			continue
		}
		out = append(out, qwenCallPart{id: strings.TrimSpace(sources.Str(fc, "id")), name: name, args: fc["args"]})
		if len(out) >= 100 {
			break
		}
	}
	return out
}

func qwenVisibleText(parts []any) string {
	var out strings.Builder
	for _, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if boolValue(part["thought"]) {
			continue
		}
		if s, ok := part["text"].(string); ok && strings.TrimSpace(s) != "" {
			out.WriteString(s)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func (b *qwenBuilder) addToolCall(c qwenCallPart, recordUUID, ts, turnID string) {
	key := strings.ToLower(c.id)
	if key == "" {
		key = "syn:" + strconv.Itoa(b.seq)
	}
	if existing, ok := b.calls[key]; ok {
		if existing == nil {
			b.calls[key] = &qwenCall{callID: c.id, toolName: c.name}
		}
		return
	}
	callID := c.id
	if callID == "" {
		callID = "qwen:call:" + recordUUID + ":" + strconv.Itoa(b.seq)
	}
	call := &qwenCall{callID: callID, toolName: redact.Cap(redact.Text(c.name), 200), actionIndex: -1, turnID: turnID}
	input := qwenToolInput(c.name, c.args)
	kind, class, redactedInput, signals := sources.Classify(qwenClassifyName(c.name), input)
	call.kind, call.class, call.input, call.signals = kind, class, redactedInput, signals
	tsMS := parseTSMS(ts)
	call.ts, call.tsMS, call.hasTS = ts, tsMS, tsMS > 0
	b.calls[key] = call
	if len(b.actions) >= maxActions {
		if !b.actionLimit {
			b.actionLimit = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Qwen Code actions skipped")
		}
		return
	}
	seq := b.seq
	action := b.callAction(call, ts, seq)
	call.actionIndex = len(b.actions)
	b.actions = append(b.actions, action)
	b.seq++
	b.toolCalls++
	b.pendingOrder = append(b.pendingOrder, key)
}

func (b *qwenBuilder) callAction(call *qwenCall, ts string, seq int) contract.ActionEvent {
	action := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "qwen", seq),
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
		action.TS = b.currentTS()
	}
	if call.kind == "fetch" {
		action.TargetHost = sources.TargetHost(call.input)
	}
	if call.kind == "read" || call.kind == "edit" || call.kind == "write" {
		action.TargetPath = sources.TargetPath(call.input)
	}
	return action
}

func (b *qwenBuilder) addToolResults(m map[string]any, msg map[string]any, parts []any, recordUUID, ts string) {
	toolResult := sources.Sub(m, "toolCallResult")
	metadataUsed := false
	for idx, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		fr := sources.Sub(part, "functionResponse")
		if fr == nil {
			continue
		}
		name := strings.TrimSpace(sources.Str(fr, "name"))
		frID := strings.TrimSpace(sources.Str(fr, "id"))
		response := fr["response"]
		meta := toolResult
		if metadataUsed {
			meta = nil
		}
		metadataUsed = true
		callID := ""
		if meta != nil {
			callID = strings.TrimSpace(sources.Str(meta, "callId"))
		}
		if callID == "" {
			callID = frID
		}
		callKey := ""
		var call *qwenCall
		if callID != "" {
			candidate := strings.ToLower(callID)
			if c, ok := b.calls[candidate]; ok {
				call = c
				callKey = candidate
			}
		}
		if call == nil && name != "" {
			lowerName := strings.ToLower(name)
			for _, key := range b.pendingOrder {
				if c := b.calls[key]; c != nil && !c.completed && strings.ToLower(c.toolName) == lowerName {
					call = c
					callKey = key
					break
				}
			}
		}
		if call == nil {
			for _, key := range b.pendingOrder {
				if c := b.calls[key]; c != nil && !c.completed {
					call = c
					callKey = key
					break
				}
			}
		}
		if call != nil {
			call.completed = true
		}
		if callID == "" {
			if call != nil {
				callID = call.callID
			} else if name != "" && len(parts) == 1 {
				callID = "qwen:result:" + recordUUID + ":" + strconv.Itoa(idx)
			} else {
				callID = "qwen:result:" + recordUUID + ":" + strconv.Itoa(idx)
			}
		}
		resultKey := strings.ToLower(redact.Cap(redact.Text(callID), 200))
		if b.resultsSeen[resultKey] {
			continue
		}
		b.resultsSeen[resultKey] = true
		toolName := "Tool"
		kind, class := "other", "write"
		if call != nil {
			toolName = call.toolName
			kind, class = call.kind, call.class
		} else if name != "" {
			toolName = redact.Cap(redact.Text(name), 200)
			kind, class, _, _ = sources.Classify(qwenClassifyName(name), "")
		}
		status := ""
		if meta != nil {
			status = strings.ToLower(strings.TrimSpace(sources.Str(meta, "status")))
		}
		errorVal := any(nil)
		errorStr := ""
		if meta != nil {
			errorVal = meta["error"]
			switch e := errorVal.(type) {
			case string:
				errorStr = e
			case map[string]any:
				errorStr = firstNonEmpty(sources.Str(e, "message"), sources.Str(e, "error"), sources.Str(e, "code"))
			}
		}
		responseMap := asMap(response)
		if status == "" {
			if hasContent(errorVal) || (responseMap != nil && hasContent(responseMap["error"])) {
				status = "error"
			} else {
				status = "success"
			}
		}
		output := qwenResultText(response, responseMap, errorVal, errorStr, meta)
		exit := qwenResultExit(meta, responseMap, output, kind == "bash", status)
		var duration *int64
		if meta != nil {
			if ms, ok := intFromAny(meta["durationMs"]); ok && ms >= 0 && ms <= maxDurationMS {
				v := int64(ms)
				duration = &v
			}
		}
		if duration == nil && call != nil && call.hasTS && ts != "" {
			tsMS := parseTSMS(ts)
			if tsMS > call.tsMS && tsMS-call.tsMS <= maxDurationMS {
				v := tsMS - call.tsMS
				duration = &v
			}
		}
		resultTS := ts
		if resultTS == "" && call != nil && call.ts != "" {
			resultTS = call.ts
		}
		turnID := ""
		if call != nil {
			turnID = call.turnID
		}
		if len(b.actions) >= maxActions {
			if !b.actionLimit {
				b.actionLimit = true
				b.diag.AddCount("parse-limit-reached", 1, "additional Qwen Code actions skipped")
			}
			return
		}
		eventType := "tool.result"
		if kind == "bash" {
			eventType = "command.result"
		}
		resultSeq := b.seq
		result := contract.ActionEvent{
			EventID:    sources.EventID(b.sessionID, "qwen", resultSeq),
			SessionID:  b.sessionID,
			TurnID:     turnID,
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
		if call != nil && callKey != "" {
			removePending(&b.pendingOrder, callKey)
		}
	}
}

func removePending(order *[]string, key string) {
	for i, k := range *order {
		if k == key {
			*order = append((*order)[:i], (*order)[i+1:]...)
			return
		}
	}
}

func qwenResultText(response any, responseMap map[string]any, errorVal any, errorStr string, meta map[string]any) string {
	var out string
	if s, ok := response.(string); ok {
		out = s
	}
	if responseMap != nil {
		for _, key := range []string{"output", "stdout", "stderr", "error", "message", "result", "contents"} {
			if s := scalarString(responseMap[key]); s != "" {
				out += "\n" + s
			}
		}
	}
	if s, ok := errorVal.(string); ok {
		out += "\n" + s
	}
	if errorStr != "" {
		out += "\n" + errorStr
	}
	if meta != nil {
		for _, key := range []string{"resultDisplay", "error"} {
			if s := scalarString(meta[key]); s != "" {
				out += "\n" + s
			}
		}
	}
	if len(out) > maxExitCodeText {
		out = out[:maxExitCodeText]
	}
	return out
}

func qwenResultExit(meta, responseMap map[string]any, output string, isShell bool, status string) *int {
	for _, m := range []map[string]any{meta, responseMap} {
		if m == nil {
			continue
		}
		for _, key := range []string{"exitCode", "exit_code", "exitCodeV2", "returnCode", "returncode"} {
			if n, ok := intFromAny(m[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				v := int(n)
				return &v
			}
		}
	}
	switch status {
	case "cancelled", "canceled", "timeout", "timed_out", "timedout", "interrupted", "background":
		return nil
	case "error", "failed", "failure", "error_type", "denied", "rejected", "rejected_by_user":
		if isShell {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
		}
		v := 1
		return &v
	default:
		if isShell {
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
	}
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := qwenExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatch)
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

func qwenClassifyName(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp_") || l == "mcp" {
		return raw
	}
	switch {
	case strings.Contains(l, "shell") || strings.Contains(l, "bash") ||
		strings.Contains(l, "command") || strings.Contains(l, "terminal") || l == "exec":
		return "Bash"
	case l == "web_fetch" || l == "web_search" || l == "fetch" || l == "fetch_url" || l == "google_web_search":
		if strings.Contains(l, "search") {
			return "WebSearch"
		}
		return "FetchURL"
	case strings.Contains(l, "read") || strings.Contains(l, "view"):
		if strings.Contains(l, "many") || strings.Contains(l, "file") {
			return "Read"
		}
		return "Read"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch"):
		return "Edit"
	case strings.Contains(l, "write") || strings.Contains(l, "create") || strings.Contains(l, "delete"):
		return "Write"
	case strings.Contains(l, "grep") || strings.Contains(l, "glob") ||
		strings.Contains(l, "search") || strings.Contains(l, "find") || strings.Contains(l, "list"):
		return "Search"
	case strings.Contains(l, "task") || strings.Contains(l, "agent") || strings.Contains(l, "subagent"):
		return "Agent"
	}
	return raw
}

func qwenToolInput(rawName string, args any) string {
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
	case strings.Contains(l, "shell") || strings.Contains(l, "bash") ||
		strings.Contains(l, "command") || strings.Contains(l, "terminal") || l == "exec":
		return get("command", "cmd", "script")
	case l == "web_fetch" || l == "web_search" || l == "fetch" || l == "fetch_url" || l == "google_web_search":
		return get("url", "uri", "query", "search_term")
	case strings.Contains(l, "grep") || strings.Contains(l, "glob") ||
		strings.Contains(l, "search") || strings.Contains(l, "find") || strings.Contains(l, "list"):
		return get("pattern", "query", "glob", "filePattern", "path", "dir_path", "directory")
	case strings.Contains(l, "edit") || strings.Contains(l, "write") ||
		strings.Contains(l, "replace") || strings.Contains(l, "patch") ||
		strings.Contains(l, "delete") || strings.Contains(l, "read") ||
		strings.Contains(l, "view") || strings.Contains(l, "create"):
		return get("path", "file_path", "absolute_path", "filePath", "target_file", "targetFile")
	case strings.Contains(l, "task") || strings.Contains(l, "agent") || strings.Contains(l, "subagent"):
		return get("description", "name", "agent_type", "subagent_type", "mode")
	}
	for _, key := range []string{
		"command", "cmd", "cwd", "workdir", "path", "file_path", "absolute_path",
		"filePath", "target_file", "url", "uri", "query", "pattern", "filePattern",
		"glob", "name", "description", "mode", "server", "tool", "tool_name",
		"language", "directory", "dir_path", "search_term",
	} {
		if s := scalarString(m[key]); s != "" {
			return s
		}
	}
	return ""
}

func finalizeBuilder(b *qwenBuilder) *contract.Session {
	if b == nil || !b.sawRecord {
		return nil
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
	if len(b.turns) == 0 {
		turn := contract.Turn{TurnID: "session_rollup", TS: ended}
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
	return &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.externalID, 200),
		Attribution:       b.attribution,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.gitBranch, 250),
		ParentSessionID:   b.parentID,
		SubAgentID:        b.subAgentID,
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func providerAndSlug(model string) (provider, slugName string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "qwen", ""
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
		return "qwen", model
	}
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

func msToRFC3339(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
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
