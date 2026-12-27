// Package geminicli reads Gemini CLI chat recording sessions under
// ${GEMINI_CLI_HOME:-~/.gemini}/tmp/<project>/chats (and the sandbox runtime
// root ~/.cache/.gemini/tmp): JSONL session-*.jsonl files (including nested
// subagent transcripts), compressed .jsonl.zst/.jsonl.zstd variants, and
// legacy monolithic .json docs.
//
// JSONL recording semantics that matter for correctness:
//   - Header metadata records carry sessionId/projectHash/startTime/lastUpdated/
//     kind/subagentMetadata (legacy lines may use type:"session_metadata").
//   - Message records are re-emitted in full as they update (same id, latest
//     line wins, first position preserved); $rewindTo removes a message and all
//     later ones, $patch updates content/tool results/order/removals, and
//     $set updates metadata/messages. Legacy message_update lines backfill
//     token counts by id.
//   - Token summary input (promptTokenCount) includes cached content; tool-use
//     prompt tokens fold into input and thoughts fold into output (Google
//     bills thoughts as output), so fresh input is input + tool - cached.
//   - Gemini messages may carry toolCalls metadata alongside functionCall
//     content parts; they are merged/deduped by id, paired with functionResponse
//     user parts and/or toolCalls.result/status/timestamp.
//
// Prompt-secret scanning is limited to genuine human user text in root
// sessions: visible text parts on user messages without functionResponse
// carriers, excluding thought parts, displayContent, /? or <session_context>/
// <hook_context> harness messages, assistant content/thoughts, tool arguments
// and outputs, subagent prompts, and raw JSONL/JSON payloads. Tool calls become
// classified actions with native call IDs and safe scalar inputs only
// (commands, paths, patterns, URLs/queries, questions, skill names, safe MCP
// scalars; never prompts, file contents, edit hunks/patches, or outputs),
// paired with result actions preserving structured exit codes, status errors,
// shell exit-code text fallback, explicit/derived durations, and no invented
// exits for cancelled/timeout/background acknowledgements. Subagent sessions
// carry ParentSessionId/SubAgentId lineage (child actions carry SubAgentId).
// Sessions without usage turns emit a zero-token session_rollup.
// Symlinked/non-regular roots/dirs/files are refused; malformed JSONL/JSON/
// records and parse-limit failures emit content-free diagnostics.
package geminicli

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

const slug = "gemini-cli"

const (
	maxFiles           = 2000
	maxSessions        = 2000
	maxMessages        = 20_000
	maxTurns           = 2000
	maxActions         = 5000
	maxCallsPerMessage = 100
	maxRecords         = 100_000
	maxWalkDepth       = 4
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Process exited with code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("gemini-cli.chats") {
		if realDir(root) {
			return true
		}
	}
	return false
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

type discoveredFile struct {
	path     string
	mtimeMS  int64
	parentID string
	isJSONL  bool
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seenExternal := map[string]bool{}
	filesSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}

	for _, root := range paths.ResolveAll("gemini-cli.chats") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Gemini CLI chats root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-gemini-artifact", 1, "symlinked or non-regular Gemini CLI chats root refused")
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Gemini CLI tmp directory could not be read")
			continue
		}
		sort.Slice(projects, func(i, j int) bool { return projects[i].Name() < projects[j].Name() })
		for _, proj := range projects {
			name := proj.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			projPath := filepath.Join(root, name)
			projInfo, err := os.Lstat(projPath)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Gemini CLI project entry could not be inspected")
				continue
			}
			if projInfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-gemini-artifact", 1, "symlinked Gemini CLI project entry refused")
				continue
			}
			if !projInfo.IsDir() {
				continue
			}
			chats := filepath.Join(projPath, "chats")
			chatsInfo, err := os.Lstat(chats)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				diag.AddCount("unreadable-file", 1, "Gemini CLI chats directory could not be inspected")
				continue
			}
			if chatsInfo.Mode()&os.ModeSymlink != 0 || !chatsInfo.IsDir() {
				diag.AddCount("unsafe-gemini-artifact", 1, "symlinked or non-regular Gemini CLI chats directory refused")
				continue
			}
			var files []discoveredFile
			walkChats(chats, "", 0, diag, &files, &filesSeen, reportLimit)
			sort.Slice(files, func(i, j int) bool {
				if files[i].isJSONL != files[j].isJSONL {
					return files[i].isJSONL
				}
				return files[i].path < files[j].path
			})
			for _, f := range files {
				if len(out) >= maxSessions {
					reportLimit("additional Gemini CLI sessions skipped")
					return out, nil
				}
				if f.mtimeMS < opts.SinceMillis {
					continue
				}
				sess := parseFileWithParent(f.path, f.parentID, opts.Attribution, diag)
				if sess == nil {
					continue
				}
				key := strings.ToLower(sess.ExternalSessionID)
				if key != "" && seenExternal[key] {
					continue
				}
				if key != "" {
					seenExternal[key] = true
				}
				if beforeSince(sess, opts.SinceMillis) {
					continue
				}
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

func walkChats(dir, parentID string, depth int, diag *sources.Diagnostics, out *[]discoveredFile, filesSeen *int, reportLimit func(string)) {
	if depth > maxWalkDepth {
		reportLimit("additional Gemini CLI chat directories skipped")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Gemini CLI chats directory could not be read")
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
			diag.AddCount("unreadable-file", 1, "Gemini CLI chat artifact could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-gemini-artifact", 1, "symlinked Gemini CLI chat artifact refused")
			continue
		}
		if info.IsDir() {
			nextParent := parentID
			if depth == 0 {
				nextParent = name
			}
			walkChats(full, nextParent, depth+1, diag, out, filesSeen, reportLimit)
			continue
		}
		if !info.Mode().IsRegular() {
			if isGeminiChatFile(name) {
				diag.AddCount("unsafe-gemini-artifact", 1, "symlinked or non-regular Gemini CLI transcript refused")
			}
			continue
		}
		if !isGeminiChatFile(name) {
			continue
		}
		if *filesSeen >= maxFiles {
			reportLimit("additional Gemini CLI transcript files skipped")
			return
		}
		*filesSeen = *filesSeen + 1
		*out = append(*out, discoveredFile{
			path: full, mtimeMS: info.ModTime().UnixMilli(), parentID: parentID,
			isJSONL: isGeminiJSONLFile(name),
		})
	}
}

func isGeminiJSONLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func isGeminiJSONFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") ||
		strings.HasSuffix(lower, ".json.zst") ||
		strings.HasSuffix(lower, ".json.zstd")
}

func isGeminiChatFile(name string) bool {
	return isGeminiJSONLFile(name) || isGeminiJSONFile(name)
}

func transcriptBaseName(fp string) string {
	name := filepath.Base(fp)
	lower := strings.ToLower(name)
	for _, suffix := range []string{
		".jsonl.zstd", ".jsonl.zst", ".jsonl",
		".json.zstd", ".json.zst", ".json",
	} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

// ── session record accumulator ──────────────────────────────────────

type headerMeta struct {
	sessionID   string
	projectHash string
	startTime   string
	lastUpdated string
	kind        string
	subagent    map[string]any
	present     bool
}

type sessionAccumulator struct {
	diag          *sources.Diagnostics
	order         []string
	messages      map[string]map[string]any
	tokenUpdates  map[string]map[string]any
	header        headerMeta
	recordCount   int
	limitReported bool
}

func newAccumulator(diag *sources.Diagnostics) *sessionAccumulator {
	return &sessionAccumulator{
		diag:         diag,
		messages:     map[string]map[string]any{},
		tokenUpdates: map[string]map[string]any{},
	}
}

func (a *sessionAccumulator) reportLimit(msg string) {
	if a.limitReported {
		return
	}
	a.limitReported = true
	a.diag.AddCount("parse-limit-reached", 1, msg)
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	return parseFileWithParent(fp, "", attr, diag)
}

func parseFileWithParent(fp, parentID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	acc := newAccumulator(diag)
	if isGeminiJSONFile(fp) {
		data, err := sources.ReadFileBounded(fp, 16*1024*1024)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Gemini CLI session file unreadable or oversized")
			return nil
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
			diag.AddCount("malformed-session-json", 1, "Gemini CLI session JSON skipped")
			return nil
		}
		acc.updateHeader(doc)
		if rawMessages, ok := doc["messages"].([]any); ok {
			for _, raw := range rawMessages {
				m, ok := raw.(map[string]any)
				if !ok || m == nil {
					diag.AddCount("malformed-gemini-record", 1, "Gemini CLI message record skipped")
					continue
				}
				acc.applyRecord(m)
			}
		}
	} else {
		_ = sources.EachLineWithDiagnostics(fp, diag, acc.processLine)
	}
	return acc.finalize(fp, parentID, attr)
}

func (a *sessionAccumulator) processLine(m map[string]any) bool {
	if m == nil {
		a.diag.AddCount("malformed-gemini-record", 1, "Gemini CLI record is not a JSON object")
		return true
	}
	a.recordCount++
	if a.recordCount > maxRecords {
		a.reportLimit("additional Gemini CLI records skipped")
		return false
	}
	a.applyRecord(m)
	return true
}

func (a *sessionAccumulator) applyRecord(m map[string]any) {
	if v, ok := m["$rewindTo"]; ok {
		if id, ok := v.(string); ok {
			a.rewind(strings.TrimSpace(id))
		}
		return
	}
	if patch, ok := m["$patch"].(map[string]any); ok {
		a.applyPatch(patch)
		return
	}
	if set, ok := m["$set"].(map[string]any); ok {
		a.applySet(set)
		return
	}
	typ := strings.ToLower(strings.TrimSpace(strField(m, "type")))
	if typ == "session_metadata" {
		a.updateHeader(m)
		return
	}
	if typ == "message_update" {
		if id := strings.TrimSpace(strField(m, "id")); id != "" {
			if tok, ok := m["tokens"].(map[string]any); ok {
				a.tokenUpdates[id] = tok
			} else if v, exists := m["tokens"]; exists && v != nil {
				a.diag.AddCount("malformed-gemini-record", 1, "Gemini CLI token update skipped")
			}
		}
		return
	}
	if id := strings.TrimSpace(strField(m, "id")); id != "" {
		a.addMessage(id, m)
		return
	}
	if hasAnyKey(m, "sessionId", "projectHash", "startTime", "lastUpdated", "kind", "subagentMetadata", "summary", "directories", "memoryScratchpad") {
		a.updateHeader(m)
		return
	}
	if typ != "" {
		a.diag.AddCount("malformed-gemini-record", 1, "Gemini CLI record without message id skipped")
	}
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func (a *sessionAccumulator) addMessage(id string, m map[string]any) {
	if _, exists := a.messages[id]; !exists {
		a.order = append(a.order, id)
	}
	a.messages[id] = m
}

func (a *sessionAccumulator) updateHeader(m map[string]any) {
	if m == nil {
		return
	}
	if v := strings.TrimSpace(strField(m, "sessionId")); v != "" {
		a.header.sessionID = v
		a.header.present = true
	}
	if v := strings.TrimSpace(strField(m, "projectHash")); v != "" {
		a.header.projectHash = v
		a.header.present = true
	}
	if v := strings.TrimSpace(strField(m, "startTime")); v != "" {
		a.header.startTime = v
		a.header.present = true
	}
	if v := strings.TrimSpace(strField(m, "lastUpdated")); v != "" {
		a.header.lastUpdated = v
		a.header.present = true
	}
	if v := strings.TrimSpace(strField(m, "kind")); v != "" {
		a.header.kind = v
		a.header.present = true
	}
	if sub, ok := m["subagentMetadata"].(map[string]any); ok && sub != nil {
		if a.header.subagent == nil {
			a.header.subagent = map[string]any{}
		}
		for k, v := range sub {
			a.header.subagent[k] = v
		}
		a.header.present = true
	}
}

func (a *sessionAccumulator) applySet(set map[string]any) {
	if set == nil {
		return
	}
	if rawMessages, ok := set["messages"].([]any); ok {
		a.order = nil
		a.messages = map[string]map[string]any{}
		a.tokenUpdates = map[string]map[string]any{} // legacy backfill belongs to replaced history
		for _, raw := range rawMessages {
			m, ok := raw.(map[string]any)
			if !ok || m == nil {
				a.diag.AddCount("malformed-gemini-record", 1, "Gemini CLI message record skipped")
				continue
			}
			if id := strings.TrimSpace(strField(m, "id")); id != "" {
				a.addMessage(id, m)
			} else {
				a.diag.AddCount("malformed-gemini-record", 1, "Gemini CLI message without id skipped")
			}
		}
	}
	a.updateHeader(set)
}

func (a *sessionAccumulator) rewind(id string) {
	if id == "" {
		a.order = nil
		a.messages = map[string]map[string]any{}
		a.tokenUpdates = map[string]map[string]any{}
		return
	}
	idx := -1
	for i, mid := range a.order {
		if mid == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		a.order = nil
		a.messages = map[string]map[string]any{}
		a.tokenUpdates = map[string]map[string]any{}
		return
	}
	for _, removed := range a.order[idx:] {
		delete(a.messages, removed)
		delete(a.tokenUpdates, removed)
	}
	a.order = a.order[:idx]
}

func (a *sessionAccumulator) applyPatch(patch map[string]any) {
	if patch == nil {
		return
	}
	a.applySinglePatch(patch)
	if updates, ok := patch["updates"].([]any); ok {
		for _, raw := range updates {
			if p, ok := raw.(map[string]any); ok {
				a.applySinglePatch(p)
			}
		}
	}
	if removeIDs, ok := patch["removeIds"].([]any); ok {
		for _, raw := range removeIDs {
			if id, ok := raw.(string); ok {
				id = strings.TrimSpace(id)
				if id == "" {
					continue
				}
				delete(a.messages, id)
				delete(a.tokenUpdates, id)
				for i, mid := range a.order {
					if mid == id {
						a.order = append(a.order[:i], a.order[i+1:]...)
						break
					}
				}
			}
		}
	}
	if orderIDs, ok := patch["orderIds"].([]any); ok {
		var ordered []string
		seen := map[string]bool{}
		for _, raw := range orderIDs {
			if id, ok := raw.(string); ok {
				id = strings.TrimSpace(id)
				if id != "" && a.messages[id] != nil && !seen[id] {
					seen[id] = true
					ordered = append(ordered, id)
				}
			}
		}
		var prefix []string
		for _, id := range a.order {
			if !seen[id] {
				prefix = append(prefix, id)
			}
		}
		a.order = append(prefix, ordered...)
	}
}

func (a *sessionAccumulator) applySinglePatch(p map[string]any) {
	id := strings.TrimSpace(strField(p, "id"))
	if id == "" {
		return
	}
	msg := a.messages[id]
	if msg == nil {
		return
	}
	if content, exists := p["content"]; exists {
		msg["content"] = content
	}
	if rawTCs, ok := p["toolCalls"].([]any); ok {
		existing, _ := msg["toolCalls"].([]any)
		for _, raw := range rawTCs {
			patchTC, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			pid := strings.TrimSpace(strField(patchTC, "id"))
			if pid == "" {
				continue
			}
			for _, rawExisting := range existing {
				tc, ok := rawExisting.(map[string]any)
				if !ok {
					continue
				}
				if strings.TrimSpace(strField(tc, "id")) == pid {
					for _, key := range []string{"result", "status", "timestamp", "agentId", "resultDisplay"} {
						if v, exists := patchTC[key]; exists {
							tc[key] = v
						}
					}
					break
				}
			}
		}
	}
}

// ── typed finalization ──────────────────────────────────────────────

type gemTokens struct {
	input    int64
	output   int64
	cached   int64
	thoughts int64
	tool     int64
}

type gemToolCall struct {
	id            string
	name          string
	args          any
	result        any
	hasResult     bool
	resultDisplay any
	status        string
	timestamp     string
	agentID       string
}

type gemMessage struct {
	id         string
	typ        string
	timestamp  string
	ts         time.Time
	hasTS      bool
	content    any
	toolCalls  []gemToolCall
	tokens     *gemTokens
	hasTokens  bool
	model      string
	displayIgn any
}

type gemContentCall struct {
	id   string
	name string
	args any
}

type gemResponse struct {
	id       string
	name     string
	response any
	msgIndex int
	ts       time.Time
	hasTS    bool
}

type gemCall struct {
	rawID       string
	id          string
	name        string
	args        any
	status      string
	result      any
	hasResult   bool
	display     any
	agentID     string
	msgIndex    int
	callIndex   int
	turnID      string
	callTime    time.Time
	hasCallTS   bool
	resultTS    time.Time
	hasResultTS bool
}

type gemDraft struct {
	tsMS  int64
	order int
	idx   int
	event contract.ActionEvent
}

func parseGemTokens(v any) (*gemTokens, bool) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, false
	}
	read := func(keys ...string) int64 {
		for _, key := range keys {
			if n, ok := signedInt(m[key]); ok && n > 0 {
				return n
			}
		}
		return 0
	}
	return &gemTokens{
		input:    read("input"),
		output:   read("output"),
		cached:   read("cached"),
		thoughts: read("thoughts"),
		tool:     read("tool"),
	}, true
}

func (a *sessionAccumulator) finalize(fp, parentID string, attr contract.Attribution) *contract.Session {
	diag := a.diag
	if !a.header.present && len(a.order) == 0 {
		return nil
	}
	fileMS := sources.FileMTimeMS(fp)
	fallbackTime := time.Now().UTC()
	if fileMS > 0 {
		fallbackTime = time.UnixMilli(fileMS).UTC()
	}
	externalID := strings.TrimSpace(a.header.sessionID)
	if externalID == "" {
		externalID = strings.TrimSpace(transcriptBaseName(fp))
	}
	if externalID == "" {
		return nil
	}
	subagentMeta := a.header.subagent
	isSubagent := strings.EqualFold(strings.TrimSpace(a.header.kind), "subagent") ||
		len(subagentMeta) > 0 || strings.TrimSpace(parentID) != ""
	lineageParent := firstNonEmpty(strField(subagentMeta, "parentSessionId"), strings.TrimSpace(parentID))
	subAgentID := firstNonEmpty(strField(subagentMeta, "agentName"), externalID)
	isRoot := !isSubagent

	headerStart, hasHeaderStart := parseTimeValue(a.header.startTime)
	headerEnd, hasHeaderEnd := parseTimeValue(a.header.lastUpdated)

	msgIDs := a.order
	if len(msgIDs) > maxMessages {
		a.reportLimit("additional Gemini CLI messages skipped")
		msgIDs = msgIDs[:maxMessages]
	}
	msgIndexByID := map[string]int{}
	for i, id := range msgIDs {
		msgIndexByID[id] = i
	}

	var messages []gemMessage
	for _, id := range msgIDs {
		raw := a.messages[id]
		if raw == nil {
			continue
		}
		msg, ok := parseGemMessage(id, raw, a.tokenUpdates, diag, msgIndexByID[id])
		if !ok {
			continue
		}
		messages = append(messages, msg)
	}

	scanner := sources.NewPromptScanner()
	var responses []gemResponse
	var calls []gemCall
	seenCallIDs := map[string]bool{}
	var turns []contract.Turn
	var lastProvider, lastModel string
	var minMsgMS, maxMsgMS int64
	haveMsgMS := false
	turnLimitReported := false
	totalCalls := 0

	for idx := range messages {
		msg := &messages[idx]
		if msg.hasTS {
			ms := msg.ts.UnixMilli()
			if !haveMsgMS || ms < minMsgMS {
				minMsgMS = ms
			}
			if !haveMsgMS || ms > maxMsgMS {
				maxMsgMS = ms
			}
			haveMsgMS = true
		}
		switch msg.typ {
		case "user":
			if isRoot {
				if !userContentHasFunctionResponse(msg.content) {
					text := extractUserText(msg.content)
					if !ignoredGeminiUserText(text) {
						scanner.ScanText(text)
					}
				}
			}
			for _, resp := range extractFunctionResponses(msg.content, idx, msg.ts, msg.hasTS) {
				responses = append(responses, resp)
			}
		case "gemini":
			if model := strings.TrimSpace(msg.model); model != "" {
				lastModel = model
				lastProvider = providerForModel(model, "")
			}
			turnID := redact.Cap(msg.id, 200)
			if turnID == "" {
				turnID = "g:" + strconv.Itoa(len(turns))
			}
			msgCalls := extractMessageCalls(msg, idx, turnID, diag)
			for _, c := range msgCalls {
				key := strings.ToLower(c.id)
				if key != "" && seenCallIDs[key] {
					continue
				}
				if key != "" {
					seenCallIDs[key] = true
				}
				calls = append(calls, c)
			}
			if len(msgCalls) > 0 {
				totalCalls += len(msgCalls)
			}
			if msg.hasTokens && msg.tokens != nil {
				if len(turns) >= maxTurns {
					if !turnLimitReported {
						turnLimitReported = true
						diag.AddCount("parse-limit-reached", 1, "additional Gemini CLI usage turns skipped")
					}
				} else {
					tok := msg.tokens
					rawInput := nonNeg(tok.input) + nonNeg(tok.tool)
					cached := nonNeg(tok.cached)
					if cached > rawInput {
						cached = rawInput
					}
					fresh := rawInput - cached
					out := nonNeg(tok.output) + nonNeg(tok.thoughts)
					provider := providerForModel(msg.model, lastProvider)
					if provider != "" {
						lastProvider = provider
					}
					ts := fallbackTime
					if msg.hasTS {
						ts = msg.ts
					} else if hasHeaderStart && !headerStart.IsZero() {
						ts = headerStart
					}
					if lastModel == "" {
						lastModel = strings.TrimSpace(msg.model)
					}
					tc := len(msgCalls)
					turns = append(turns, contract.Turn{
						TurnID:           turnID,
						TS:               formatTS(ts),
						ModelProvider:    redact.Cap(redact.Text(providerOrDefault(provider)), 200),
						ModelSlug:        redact.Cap(redact.Text(msg.model), 200),
						InputTokens:      fresh,
						OutputTokens:     out,
						CacheReadTokens:  cached,
						CacheWriteTokens: 0,
						ToolCallCount:    &tc,
					})
				}
			}
		}
	}

	// Resolve session bounds from header/message timestamps with file mtime
	// fallback.
	var startTime, endTime time.Time
	if haveMsgMS {
		startTime = time.UnixMilli(minMsgMS).UTC()
		endTime = time.UnixMilli(maxMsgMS).UTC()
	}
	if hasHeaderStart && !headerStart.IsZero() && (startTime.IsZero() || headerStart.Before(startTime)) {
		startTime = headerStart
	}
	if hasHeaderEnd && !headerEnd.IsZero() && (endTime.IsZero() || headerEnd.After(endTime)) {
		endTime = headerEnd
	}
	if startTime.IsZero() {
		startTime = fallbackTime
	}
	if endTime.IsZero() {
		endTime = startTime
	}
	if endTime.Before(startTime) {
		endTime = startTime
	}
	startedAt, endedAt := formatTS(startTime), formatTS(endTime)
	if startedAt == "" {
		startedAt = formatTS(fallbackTime)
	}
	if endedAt == "" {
		endedAt = startedAt
	}

	// Pair calls with functionResponse parts and emit action drafts.
	usedResponse := make([]bool, len(responses))
	var drafts []gemDraft
	seqIdx := 0
	for i := range calls {
		call := &calls[i]
		respIdx := matchResponse(call, responses, usedResponse)
		var resp *gemResponse
		if respIdx >= 0 {
			usedResponse[respIdx] = true
			resp = &responses[respIdx]
		}
		callTime := call.callTime
		hasCallTS := call.hasCallTS
		if !hasCallTS || callTime.IsZero() {
			callTime = startTime
			if call.hasCallTS && !call.callTime.IsZero() {
				callTime = call.callTime
			}
		}
		status := strings.ToLower(strings.TrimSpace(call.status))
		hasResult := call.hasResult || resp != nil
		terminal := hasResult || isTerminalGeminiStatus(status)
		if !terminal {
			// call-only action for pending/running/completed-without-result events
			if status == "" {
				// Content-only functionCall with no result metadata yet.
			} else {
				terminal = false
			}
		}
		input := geminiToolInput(call.name, call.args)
		kind, class, redactedInput, signals := sources.Classify(geminiToolName(call.name), input)
		callAction := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   "",
			TurnID:      call.turnID,
			Seq:         0,
			TS:          formatTS(callTime),
			ToolName:    redact.Cap(call.name, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(call.id, 200),
			SubAgentID:  childSubAgentID(isSubagent, subAgentID),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(fp, 1024)},
		}
		if kind == "fetch" {
			callAction.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			callAction.TargetPath = sources.TargetPath(redactedInput)
		}
		callTSMS := callTime.UnixMilli()
		drafts = append(drafts, gemDraft{tsMS: callTSMS, order: 0, idx: seqIdx, event: callAction})
		seqIdx++
		if !terminal {
			continue
		}
		resultTime := callTime
		if call.hasResultTS && !call.resultTS.IsZero() {
			resultTime = call.resultTS
		} else if resp != nil && resp.hasTS && !resp.ts.IsZero() {
			resultTime = resp.ts
		} else if hasResult {
			resultTime = callTime
		}
		var resultObj any
		if call.hasResult {
			resultObj = call.result
		} else if resp != nil {
			resultObj = resp.response
		}
		text, explicitExit, explicitDuration, resultError := geminiResultPayload(resultObj, call.display)
		isError := resultError || geminiStatusIsError(status)
		exit := geminiResultExit(kind, status, explicitExit, text, isError)
		var duration *int64
		if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
			v := *explicitDuration
			duration = &v
		} else if resultTime.After(callTime) {
			if ms := resultTime.Sub(callTime).Milliseconds(); ms > 0 && ms <= maxDurationMS {
				duration = &ms
			}
		}
		eventType := "tool.result"
		if kind == "bash" {
			eventType = "command.result"
		}
		resAction := contract.ActionEvent{
			EventID:    "pending",
			SessionID:  "",
			TurnID:     call.turnID,
			Seq:        0,
			TS:         formatTS(resultTime),
			ToolName:   redact.Cap(call.name, 200),
			Kind:       kind,
			ToolClass:  class,
			EventType:  eventType,
			ToolCallID: redact.Cap(call.id, 200),
			SubAgentID: childSubAgentID(isSubagent, subAgentID),
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(fp, 1024)},
		}
		if exit != nil {
			v := *exit
			resAction.ExitCode = &v
		}
		if duration != nil {
			v := *duration
			resAction.DurationMS = &v
		}
		drafts = append(drafts, gemDraft{tsMS: resultTime.UnixMilli(), order: 1, idx: seqIdx, event: resAction})
		seqIdx++
	}

	sessionID := sources.SessionID(slug, externalID)
	sort.SliceStable(drafts, func(i, j int) bool {
		if drafts[i].tsMS != drafts[j].tsMS {
			return drafts[i].tsMS < drafts[j].tsMS
		}
		if drafts[i].order != drafts[j].order {
			return drafts[i].order < drafts[j].order
		}
		return drafts[i].idx < drafts[j].idx
	})
	actions := make([]contract.ActionEvent, 0, len(drafts))
	actionLimitReported := false
	for i, d := range drafts {
		if i >= maxActions {
			if !actionLimitReported {
				actionLimitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional Gemini CLI actions skipped")
			}
			break
		}
		a := d.event
		a.SessionID = sessionID
		a.Seq = i
		a.EventID = sources.EventID(sessionID, "messages", i)
		actions = append(actions, a)
	}

	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(providerOrDefault(firstNonEmpty(lastProvider, providerForModel(strField(subagentMeta, "model"), "")))), 200),
			ModelSlug:     redact.Cap(redact.Text(firstNonEmpty(lastModel, strField(subagentMeta, "model"))), 200),
		}
		if totalCalls > 0 {
			tc := totalCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}

	secrets := scanner.Hits()
	if !isRoot {
		secrets = nil
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     secrets,
	}
	if isSubagent && lineageParent != "" && lineageParent != externalID {
		sess.ParentSessionID = sources.SessionID(slug, lineageParent)
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	} else if isSubagent {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func parseGemMessage(id string, m map[string]any, tokenUpdates map[string]map[string]any, diag *sources.Diagnostics, index int) (gemMessage, bool) {
	typ := strings.ToLower(strings.TrimSpace(strField(m, "type")))
	switch typ {
	case "user", "gemini", "info", "error", "warning":
	case "":
		diag.AddCount("malformed-gemini-record", 1, "Gemini CLI message type missing")
		return gemMessage{}, false
	default:
		// Unknown future message types are ignored without aborting the session.
		return gemMessage{}, false
	}
	msg := gemMessage{
		id: id, typ: typ, timestamp: strings.TrimSpace(strField(m, "timestamp")),
		content: m["content"], displayIgn: m["displayContent"],
		model: strings.TrimSpace(strField(m, "model")),
	}
	if rawTS := strings.TrimSpace(strField(m, "timestamp")); rawTS != "" {
		if tm, ok := parseTimeValue(rawTS); ok && !tm.IsZero() {
			msg.ts = tm
			msg.hasTS = true
		}
	}
	rawTokens, hasRawTokens := m["tokens"]
	var tokens any
	if upd, ok := tokenUpdates[id]; ok && upd != nil {
		tokens = upd
	} else if hasRawTokens && rawTokens != nil {
		tokens = rawTokens
	}
	if tokens != nil {
		if parsed, ok := parseGemTokens(tokens); ok {
			msg.tokens = parsed
			msg.hasTokens = true
		} else if _, isMap := tokens.(map[string]any); !isMap {
			diag.AddCount("malformed-gemini-record", 1, "Gemini CLI token summary skipped")
		}
	}
	if rawTCs, exists := m["toolCalls"]; exists && rawTCs != nil {
		if arr, ok := rawTCs.([]any); ok {
			for _, raw := range arr {
				tcMap, ok := raw.(map[string]any)
				if !ok || tcMap == nil {
					diag.AddCount("malformed-gemini-record", 1, "Gemini CLI tool call record skipped")
					continue
				}
				name := strings.TrimSpace(strField(tcMap, "name"))
				if name == "" {
					diag.AddCount("malformed-gemini-record", 1, "Gemini CLI tool call without name skipped")
					continue
				}
				tc := gemToolCall{
					id: strings.TrimSpace(strField(tcMap, "id")), name: name,
					args: tcMap["args"], result: tcMap["result"],
					resultDisplay: tcMap["resultDisplay"],
					status:        strings.TrimSpace(strField(tcMap, "status")),
					timestamp:     strings.TrimSpace(strField(tcMap, "timestamp")),
					agentID:       strings.TrimSpace(strField(tcMap, "agentId")),
				}
				if v, exists := tcMap["result"]; exists && v != nil {
					tc.hasResult = true
				}
				if v, exists := tcMap["resultDisplay"]; exists && v != nil {
					tc.hasResult = true
				}
				msg.toolCalls = append(msg.toolCalls, tc)
			}
		} else {
			diag.AddCount("malformed-gemini-record", 1, "Gemini CLI toolCalls field skipped")
		}
	}
	_ = index
	return msg, true
}

func extractFunctionCallParts(content any) []gemContentCall {
	var parts []map[string]any
	switch c := content.(type) {
	case []any:
		for _, raw := range c {
			if m, ok := raw.(map[string]any); ok {
				parts = append(parts, m)
			}
		}
	case map[string]any:
		parts = append(parts, c)
	}
	var out []gemContentCall
	for _, part := range parts {
		fc, ok := part["functionCall"].(map[string]any)
		if !ok || fc == nil {
			continue
		}
		name := strings.TrimSpace(strField(fc, "name"))
		if name == "" {
			continue
		}
		out = append(out, gemContentCall{
			id: strings.TrimSpace(strField(fc, "id")), name: name, args: fc["args"],
		})
		if len(out) >= maxCallsPerMessage {
			break
		}
	}
	return out
}

func extractMessageCalls(msg *gemMessage, msgIndex int, turnID string, diag *sources.Diagnostics) []gemCall {
	contentCalls := extractFunctionCallParts(msg.content)
	callTime := msg.ts
	hasCallTS := msg.hasTS
	var calls []gemCall
	for i, cc := range contentCalls {
		calls = append(calls, gemCall{
			rawID: cc.id, id: cc.id, name: cc.name, args: cc.args,
			msgIndex: msgIndex, callIndex: i, turnID: turnID,
			callTime: callTime, hasCallTS: hasCallTS,
		})
	}
	merged := make([]bool, maxCallsPerMessage+1)
	for j, tc := range msg.toolCalls {
		if len(calls) >= maxCallsPerMessage {
			diag.AddCount("parse-limit-reached", 1, "additional Gemini CLI tool calls skipped")
			break
		}
		matched := -1
		if tc.id != "" {
			for i := range calls {
				if !merged[i] && calls[i].rawID == tc.id {
					matched = i
					break
				}
			}
		}
		if matched < 0 && j < len(calls) && !merged[j] && calls[j].name == tc.name {
			matched = j
		}
		if matched < 0 {
			for i := range calls {
				if !merged[i] && calls[i].name == tc.name && (calls[i].rawID == "" || tc.id == "") {
					matched = i
					break
				}
			}
		}
		if matched < 0 && tc.id != "" {
			for i := range calls {
				if !merged[i] && calls[i].rawID == "" && calls[i].name == tc.name {
					matched = i
					break
				}
			}
		}
		if matched < 0 {
			calls = append(calls, gemCall{
				rawID: tc.id, id: tc.id, name: tc.name, args: tc.args,
				msgIndex: msgIndex, callIndex: len(calls), turnID: turnID,
				callTime: callTime, hasCallTS: hasCallTS,
			})
			matched = len(calls) - 1
		} else {
			merged[matched] = true
		}
		c := &calls[matched]
		if c.rawID == "" && tc.id != "" {
			c.rawID = tc.id
			c.id = tc.id
		}
		if tc.name != "" {
			c.name = tc.name
		}
		if tc.args != nil {
			c.args = tc.args
		}
		if tc.status != "" {
			c.status = tc.status
		}
		if tc.hasResult {
			c.result = tc.result
			c.display = tc.resultDisplay
			c.hasResult = true
		}
		if tc.agentID != "" {
			c.agentID = tc.agentID
		}
		if tc.timestamp != "" {
			if tm, ok := parseTimeValue(tc.timestamp); ok && !tm.IsZero() {
				c.resultTS = tm
				c.hasResultTS = true
			}
		}
	}
	for i := range calls {
		if calls[i].id == "" {
			prefix := msg.id
			if prefix == "" {
				prefix = "m" + strconv.Itoa(msgIndex)
			}
			calls[i].id = "gemini:call:" + prefix + ":" + strconv.Itoa(calls[i].callIndex)
		}
		if calls[i].turnID == "" {
			calls[i].turnID = redact.Cap(msg.id, 200)
		}
	}
	return calls
}

func extractFunctionResponses(content any, msgIndex int, ts time.Time, hasTS bool) []gemResponse {
	var parts []map[string]any
	switch c := content.(type) {
	case []any:
		for _, raw := range c {
			if m, ok := raw.(map[string]any); ok {
				parts = append(parts, m)
			}
		}
	case map[string]any:
		parts = append(parts, c)
	}
	var out []gemResponse
	for _, part := range parts {
		fr, ok := part["functionResponse"].(map[string]any)
		if !ok || fr == nil {
			continue
		}
		out = append(out, gemResponse{
			id: strings.TrimSpace(strField(fr, "id")), name: strings.TrimSpace(strField(fr, "name")),
			response: fr["response"], msgIndex: msgIndex, ts: ts, hasTS: hasTS,
		})
	}
	return out
}

func matchResponse(call *gemCall, responses []gemResponse, used []bool) int {
	if call.rawID != "" {
		for i, r := range responses {
			if used[i] {
				continue
			}
			if r.id != "" && r.id == call.rawID {
				return i
			}
		}
	}
	for i, r := range responses {
		if used[i] {
			continue
		}
		if r.id != "" && call.rawID != "" && r.id != call.rawID {
			continue
		}
		if call.name != "" && r.name != "" && r.name != call.name {
			continue
		}
		return i
	}
	return -1
}

func userContentHasFunctionResponse(content any) bool {
	switch c := content.(type) {
	case []any:
		for _, raw := range c {
			if m, ok := raw.(map[string]any); ok {
				if _, exists := m["functionResponse"]; exists {
					return true
				}
			}
		}
	case map[string]any:
		_, exists := c["functionResponse"]
		return exists
	}
	return false
}

func extractUserText(content any) string {
	switch c := content.(type) {
	case string:
		return c
	case []any:
		var b strings.Builder
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				writeTextPart(&b, item)
			case map[string]any:
				if _, ok := item["functionResponse"]; ok {
					continue
				}
				if _, ok := item["functionCall"]; ok {
					continue
				}
				if boolField(item, "thought") {
					continue
				}
				if s, ok := item["text"].(string); ok {
					writeTextPart(&b, s)
				}
			}
		}
		return b.String()
	case map[string]any:
		if _, ok := c["functionResponse"]; ok {
			return ""
		}
		if boolField(c, "thought") {
			return ""
		}
		if s, ok := c["text"].(string); ok {
			return s
		}
	}
	return ""
}

func writeTextPart(b *strings.Builder, text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	b.WriteString(text)
}

func ignoredGeminiUserText(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" {
		return true
	}
	return strings.HasPrefix(t, "/") ||
		strings.HasPrefix(t, "?") ||
		strings.HasPrefix(t, "<session_context>") ||
		strings.HasPrefix(t, "<hook_context>")
}

// ── safe inputs, results, exits ─────────────────────────────────────

func geminiToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	if strings.HasPrefix(lower, "mcp_") {
		return "mcp__" + trimmed
	}
	if strings.Contains(lower, "__") {
		return "mcp__" + trimmed
	}
	switch lower {
	case "run_shell_command", "shell", "bash", "execute_command", "exec", "run_command", "terminal":
		return "bash"
	case "read_file", "read_many_files", "read_text_file", "read":
		return "read"
	case "write_file", "create_file", "write":
		return "write"
	case "replace", "edit", "edit_file", "replace_content":
		return "edit"
	case "apply_patch", "patch":
		return "apply_patch"
	case "glob", "find_files", "list_directory", "list_dir", "ls", "list_files":
		return "glob"
	case "grep_search", "search_file_content", "grep", "search":
		return "grep"
	case "web_fetch", "fetch", "fetch_url":
		return "FetchURL"
	case "google_web_search", "web_search", "websearch":
		return "web_fetch"
	}
	return trimmed
}

var geminiSafeInputKeys = []string{
	"command", "cmd", "commandLine", "command_line", "script", "argv",
	"file_path", "filePath", "absolute_path", "absolutePath", "path", "paths",
	"notebook_path", "target_file", "directory", "url", "uri", "query",
	"queries", "pattern", "regex", "include", "glob", "description",
	"subagent_type", "subagentType", "question", "skill", "name", "id",
	"title", "mode", "cwd", "workdir", "operation", "offset", "limit",
	"server", "tool", "tool_name", "resource", "resource_uri", "target",
	"session_id", "shell_id", "task_id", "taskId", "artifact_id",
}

var geminiMCPInputKeys = []string{
	"query", "queries", "file_path", "filePath", "absolute_path", "path",
	"paths", "url", "uri", "pattern", "regex", "glob", "description",
	"name", "id", "target", "task_name", "session_id", "shell_id", "task_id",
	"taskId", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "tool", "tool_name", "resource", "resource_uri",
	"operation", "skill", "question",
}

func geminiToolInput(name string, rawArgs any) string {
	args := geminiArgsMap(rawArgs)
	lower := strings.ToLower(strings.TrimSpace(name))
	isMCP := strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "__")

	if lower == "apply_patch" || lower == "patch" {
		if args != nil {
			for _, key := range []string{"file_path", "filePath", "path"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patchText", "patch", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := patchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		if s, ok := rawArgs.(string); ok {
			return patchHeaderPath(s)
		}
		return ""
	}
	if args == nil {
		if lower == "run_shell_command" || lower == "shell" || lower == "bash" ||
			lower == "execute_command" || lower == "exec" || lower == "run_command" || lower == "terminal" {
			if s, ok := rawArgs.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "run_shell_command", "shell", "bash", "execute_command", "exec", "run_command", "terminal":
		return get("command", "cmd", "commandLine", "command_line", "script")
	case "read_file", "read_many_files", "read_text_file", "read",
		"write_file", "create_file", "write", "replace", "edit", "edit_file", "replace_content":
		return get("file_path", "filePath", "absolute_path", "absolutePath", "path", "paths", "notebook_path", "target_file")
	case "glob", "find_files", "list_directory", "list_dir", "ls", "list_files":
		return get("pattern", "glob", "path", "directory")
	case "grep_search", "search_file_content", "grep", "search":
		return get("pattern", "query", "regex", "path")
	case "web_fetch", "fetch", "fetch_url":
		return get("url", "uri")
	case "google_web_search", "web_search", "websearch":
		return get("query")
	case "ask_user", "ask_question":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := scalarString(q["question"]); s != "" {
						return s
					}
				}
			}
		}
		return get("question")
	case "activate_skill", "skill":
		return get("name", "skill")
	}
	if isMCP {
		for _, key := range geminiMCPInputKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	for _, key := range geminiSafeInputKeys {
		if s := scalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func geminiArgsMap(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return a
	case string:
		raw := strings.TrimSpace(a)
		if raw == "" || (!strings.HasPrefix(raw, "{") && !strings.HasPrefix(raw, "[")) {
			return nil
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return m
			}
		}
	}
	return nil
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

func geminiResultPayload(result, display any) (string, *int, *int64, bool) {
	var b strings.Builder
	var exit *int
	var duration *int64
	isError := false
	visit := func(root any) {
		var walk func(any, int)
		walk = func(v any, depth int) {
			if v == nil || depth > 6 || b.Len() >= maxResultText {
				return
			}
			switch t := v.(type) {
			case string:
				if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
					b.WriteByte('\n')
				}
				remaining := maxResultText - b.Len()
				if len(t) > remaining {
					t = t[:remaining]
				}
				b.WriteString(t)
			case []any:
				for _, raw := range t {
					walk(raw, depth+1)
				}
			case map[string]any:
				if code, ok := signedInt(t["exitCode"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
					n := int(code)
					exit = &n
				} else if code, ok := signedInt(t["exit_code"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
					n := int(code)
					exit = &n
				} else if code, ok := signedInt(t["returnCode"]); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
					n := int(code)
					exit = &n
				}
				if b, ok := t["isError"].(bool); ok && b {
					isError = true
				}
				for _, key := range []string{"error", "errorMessage", "error_message"} {
					if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
						isError = true
					}
				}
				if d := durationFromMap(t, "durationMs", "duration_ms"); d != nil {
					duration = d
				} else if d := durationFromMap(t, "duration", "durationSeconds", "duration_seconds"); d != nil {
					duration = d
				}
				// Capture error strings in the in-memory text window for
				// status/exit-code fallback; never emitted.
				for _, key := range []string{"error", "errorMessage", "error_message"} {
					if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
						walk(s, depth+1)
					}
				}
				for _, key := range []string{"output", "stdout", "stderr", "text", "content", "message", "result", "response", "llmContent", "returnDisplay", "body"} {
					if inner, exists := t[key]; exists && inner != nil {
						walk(inner, depth+1)
					}
				}
			}
		}
		walk(root, 0)
	}
	visit(result)
	if display != nil {
		visit(display)
	}
	text := b.String()
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	return text, exit, duration, isError
}

func durationFromMap(m map[string]any, secondsKeys ...string) *int64 {
	for _, key := range []string{"durationMs", "duration_ms"} {
		if v, ok := m[key]; ok && v != nil {
			if n, ok := signedInt(v); ok && n >= 0 && n <= maxDurationMS {
				v := n
				return &v
			}
		}
	}
	for _, key := range secondsKeys {
		if key == "durationMs" || key == "duration_ms" {
			continue
		}
		if v, ok := m[key]; ok && v != nil {
			switch t := v.(type) {
			case float64:
				if !math.IsNaN(t) && !math.IsInf(t, 0) && t >= 0 {
					ms := int64(math.Round(t * 1000))
					if ms >= 0 && ms <= maxDurationMS {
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
			case string:
				s := strings.TrimSpace(strings.ToLower(t))
				if strings.HasSuffix(s, "ms") {
					if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "ms")), 64); err == nil && f >= 0 {
						ms := int64(math.Round(f))
						if ms <= maxDurationMS {
							return &ms
						}
					}
				} else if strings.HasSuffix(s, "s") {
					if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "s")), 64); err == nil && f >= 0 {
						ms := int64(math.Round(f * 1000))
						if ms <= maxDurationMS {
							return &ms
						}
					}
				}
			}
		}
	}
	return nil
}

func geminiStatusIsError(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "error", "failed", "failure", "denied", "rejected":
		return true
	}
	return false
}

func isTerminalGeminiStatus(status string) bool {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		return false
	}
	switch status {
	case "scheduled", "executing", "running", "pending", "awaiting_approval", "confirmed", "queued", "in_progress":
		return false
	}
	return true
}

func geminiNoExitStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "scheduled", "executing", "running", "pending", "awaiting_approval",
		"queued", "in_progress", "cancelled", "canceled", "interrupted", "timeout",
		"timed_out", "timedout", "signal", "killed", "aborted":
		return true
	}
	return false
}

func geminiResultExit(kind, status string, explicitExit *int, text string, isError bool) *int {
	if explicitExit != nil {
		v := *explicitExit
		return &v
	}
	if code, ok := geminiLastExitCode(text); ok {
		v := code
		return &v
	}
	if geminiNoExitStatus(status) || geminiNoExitAcknowledgement(strings.ToLower(text)) {
		return nil
	}
	if isError || geminiStatusIsError(status) {
		v := 1
		return &v
	}
	if kind == "bash" {
		v := 0
		return &v
	}
	return nil
}

func geminiLastExitCode(text string) (int, bool) {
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

func geminiNoExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command running in background",
		"running in background",
		"moved to background",
		"timed out",
		"command timed out",
		"terminated by signal",
		"process terminated by signal",
		"command was interrupted",
		"interrupted",
		"canceled",
		"cancelled",
		"killed",
		"exit code: <undefined",
		"exit code is undefined",
		"exit status is undefined",
		"exit status: unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func childSubAgentID(isSubagent bool, subAgentID string) string {
	if !isSubagent {
		return ""
	}
	return redact.Cap(subAgentID, 200)
}

func providerForModel(model, fallback string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return strings.TrimSpace(fallback)
	}
	if i := strings.Index(lower, "/"); i > 0 {
		prefix := lower[:i]
		switch prefix {
		case "google", "google-vertex", "anthropic", "openai", "vertex":
			if prefix == "google-vertex" || prefix == "vertex" {
				return "google"
			}
			return prefix
		}
		lower = lower[i+1:]
	}
	switch {
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"),
		strings.HasPrefix(lower, "o3"), strings.HasPrefix(lower, "o4"):
		return "openai"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	}
	if strings.TrimSpace(fallback) != "" {
		return strings.TrimSpace(fallback)
	}
	return "google"
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "google"
	}
	return strings.TrimSpace(provider)
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if b, ok := m[key].(bool); ok {
		return b
	}
	return false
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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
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
