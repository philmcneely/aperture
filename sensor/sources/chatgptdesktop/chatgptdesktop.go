// Package chatgptdesktop reads ChatGPT desktop conversation artifacts.
//
// Current unified ChatGPT desktop builds (bundle id com.openai.codex) list
// the account's chatgpt.com conversations in the bundled Codex database
// ~/.codex/sqlite/codex-dev.db local_thread_catalog (source_kind='chatgpt').
// Those rows are sign-in catalog snapshots: they carry the conversation id
// and server update/creation times, but no local transcript (the conversation
// text stays server-side), so they become zero-token shell sessions. The
// database is read through bounded WAL-safe sqlitesafe snapshots with
// dynamic columns; titles, host/account ids, and other row metadata are
// never emitted.
//
// Legacy native app caches under ~/Library/Application Support/com.openai.chat
// (and OpenAI/Atlas, XDG config, and previous Windows package paths) hold
// per-conversation directories named conversations-*. Plaintext v1 JSON files
// may carry either a tree mapping (active branch reconstructed from
// current_node parent pointers; abandoned edited branches excluded) or a flat
// messages array. For those readable conversations, visible assistant
// messages become zero-token turns with model slug metadata (ChatGPT desktop
// persists no local token usage), and assistant tool-call messages (recipient
// python/browser/dalle/...) plus role=tool execution_output results become
// classified actions with paired call IDs and derived call-to-result
// durations. Tool code, prompts, tool output, and exit codes are never emitted
// or invented.
//
// Prompt-secret scanning is limited to visible human user text on the active
// branch (role=user, recipient all/empty, content_type text/multimodal_text,
// non-hidden): only string text parts are scanned in memory. System primers,
// hidden/synthetic user messages, image/attachment parts, titles, assistant
// text/thoughts, tool code/arguments, tool output, and raw JSON payloads are
// never prompt-scanned or emitted.
//
// Current v2/v3 conversation caches (conversations-v2-* / conversations-v3-*
// *.data) are encrypted AES-GCM blobs; they are inventory-only activity shells
// derived from the conversation UUID filename and file mtime, never decrypted
// or read. Other opaque files likewise yield presence+mtime shells. Symlinked
// or non-regular roots, directories, files, and catalog databases are
// refused; malformed JSON/messages/catalog rows, missing catalog schema, and
// parse limits emit content-free diagnostics. ChatGPT desktop remains
// forensic-only; no live hook adapter is claimed.
package chatgptdesktop

import (
	"database/sql"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "chatgpt-desktop"

const (
	maxConversationDirs  = 256
	maxConversationFiles = 2000
	maxConversationBytes = 32 * 1024 * 1024
	maxCatalogRows       = 5000
	maxSessions          = 500
	maxMessages          = 20000
	maxTurns             = 2000
	maxActions           = 5000
	maxDurationMS        = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("chatgpt-desktop.conversations") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	for _, dbPath := range paths.ResolveAll("chatgpt-desktop.catalog") {
		info, err := os.Lstat(dbPath)
		if err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	add := func(sess *contract.Session) bool {
		if sess == nil {
			return true
		}
		if beforeSince(sess, opts.SinceMillis) {
			return true
		}
		if seen[sess.SessionID] {
			return true
		}
		if len(out) >= maxSessions {
			diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop sessions skipped")
			return false
		}
		seen[sess.SessionID] = true
		out = append(out, *sess)
		return true
	}

	dirsSeen := 0
	filesSeen := 0
	for _, root := range paths.ResolveAll("chatgpt-desktop.conversations") {
		rootInfo, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "ChatGPT desktop root could not be inspected")
			continue
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
			diag.AddCount("unsafe-chatgpt-artifact", 1, "symlinked or non-regular ChatGPT desktop root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-chatgpt-store", 1, "ChatGPT desktop store directory could not be read")
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), "conversations") {
				continue
			}
			convDir := filepath.Join(root, e.Name())
			dirInfo, err := os.Lstat(convDir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "ChatGPT desktop conversation directory could not be inspected")
				continue
			}
			if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
				diag.AddCount("unsafe-chatgpt-artifact", 1, "symlinked or non-regular ChatGPT desktop conversation directory refused")
				continue
			}
			if dirsSeen >= maxConversationDirs {
				diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop conversation directories skipped")
				return out, nil
			}
			dirsSeen++

			files, err := os.ReadDir(convDir)
			if err != nil {
				diag.AddCount("unreadable-chatgpt-store", 1, "ChatGPT desktop conversation directory could not be read")
				continue
			}
			sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
			for _, f := range files {
				if strings.HasPrefix(f.Name(), ".") {
					continue
				}
				fp := filepath.Join(convDir, f.Name())
				fileInfo, err := os.Lstat(fp)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "ChatGPT desktop conversation file could not be inspected")
					continue
				}
				if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
					diag.AddCount("unsafe-chatgpt-artifact", 1, "symlinked or non-regular ChatGPT desktop conversation file refused")
					continue
				}
				mtimeMS := fileInfo.ModTime().UnixMilli()
				if mtimeMS < opts.SinceMillis {
					continue
				}
				if filesSeen >= maxConversationFiles {
					diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop conversation files skipped")
					return out, nil
				}
				filesSeen++
				if sess := parseLegacyFile(fp, fileInfo, opts, diag); sess != nil {
					if !add(sess) {
						return out, nil
					}
				}
			}
		}
	}

	for _, dbPath := range paths.ResolveAll("chatgpt-desktop.catalog") {
		sessions := scanCatalog(dbPath, opts, diag)
		for i := range sessions {
			if !add(&sessions[i]) {
				return out, nil
			}
		}
	}
	return out, nil
}

// ── legacy conversation files ───────────────────────────────────────

type pendingCall struct {
	callID   string
	toolName string
	kind     string
	class    string
	tsMS     int64
	hasTS    bool
	turnID   string
}

type legacyParser struct {
	sessionID     string
	extID         string
	path          string
	diag          *sources.Diagnostics
	prompts       *sources.PromptScanner
	turns         []contract.Turn
	actions       []contract.ActionEvent
	pending       []pendingCall
	seq           int
	toolCalls     int
	fallbackModel string
	fallbackTS    string
	turnLimit     bool
	actionLimit   bool
}

type messageEnvelope struct {
	id  string
	msg map[string]any
}

func parseLegacyFile(path string, info os.FileInfo, opts sources.ScanOpts, diag *sources.Diagnostics) *contract.Session {
	mtimeMS := info.ModTime().UnixMilli()
	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	extID := stem
	startMS, endMS := mtimeMS, mtimeMS
	fallbackModel := ""
	var messages []messageEnvelope

	if strings.EqualFold(filepath.Ext(path), ".json") {
		data, err := sources.ReadFileBounded(path, maxConversationBytes)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "ChatGPT desktop conversation unreadable or oversized")
			return shellSession(path, extID, startMS, endMS, opts.Attribution, "")
		}
		var raw any
		if err := json.Unmarshal(data, &raw); err != nil {
			diag.AddCount("malformed-chatgpt-conversation-json", 1, "ChatGPT desktop conversation JSON skipped")
			return shellSession(path, extID, startMS, endMS, opts.Attribution, "")
		}
		doc, ok := raw.(map[string]any)
		if !ok {
			diag.AddCount("malformed-chatgpt-conversation-json", 1, "ChatGPT desktop conversation shape skipped")
			return shellSession(path, extID, startMS, endMS, opts.Attribution, "")
		}
		extID = firstNonEmpty(
			valueString(doc["conversation_id"]),
			valueString(doc["id"]),
			stem,
		)
		if created, ok := parseEpochMS(doc["create_time"]); ok {
			startMS = created
		}
		if updated, ok := parseEpochMS(doc["update_time"]); ok {
			endMS = updated
		}
		fallbackModel = firstNonEmpty(
			trimString(valueString(doc["default_model_slug"])),
			trimString(valueString(doc["model"])),
		)

		if rawMapping, hasMapping := doc["mapping"]; hasMapping && rawMapping != nil {
			if mapping, ok := rawMapping.(map[string]any); ok {
				messages = extractMappingMessages(mapping, trimString(valueString(doc["current_node"])), diag)
			} else {
				diag.AddCount("malformed-chatgpt-conversation-json", 1, "ChatGPT desktop conversation mapping skipped")
			}
		}
		if len(messages) == 0 {
			if rawMessages, hasMessages := doc["messages"]; hasMessages && rawMessages != nil {
				if list, ok := rawMessages.([]any); ok {
					for idx, item := range list {
						if idx >= maxMessages {
							diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop messages skipped")
							break
						}
						m, ok := item.(map[string]any)
						if !ok {
							diag.AddCount("malformed-chatgpt-message", 1, "ChatGPT desktop message skipped")
							continue
						}
						id := firstNonEmpty(messageID(m), "msg:"+strconv.Itoa(idx))
						messages = append(messages, messageEnvelope{id: id, msg: m})
					}
				} else {
					diag.AddCount("malformed-chatgpt-conversation-json", 1, "ChatGPT desktop conversation messages skipped")
				}
			}
		}
	}

	if len(messages) == 0 {
		if endMS < startMS {
			endMS = startMS
		}
		return shellSession(path, extID, startMS, endMS, opts.Attribution, fallbackModel)
	}

	sessionID := sources.SessionID(slug, extID)
	prompts := sources.NewPromptScanner()
	fallbackTS := msToTS(endMS)
	if endMS <= 0 {
		fallbackTS = msToTS(mtimeMS)
	}
	p := &legacyParser{
		sessionID: sessionID, extID: extID, path: path, diag: diag,
		prompts: prompts, fallbackModel: fallbackModel, fallbackTS: fallbackTS,
	}
	minMsgMS, maxMsgMS := int64(0), int64(0)
	for idx, env := range messages {
		if idx >= maxMessages {
			diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop messages skipped")
			break
		}
		msg := env.msg
		msgID := firstNonEmpty(env.id, messageID(msg), "msg:"+strconv.Itoa(idx))
		tsMS, hasTS := messageTimestamp(msg)
		if hasTS {
			if minMsgMS == 0 || tsMS < minMsgMS {
				minMsgMS = tsMS
			}
			if tsMS > maxMsgMS {
				maxMsgMS = tsMS
			}
		}
		p.processMessage(msg, msgID, idx, tsMS, hasTS)
	}
	if startMS <= 0 {
		startMS = mtimeMS
	}
	if endMS <= 0 {
		endMS = mtimeMS
	}
	if minMsgMS > 0 && minMsgMS < startMS {
		startMS = minMsgMS
	}
	if maxMsgMS > endMS {
		endMS = maxMsgMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedTS := msToTS(startMS)
	endedTS := msToTS(endMS)

	turns := p.turns
	if len(turns) == 0 {
		shell := contract.Turn{TurnID: "shell", TS: endedTS}
		if fallbackModel != "" {
			provider, modelSlug := splitModel(fallbackModel)
			shell.ModelProvider = provider
			shell.ModelSlug = redact.Cap(redact.Text(modelSlug), 200)
		}
		if p.toolCalls > 0 {
			tc := p.toolCalls
			shell.ToolCallCount = &tc
		}
		turns = []contract.Turn{shell}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	actions := p.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
		Tags:              []string{"surface:desktop"},
	}
}

func extractMappingMessages(mapping map[string]any, currentNode string, diag *sources.Diagnostics) []messageEnvelope {
	type node struct {
		parent string
		msg    any
	}
	nodes := make(map[string]node, len(mapping))
	keys := make([]string, 0, len(mapping))
	for key, raw := range mapping {
		keys = append(keys, key)
		m, ok := raw.(map[string]any)
		if !ok {
			diag.AddCount("malformed-chatgpt-message", 1, "ChatGPT desktop mapping node skipped")
			continue
		}
		nodes[key] = node{
			parent: trimString(valueString(m["parent"])),
			msg:    m["message"],
		}
	}
	sort.Strings(keys)
	if len(nodes) == 0 {
		return nil
	}

	var path []string
	if currentNode != "" {
		if _, ok := nodes[currentNode]; ok {
			seen := map[string]bool{}
			cur := currentNode
			for cur != "" && !seen[cur] {
				seen[cur] = true
				n, ok := nodes[cur]
				if !ok {
					break
				}
				path = append(path, cur)
				cur = n.parent
			}
			for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
				path[i], path[j] = path[j], path[i]
			}
		}
	}
	if len(path) == 0 {
		// Without a usable current_node, inspect every node deterministically.
		path = keys
	}

	var out []messageEnvelope
	for _, id := range path {
		n, ok := nodes[id]
		if !ok || n.msg == nil {
			continue
		}
		msg, ok := n.msg.(map[string]any)
		if !ok {
			diag.AddCount("malformed-chatgpt-message", 1, "ChatGPT desktop mapping message skipped")
			continue
		}
		out = append(out, messageEnvelope{id: firstNonEmpty(messageID(msg), id), msg: msg})
		if len(out) >= maxMessages {
			diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop messages skipped")
			break
		}
	}
	return out
}

func messageID(msg map[string]any) string {
	id := trimString(valueString(msg["id"]))
	if id == "" {
		return ""
	}
	return id
}

func messageTimestamp(msg map[string]any) (int64, bool) {
	if ms, ok := parseEpochMS(msg["create_time"]); ok {
		return ms, true
	}
	if ms, ok := parseEpochMS(msg["update_time"]); ok {
		return ms, true
	}
	return 0, false
}

func (p *legacyParser) processMessage(msg map[string]any, msgID string, idx int, tsMS int64, hasTS bool) {
	role := messageRole(msg)
	if role == "" {
		return
	}
	if isHiddenMessage(msg) {
		return
	}
	contentRaw := msg["content"]
	contentType := strings.ToLower(trimString(contentTypeOf(contentRaw)))
	recipient := strings.TrimSpace(valueString(msg["recipient"]))
	metadata := mapField(msg, "metadata")
	ts := p.fallbackTS
	if hasTS {
		ts = msToTS(tsMS)
	}

	switch role {
	case "user":
		if p.userPromptEligible(msg, recipient, contentType, metadata) {
			if text := visibleText(contentRaw); strings.TrimSpace(text) != "" {
				p.prompts.ScanText(text)
			}
		}
	case "assistant":
		toolName, isToolCall := toolCallName(recipient, contentType)
		turnID := p.addAssistantTurn(msg, metadata, contentType, ts, isToolCall, idx)
		if isToolCall {
			p.addToolCall(msg, msgID, toolName, tsMS, hasTS, ts, turnID)
		}
	case "tool":
		p.addToolResult(msg, msgID, contentType, tsMS, hasTS, ts)
	default:
		// System/developer messages are never scanned or emitted as turns.
	}
}

func (p *legacyParser) userPromptEligible(msg map[string]any, recipient, contentType string, metadata map[string]any) bool {
	if recipient != "" && !strings.EqualFold(recipient, "all") {
		return false
	}
	switch contentType {
	case "", "text", "multimodal_text":
	default:
		return false
	}
	return !metadataTrue(metadata, "is_visually_hidden_from_conversation", "is_user_system_message", "is_system_message", "hidden")
}

func (p *legacyParser) addAssistantTurn(msg map[string]any, metadata map[string]any, contentType, ts string, isToolCall bool, idx int) string {
	switch contentType {
	case "thoughts", "reasoning_recap", "execution_output", "system_error",
		"user_editable_context", "model_editable_context", "tether_browsing_display",
		"tether_browsing_code", "tether_quote", "sonic_webpage":
		return ""
	}
	model := firstNonEmpty(
		trimString(valueString(metadata["model_slug"])),
		trimString(valueString(msg["model_slug"])),
		p.fallbackModel,
	)
	provider, modelSlug := splitModel(model)
	turnID := redact.Cap(p.extID+":assistant:"+strconv.Itoa(idx), 200)
	if len(p.turns) >= maxTurns {
		if !p.turnLimit {
			p.turnLimit = true
			p.diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop turns skipped")
		}
		return turnID
	}
	turn := contract.Turn{
		TurnID:        turnID,
		TS:            ts,
		ModelProvider: provider,
		ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
	}
	if isToolCall {
		tc := 1
		turn.ToolCallCount = &tc
	}
	p.turns = append(p.turns, turn)
	return turnID
}

func (p *legacyParser) addToolCall(msg map[string]any, msgID, toolName string, tsMS int64, hasTS bool, ts, turnID string) {
	toolName = normalizeToolName(toolName)
	if toolName == "" {
		toolName = "Tool"
	}
	if len(p.actions) >= maxActions {
		if !p.actionLimit {
			p.actionLimit = true
			p.diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop actions skipped")
		}
		return
	}
	callID := firstNonEmpty(msgID, "chatgpt:call:"+strconv.Itoa(p.seq))
	kind, class, _, signals := sources.Classify(toolName, "")
	call := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID, "chatgpt", p.seq),
		SessionID:   p.sessionID,
		TurnID:      turnID,
		Seq:         p.seq,
		TS:          ts,
		ToolName:    toolName,
		Kind:        kind,
		ToolClass:   class,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(redact.Text(callID), 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(p.path, 1024)},
	}
	p.actions = append(p.actions, call)
	p.seq++
	p.toolCalls++
	p.pending = append(p.pending, pendingCall{
		callID: call.ToolCallID, toolName: toolName, kind: kind, class: class,
		tsMS: tsMS, hasTS: hasTS, turnID: turnID,
	})
}

func (p *legacyParser) addToolResult(msg map[string]any, msgID, contentType string, tsMS int64, hasTS bool, ts string) {
	if len(p.actions) >= maxActions {
		if !p.actionLimit {
			p.actionLimit = true
			p.diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop actions skipped")
		}
		return
	}
	resultName := firstNonEmpty(
		trimString(valueString(mapField(msg, "author")["name"])),
		trimString(valueString(msg["recipient"])),
	)
	matchIdx := -1
	if resultName != "" {
		lowerName := strings.ToLower(normalizeToolName(resultName))
		for i := len(p.pending) - 1; i >= 0; i-- {
			if strings.ToLower(p.pending[i].toolName) == lowerName {
				matchIdx = i
				break
			}
		}
	}
	if matchIdx < 0 && len(p.pending) > 0 {
		matchIdx = len(p.pending) - 1
	}

	var callID, toolName, kind, class, turnID string
	var duration *int64
	if matchIdx >= 0 {
		pending := p.pending[matchIdx]
		p.pending = append(p.pending[:matchIdx], p.pending[matchIdx+1:]...)
		callID = pending.callID
		toolName = pending.toolName
		kind = pending.kind
		class = pending.class
		turnID = pending.turnID
		if pending.hasTS && hasTS && tsMS > pending.tsMS && tsMS-pending.tsMS <= maxDurationMS {
			v := tsMS - pending.tsMS
			duration = &v
		}
	} else {
		toolName = normalizeToolName(resultName)
		if toolName == "" {
			toolName = "Tool"
		}
		kind, class, _, _ = sources.Classify(toolName, "")
		callID = firstNonEmpty(msgID, "chatgpt:result:"+strconv.Itoa(p.seq))
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(p.sessionID, "chatgpt", p.seq),
		SessionID:  p.sessionID,
		TurnID:     turnID,
		Seq:        p.seq,
		TS:         ts,
		ToolName:   toolName,
		Kind:       kind,
		ToolClass:  class,
		EventType:  "tool.result",
		ToolCallID: redact.Cap(redact.Text(callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(p.path, 1024)},
		DurationMS: duration,
	}
	p.actions = append(p.actions, result)
	p.seq++
}

func toolCallName(recipient, contentType string) (string, bool) {
	switch contentType {
	case "thoughts", "reasoning_recap", "execution_output", "system_error",
		"user_editable_context", "model_editable_context", "tether_browsing_display",
		"tether_browsing_code", "tether_quote", "sonic_webpage":
		return "", false
	}
	r := strings.ToLower(strings.TrimSpace(recipient))
	switch r {
	case "", "all", "assistant", "user", "none":
		return "", false
	}
	return normalizeToolName(recipient), true
}

func normalizeToolName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	switch strings.ToLower(name) {
	case "python":
		return "Python"
	case "browser", "web", "web.run", "browser.search":
		return "Browser"
	case "dalle", "dalle.text2im", "dalle.text2im.generation":
		return "ImageGeneration"
	}
	return redact.Cap(redact.Text(name), 200)
}

func messageRole(msg map[string]any) string {
	if author := mapField(msg, "author"); author != nil {
		if role := strings.ToLower(trimString(valueString(author["role"]))); role != "" {
			return role
		}
	}
	return strings.ToLower(trimString(valueString(msg["role"])))
}

func isHiddenMessage(msg map[string]any) bool {
	if metadataTrue(mapField(msg, "metadata"),
		"is_visually_hidden_from_conversation", "is_user_system_message", "is_system_message", "hidden") {
		return true
	}
	return metadataTrue(msg,
		"is_visually_hidden_from_conversation", "is_user_system_message", "is_system_message", "hidden")
}

func metadataTrue(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, key := range keys {
		if v, ok := m[key]; ok {
			switch x := v.(type) {
			case bool:
				if x {
					return true
				}
			case string:
				if strings.EqualFold(strings.TrimSpace(x), "true") || x == "1" {
					return true
				}
			case float64:
				if x != 0 {
					return true
				}
			}
		}
	}
	return false
}

func contentTypeOf(content any) string {
	switch c := content.(type) {
	case map[string]any:
		return valueString(c["content_type"])
	case string:
		return "text"
	}
	return ""
}

// visibleText extracts only string text parts from text/multimodal content.
// Image pointers, asset objects, code, execution output, and other rich
// content types return "".
func visibleText(content any) string {
	switch c := content.(type) {
	case string:
		return c
	case map[string]any:
		ct := strings.ToLower(trimString(valueString(c["content_type"])))
		if ct != "" && ct != "text" && ct != "multimodal_text" {
			return ""
		}
		var b strings.Builder
		if parts, ok := c["parts"].([]any); ok {
			for _, part := range parts {
				if s, ok := part.(string); ok {
					b.WriteString(s)
					b.WriteByte('\n')
				}
			}
		}
		if b.Len() == 0 && ct == "text" {
			if s := valueString(c["text"]); s != "" {
				return s
			}
		}
		return b.String()
	}
	return ""
}

func shellSession(path, extID string, startMS, endMS int64, attr contract.Attribution, model string) *contract.Session {
	if startMS <= 0 {
		startMS = endMS
	}
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	turn := contract.Turn{TurnID: "shell", TS: msToTS(endMS)}
	if model != "" {
		provider, modelSlug := splitModel(model)
		turn.ModelProvider = provider
		turn.ModelSlug = redact.Cap(redact.Text(modelSlug), 200)
	}
	return &contract.Session{
		SessionID:         sources.SessionID(slug, extID),
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         msToTS(startMS),
		EndedAt:           msToTS(endMS),
		Turns:             []contract.Turn{turn},
		Actions:           []contract.ActionEvent{},
		Tags:              []string{"surface:desktop"},
	}
}

// ── current bundled-app catalog ─────────────────────────────────────

func scanCatalog(dbPath string, opts sources.ScanOpts, diag *sources.Diagnostics) []contract.Session {
	info, err := os.Lstat(dbPath)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "ChatGPT desktop catalog could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-chatgpt-artifact", 1, "symlinked or non-regular ChatGPT desktop catalog refused")
		return nil
	}
	dbMtimeMS := info.ModTime().UnixMilli()
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("unreadable-chatgpt-catalog", 1, "ChatGPT desktop catalog could not be opened")
		return nil
	}
	defer cleanup()

	cols, found, err := catalogColumns(db)
	if err != nil {
		diag.AddCount("unreadable-chatgpt-catalog", 1, "ChatGPT desktop catalog schema could not be read")
		return nil
	}
	if !found {
		diag.AddCount("missing-chatgpt-schema", 1, "ChatGPT desktop catalog has no local_thread_catalog table")
		return nil
	}
	if !cols["thread_id"] || !cols["source_kind"] {
		diag.AddCount("missing-chatgpt-schema", 1, "ChatGPT desktop catalog is missing required columns")
		return nil
	}

	selectCols := []string{"thread_id", "source_kind"}
	for _, col := range []string{"source_created_at", "source_updated_at", "source_recency_at"} {
		if cols[col] {
			selectCols = append(selectCols, col)
		}
	}
	baseQuery := "SELECT " + strings.Join(selectCols, ", ") + " FROM local_thread_catalog WHERE source_kind = 'chatgpt'"
	rows, err := db.Query(baseQuery + " ORDER BY rowid LIMIT " + strconv.Itoa(maxCatalogRows+1))
	if err != nil {
		rows, err = db.Query(baseQuery + " LIMIT " + strconv.Itoa(maxCatalogRows+1))
	}
	if err != nil {
		diag.AddCount("unreadable-chatgpt-catalog", 1, "ChatGPT desktop catalog could not be queried")
		return nil
	}
	defer rows.Close()

	var out []contract.Session
	rowCount := 0
	for rows.Next() {
		if rowCount >= maxCatalogRows {
			diag.AddCount("parse-limit-reached", 1, "additional ChatGPT desktop catalog rows skipped")
			break
		}
		rowCount++
		vals := make([]any, len(selectCols))
		ptrs := make([]any, len(selectCols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			diag.AddCount("malformed-chatgpt-catalog-row", 1, "ChatGPT desktop catalog row skipped")
			continue
		}
		row := make(map[string]any, len(selectCols))
		for i, col := range selectCols {
			row[col] = vals[i]
		}
		threadID := trimString(valueString(row["thread_id"]))
		if threadID == "" {
			diag.AddCount("malformed-chatgpt-catalog-row", 1, "ChatGPT desktop catalog row missing conversation id")
			continue
		}
		createdMS, hasCreated := parseEpochMS(row["source_created_at"])
		updatedMS, hasUpdated := parseEpochMS(row["source_updated_at"])
		if !hasUpdated {
			if recencyMS, ok := parseEpochMS(row["source_recency_at"]); ok {
				updatedMS, hasUpdated = recencyMS, true
			}
		}
		startMS, endMS := createdMS, updatedMS
		if !hasCreated && hasUpdated {
			startMS = updatedMS
		}
		if !hasUpdated && hasCreated {
			endMS = createdMS
		}
		if startMS <= 0 {
			startMS = dbMtimeMS
		}
		if endMS <= 0 {
			endMS = dbMtimeMS
		}
		if endMS < startMS {
			endMS = startMS
		}
		sess := shellSession(dbPath, threadID, startMS, endMS, opts.Attribution, "")
		if beforeSince(sess, opts.SinceMillis) {
			continue
		}
		out = append(out, *sess)
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("unreadable-chatgpt-catalog", 1, "ChatGPT desktop catalog read ended early")
	}
	return out
}

func catalogColumns(db *sql.DB) (map[string]bool, bool, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type IN ('table','view') AND lower(name) = 'local_thread_catalog'`)
	if err != nil {
		return nil, false, err
	}
	found := false
	for rows.Next() {
		found = true
	}
	if err := rows.Close(); err != nil {
		return nil, false, err
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, nil
	}
	infoRows, err := db.Query(`PRAGMA table_info(local_thread_catalog)`)
	if err != nil {
		return nil, false, err
	}
	defer infoRows.Close()
	cols := map[string]bool{}
	for infoRows.Next() {
		var cid int
		var name, ctype string
		var notNull int
		var dflt any
		var pk int
		if err := infoRows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, false, err
		}
		cols[strings.ToLower(name)] = true
	}
	if err := infoRows.Err(); err != nil {
		return nil, false, err
	}
	return cols, true, nil
}

// ── shared helpers ──────────────────────────────────────────────────

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func trimString(s string) string { return strings.TrimSpace(s) }

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return string(x)
	}
	return ""
}

func parseEpochMS(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 {
			return 0, false
		}
		if x < 1e12 {
			x *= 1000
		}
		return int64(math.Round(x)), true
	case int64:
		if x <= 0 {
			return 0, false
		}
		if x < 1e12 {
			x *= 1000
		}
		return x, true
	case int:
		if x <= 0 {
			return 0, false
		}
		v := int64(x)
		if v < 1e12 {
			v *= 1000
		}
		return v, true
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return parseEpochMS(f)
		}
	case string:
		return parseEpochString(x)
	case []byte:
		return parseEpochString(string(x))
	}
	return 0, false
}

func parseEpochString(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return parseEpochMS(f)
	}
	if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return tm.UnixMilli(), true
	}
	return 0, false
}

func splitModel(model string) (provider, modelSlug string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	return "openai", model
}

func msToTS(ms int64) string {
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
