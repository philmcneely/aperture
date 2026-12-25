// Package jcode reads jcode session snapshots and journals under
// ${JCODE_HOME:-~/.jcode}/sessions/<id>.json with optional append-only
// <id>.journal.jsonl entries.
//
// Snapshot messages carry content blocks: text, reasoning/thinking variants,
// tool_use, and tool_result. Prompt-secret scanning is limited to human user
// messages (role=user with no display_role or display_role=jarvis_user,
// excluding tool_result messages, internal <system-reminder> messages,
// scheduled-task prompts, and legacy runtime delivery envelopes); reasoning,
// assistant text, images, provider-native items, and tool output are never
// scanned or emitted. ToolUse blocks become classified actions with call IDs;
// ToolResult blocks pair by tool_use_id with shell exit codes parsed from
// trailing "Exit code: N" text and tool_duration_ms preserved as duration.
// Assistant token_usage records become usage turns with the stored raw
// provider counters; sessions without usage records emit a zero-token
// session_rollup. Journal entries replay append_messages with message-id
// dedupe and stale-entry filtering against the snapshot update time.
// Symlinks are refused and malformed snapshots/journals produce content-free
// diagnostics.
package jcode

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

const slug = "jcode"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxTurns          = 2000
	maxActions        = 5000
	maxSnapshotBytes  = 64 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
)

var (
	exitCodeRe      = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?)\s*(-?\d+)\s*$`)
	swarmWaitRe     = regexp.MustCompile(`^Swarm wait [0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12} (?:satisfied|timed out|interrupted by gateway restart\. Check worker status\.)`)
	channelFromRe   = regexp.MustCompile(`^#[^ \n:]+ from [^ \n:]+: `)
	completionIntro = []string{
		" finished their work and is ready for more.",
		" completed their work.",
		" finished with status failed.",
		" stopped.",
		" crashed while working.",
	}
	completionDetails = []string{
		"Final response:\n",
		"Lane plan:\n",
		"Recent output (automatically captured):\n",
		"No recent assistant output was captured. ",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range jcodeRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func jcodeDir() string {
	home, _ := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("JCODE_HOME")); configured != "" {
		if configured == "~" && home != "" {
			return home
		}
		if home != "" && (strings.HasPrefix(configured, "~/") || strings.HasPrefix(configured, `~\`)) {
			return filepath.Join(home, configured[2:])
		}
		return filepath.Clean(configured)
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".jcode")
}

func jcodeRoots() []string {
	dir := jcodeDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "sessions")}
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	count := 0
	for _, root := range jcodeRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "jcode session directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional jcode sessions skipped")
				break
			}
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
				continue
			}
			fp := filepath.Join(root, name)
			if !regularFile(fp) {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFile(fp, opts.Attribution, opts.Diagnostics)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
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

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
}

type rawResult struct {
	callID   string
	output   string
	ts       string
	duration *int64
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	startedAt  string
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	seenCalls  map[string]bool
	resultSeen map[string]bool
	pending    map[string]rawResult
	seq        int
	callSeq    int
	toolCalls  int
}

func newActionBuilder(sessionID, sourcePath, startedAt string) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		startedAt:  startedAt,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]rawResult{},
	}
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	data, err := sources.ReadFileBounded(fp, maxSnapshotBytes)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "jcode session snapshot could not be read")
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-session-json", 1, "jcode session snapshot JSON is malformed")
		return nil
	}
	extID := strings.TrimSpace(jcodeString(doc["id"]))
	if extID == "" {
		extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "jcode session id missing")
		return nil
	}
	messages, ok := doc["messages"].([]any)
	if !ok {
		diag.AddCount("malformed-session-messages", 1, "jcode session messages missing or malformed")
		return nil
	}

	parentID := strings.TrimSpace(jcodeString(doc["parent_id"]))
	model := strings.TrimSpace(jcodeString(doc["model"]))
	providerKey := strings.TrimSpace(jcodeString(doc["provider_key"]))
	routeAPI := strings.TrimSpace(jcodeString(doc["route_api_method"]))
	gitBranch := ""
	if envs, ok := doc["env_snapshots"].([]any); ok {
		for _, raw := range envs {
			env, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if git := sources.Sub(env, "working_git"); git != nil {
				if branch := strings.TrimSpace(jcodeString(git["branch"])); branch != "" {
					gitBranch = branch
				}
			}
		}
	}
	createdTm, _ := parseJcodeTime(doc["created_at"])
	updatedTm, _ := parseJcodeTime(doc["updated_at"])

	journalPath := journalPathForSnapshot(fp)
	if regularFile(journalPath) {
		seenMsgIDs := map[string]bool{}
		for _, raw := range messages {
			if msg, ok := raw.(map[string]any); ok {
				if id := strings.TrimSpace(jcodeString(msg["id"])); id != "" {
					seenMsgIDs[id] = true
				}
			}
		}
		var journalErr error
		journalErr = sources.EachLineWithDiagnostics(journalPath, diag, func(entry map[string]any) bool {
			if entry == nil {
				return true
			}
			meta := sources.Sub(entry, "meta")
			entryTm, _ := parseJcodeTime(meta["updated_at"])
			appended, _ := entry["append_messages"].([]any)
			if len(appended) == 0 {
				if !entryTm.IsZero() && !updatedTm.IsZero() && !entryTm.After(updatedTm) {
					return true
				}
			} else {
				allSeen := true
				for _, raw := range appended {
					msg, ok := raw.(map[string]any)
					if !ok {
						allSeen = false
						continue
					}
					id := strings.TrimSpace(jcodeString(msg["id"]))
					if id == "" || !seenMsgIDs[id] {
						allSeen = false
					}
				}
				if allSeen {
					return true
				}
			}
			for _, raw := range appended {
				msg, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				id := strings.TrimSpace(jcodeString(msg["id"]))
				if id != "" {
					if seenMsgIDs[id] {
						continue
					}
					seenMsgIDs[id] = true
				}
				if len(messages) < maxMessagesPerSes {
					messages = append(messages, msg)
				}
			}
			if meta != nil {
				if _, ok := meta["parent_id"]; ok {
					parentID = strings.TrimSpace(jcodeString(meta["parent_id"]))
				}
				if _, ok := meta["model"]; ok {
					model = strings.TrimSpace(jcodeString(meta["model"]))
				}
				if _, ok := meta["provider_key"]; ok {
					providerKey = strings.TrimSpace(jcodeString(meta["provider_key"]))
				}
				if _, ok := meta["route_api_method"]; ok {
					routeAPI = strings.TrimSpace(jcodeString(meta["route_api_method"]))
				}
				if !entryTm.IsZero() {
					updatedTm = entryTm
				}
			}
			return true
		})
		_ = journalErr
	}
	if len(messages) == 0 {
		return nil
	}

	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	baseStart := createdTm
	if baseStart.IsZero() {
		for _, raw := range messages {
			if msg, ok := raw.(map[string]any); ok {
				if tm, ok := parseJcodeTime(msg["timestamp"]); ok && !tm.IsZero() {
					baseStart = tm
					break
				}
			}
		}
	}
	if baseStart.IsZero() {
		baseStart = updatedTm
	}
	if baseStart.IsZero() {
		baseStart = fileTm
	}
	if baseStart.IsZero() {
		diag.AddCount("malformed-session-header", 1, "jcode session timestamp missing")
		return nil
	}
	endTm := updatedTm
	if endTm.IsZero() || endTm.Before(baseStart) {
		endTm = baseStart
		for i, raw := range messages {
			if msg, ok := raw.(map[string]any); ok {
				if tm, ok := parseJcodeTime(msg["timestamp"]); ok && tm.After(endTm) {
					endTm = tm
				}
			}
			_ = i
		}
	}
	if endTm.Before(baseStart) {
		endTm = baseStart
	}
	for _, raw := range messages {
		if msg, ok := raw.(map[string]any); ok {
			if tm, ok := parseJcodeTime(msg["timestamp"]); ok && tm.After(endTm) {
				endTm = tm
			}
		}
	}

	startedAt := formatTS(baseStart)
	endedAt := formatTS(endTm)
	sessionID := sources.SessionID(slug, extID)
	b := newActionBuilder(sessionID, fp, startedAt)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	sawContent := false
	provider := providerKey
	if provider == "" {
		provider = routeAPI
	}
	if provider == "" {
		provider = "jcode"
	}

	for i, raw := range messages {
		if i >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional jcode messages skipped")
			break
		}
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(jcodeString(msg["role"])))
		msgTm, hasTm := parseJcodeTime(msg["timestamp"])
		ts := ""
		if hasTm && !msgTm.IsZero() {
			ts = formatTS(msgTm)
		} else {
			ts = formatTS(baseStart.Add(time.Duration(i) * time.Millisecond))
			msgTm = baseStart.Add(time.Duration(i) * time.Millisecond)
		}
		blocks, _ := msg["content"].([]any)
		displayRole := strings.ToLower(strings.TrimSpace(jcodeString(msg["display_role"])))
		hasToolResult := messageHasToolResult(blocks)
		if role == "user" && !hasToolResult && (displayRole == "" || displayRole == "jarvis_user") {
			if !messageInjectedJcode(blocks) {
				for _, rawBlock := range blocks {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					if strings.ToLower(strings.TrimSpace(jcodeString(block["type"]))) != "text" {
						continue
					}
					text := jcodeString(block["text"])
					if strings.TrimSpace(text) == "" || strings.HasPrefix(strings.TrimSpace(text), "<system-reminder>") {
						continue
					}
					prompts.ScanText(text)
					sawContent = true
				}
			}
		}
		if blocks != nil {
			var messageToolUses int
			for _, rawBlock := range blocks {
				block, ok := rawBlock.(map[string]any)
				if !ok {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(jcodeString(block["type"]))) {
				case "text":
					if role == "assistant" && strings.TrimSpace(jcodeString(block["text"])) != "" {
						sawContent = true
					}
				case "tool_use":
					if role != "assistant" {
						continue
					}
					name := strings.TrimSpace(jcodeString(block["name"]))
					if name == "" {
						continue
					}
					sawContent = true
					messageToolUses++
					b.addCall(name, jcodeString(block["id"]), jcodeArgsInput(block["input"]), ts)
				case "tool_result":
					if role != "user" {
						continue
					}
					sawContent = true
					id := strings.TrimSpace(jcodeString(block["tool_use_id"]))
					if id == "" {
						continue
					}
					var dur *int64
					if rawDur, ok := jcodeUint(msg["tool_duration_ms"]); ok && rawDur <= maxDurationMS {
						v := int64(rawDur)
						dur = &v
					}
					b.addResult(rawResult{
						callID: id, output: contentText(block["content"]), ts: ts, duration: dur,
					})
				}
			}
			if role == "assistant" {
				if usage := sources.Sub(msg, "token_usage"); usage != nil {
					if len(turns) < maxTurns {
						turnID := strings.TrimSpace(jcodeString(msg["id"]))
						if turnID == "" {
							turnID = extID + ":msg:" + strconv.Itoa(i)
						}
						t := contract.Turn{
							TurnID:           redact.Cap(turnID, 200),
							TS:               ts,
							ModelProvider:    redact.Cap(redact.Text(provider), 200),
							ModelSlug:        redact.Cap(redact.Text(model), 200),
							InputTokens:      nonNeg(sources.Num(usage, "input_tokens")),
							OutputTokens:     nonNeg(sources.Num(usage, "output_tokens")),
							CacheReadTokens:  nonNeg(sources.Num(usage, "cache_read_input_tokens")),
							CacheWriteTokens: nonNeg(sources.Num(usage, "cache_creation_input_tokens")),
						}
						if messageToolUses > 0 {
							tc := messageToolUses
							t.ToolCallCount = &tc
						}
						turns = append(turns, t)
						sawContent = true
					}
				}
			}
		}
	}

	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(turns) == 0 {
		if !sawContent && len(actions) == 0 {
			return nil
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	} else if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		GitBranch:         redact.Cap(gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	if parentID != "" && parentID != extID {
		sess.ParentSessionID = sources.SessionID(slug, parentID)
	}
	return sess
}

func (b *actionBuilder) addCall(name, callID, rawInput, ts string) {
	b.callSeq++
	if ts == "" {
		ts = b.startedAt
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "jcode:call:" + strconv.Itoa(b.callSeq)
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
	kind, class, input, signals := sources.Classify(jcodeToolName(name), rawInput)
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
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID}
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
	if code, ok := exitCodeFromOutput(rr.output); ok {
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
	if rr.duration != nil {
		v := *rr.duration
		if v >= 0 && v <= maxDurationMS {
			a.DurationMS = &v
		}
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── content, args, and timestamp helpers ────────────────────────────

func jcodeToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	switch lower {
	case "websearch", "web_search", "webfetch", "web_fetch", "websearch_tool", "webfetch_tool":
		return "fetch"
	case "multiedit":
		return "edit"
	}
	return trimmed
}

func jcodeArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return jcodeArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandline", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := jcodeCommandValue(val); s != "" {
					return s
				}
			}
		}
		for _, key := range []string{
			"file_path", "filePath", "path", "paths", "notebook_path", "url", "query",
			"pattern", "patch", "old_string", "oldText", "search", "description",
			"content", "message",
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

func jcodeCommandValue(v any) string {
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
				if s := jcodeString(item["command"]); s != "" {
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

func contentText(v any) string {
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
				typ := strings.ToLower(strings.TrimSpace(jcodeString(item["type"])))
				if typ == "" || typ == "text" || typ == "input_text" || typ == "output_text" {
					b.WriteString(jcodeString(item["text"]))
				}
			}
		}
		return b.String()
	case map[string]any:
		if s := jcodeString(t["text"]); s != "" {
			return s
		}
		return jcodeString(t["content"])
	}
	return ""
}

func messageHasToolResult(blocks []any) bool {
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(jcodeString(block["type"])), "tool_result") {
			return true
		}
	}
	return false
}

func messageInjectedJcode(blocks []any) bool {
	firstText := ""
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(jcodeString(block["type"])), "text") {
			continue
		}
		text := jcodeString(block["text"])
		if strings.HasPrefix(strings.TrimSpace(text), "[Scheduled task]\n") {
			return true
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		if firstText == "" {
			firstText = text
		}
	}
	if firstText == "" {
		return false
	}
	trimmedStart := strings.TrimLeft(firstText, " \t\r\n")
	if strings.HasPrefix(trimmedStart, "<system-reminder>") ||
		strings.HasPrefix(trimmedStart, "[Scheduled task]\n") ||
		strings.HasPrefix(trimmedStart, "🐝 **Swarm await finished**") ||
		strings.HasPrefix(trimmedStart, "Swarm wait ") && swarmWaitRe.MatchString(trimmedStart) ||
		strings.HasPrefix(firstText, "\u200b\u200bswarm-tldr:") ||
		strings.HasPrefix(firstText, "Agent ") && jcodeCompletionEnvelope(firstText) ||
		strings.HasPrefix(firstText, "DM from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "DM from ")) ||
		strings.HasPrefix(firstText, "Cross-swarm DM from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "Cross-swarm DM from ")) ||
		strings.HasPrefix(firstText, "broadcast from ") && jcodeSenderEnvelope(strings.TrimPrefix(firstText, "broadcast from ")) ||
		channelFromRe.MatchString(firstText) ||
		strings.HasPrefix(firstText, "⚠ File activity: ") ||
		strings.HasPrefix(firstText, "⚠️ File activity: ") ||
		isJcodeBackgroundTaskEnvelope(firstText) ||
		strings.HasPrefix(firstText, "[auto] Your session was interrupted by a server reload while a tool was running.") {
		return true
	}
	return false
}

func jcodeCompletionEnvelope(text string) bool {
	rest := strings.TrimPrefix(text, "Agent ")
	intro, details, ok := strings.Cut(rest, "\n\n")
	if !ok || strings.ContainsAny(intro, "\r\n") {
		return false
	}
	matchedSuffix := false
	for _, suffix := range completionIntro {
		if strings.HasSuffix(intro, suffix) {
			matchedSuffix = true
			break
		}
	}
	if !matchedSuffix {
		return false
	}
	for _, prefix := range completionDetails {
		if strings.HasPrefix(details, prefix) {
			return true
		}
	}
	return false
}

func jcodeSenderEnvelope(rest string) bool {
	sender, _, ok := strings.Cut(rest, ": ")
	return ok && sender != "" && !strings.ContainsAny(sender, " \t\r\n")
}

func isJcodeBackgroundTaskEnvelope(text string) bool {
	if !strings.HasPrefix(text, "**Background task") {
		return false
	}
	first, _, _ := strings.Cut(text, "\n")
	for _, prefix := range []string{
		"**Background task** `",
		"**Background task progress** `",
		"**Background task stalled** `",
		"**Background task started** `",
	} {
		if strings.HasPrefix(first, prefix) {
			rest := strings.TrimPrefix(first, prefix)
			id, tail, ok := strings.Cut(rest, "` · `")
			if !ok || id == "" {
				return false
			}
			tool, _, ok := strings.Cut(tail, "`")
			return ok && tool != ""
		}
	}
	return false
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

func jcodeString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func jcodeUint(v any) (uint64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) || n > math.MaxInt64 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return uint64(i), true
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

func journalPathForSnapshot(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".json") {
		return path[:len(path)-len(".json")] + ".journal.jsonl"
	}
	return strings.TrimSuffix(path, filepath.Ext(path)) + ".journal.jsonl"
}

func parseJcodeTime(v any) (time.Time, bool) {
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
