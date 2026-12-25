// Package codewhale reads CodeWhale session transcripts stored as one pretty
// JSON document per session under ${CODEWHALE_HOME:-~/.codewhale}/sessions
// (with a read-only legacy fallback under ~/.deepseek/sessions when
// CODEWHALE_HOME is unset).
//
// Each file is {schema_version, metadata, messages}. Messages carry Anthropic
// style content blocks: text, thinking, tool_use, tool_result. Prompt-secret
// scanning is limited to human user text blocks; harness-injected user blocks
// (<turn_meta> and <codewhale:runtime_event> markers), system/developer/
// latest_reminder messages, assistant text, thinking, and tool output are
// never scanned or emitted. Tool calls become classified actions; tool_result
// blocks pair by tool_use_id and extract shell exit codes from the trailing
// "Command exited with code N" line. Session files carry no per-message
// timestamps in messages, but newer journals stamp active-branch entries with
// created_at; when the journal cannot be aligned, messages fall back to the
// session start plus one millisecond per record. Turns carry the session model
// and tool-call count as a zero-token rollup because only an aggregate
// total_tokens counter is persisted. Symlinks are refused and malformed files
// emit content-free diagnostics.
package codewhale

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
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "codewhale"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxActions        = 5000
	maxSessionBytes   = 32 * 1024 * 1024
)

var exitCodeRe = regexp.MustCompile(`(?i)Command exited with code\s+(-?\d+)\s*$`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range codewhaleRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range codewhaleRoots() {
		if count >= maxSessions {
			break
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "codewhale session directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional codewhale sessions skipped")
				break
			}
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".json") || isBookkeepingFile(name) {
				continue
			}
			fp := filepath.Join(root, name)
			if !regularFile(fp) {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			fallbackID := strings.TrimSuffix(name, filepath.Ext(name))
			sess := parseFile(fp, fallbackID, opts.Attribution, opts.Diagnostics)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			count++
			out = append(out, *sess)
		}
	}
	return out, nil
}

func codewhaleRoots() []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seen[path] || !realDir(path) {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	if configured := strings.TrimSpace(os.Getenv("CODEWHALE_HOME")); configured != "" {
		configured = expandHomePath(configured)
		// An explicit CodeWhale home is an isolation boundary: the legacy
		// ~/.deepseek store is not consulted (and invalid relative overrides
		// are rejected rather than escaped).
		if configured != "" && filepath.IsAbs(configured) {
			add(filepath.Join(configured, "sessions"))
		}
		return out
	}
	for _, root := range paths.ResolveAll("codewhale.sessions") {
		add(root)
	}
	return out
}

func expandHomePath(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func isBookkeepingFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(name, ".") ||
		lower == "offline_queue.json" ||
		lower == "session_boot_owners.json" ||
		strings.HasSuffix(lower, ".offline_queue.json")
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

type builder struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	prompts    *sources.PromptScanner
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	seq        int
	callSeq    int
	toolCalls  int
	sawContent bool
}

func parseFile(fp, fallbackID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	fileMS := sources.FileMTimeMS(fp)
	fileTm := timeFromMS(float64(fileMS))

	data, err := sources.ReadFileBounded(fp, maxSessionBytes)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "codewhale session file could not be read")
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-session-json", 1, "codewhale session JSON is malformed")
		return nil
	}
	metadata, ok := doc["metadata"].(map[string]any)
	if !ok || metadata == nil {
		diag.AddCount("malformed-session-header", 1, "codewhale session metadata missing")
		return nil
	}
	extID := strings.TrimSpace(sources.Str(metadata, "id"))
	if extID == "" {
		extID = strings.TrimSpace(fallbackID)
	}
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "codewhale session id missing")
		return nil
	}
	messages, ok := doc["messages"].([]any)
	if !ok {
		diag.AddCount("malformed-session-messages", 1, "codewhale session messages missing or malformed")
		return nil
	}
	if len(messages) == 0 {
		return nil
	}

	createdTm, _ := parseTimeValue(metadata["created_at"])
	updatedTm, _ := parseTimeValue(metadata["updated_at"])
	stamps := journalStamps(doc["journal"], len(messages))

	startTm := createdTm
	if startTm.IsZero() && len(stamps) > 0 {
		startTm = stamps[0]
	}
	if startTm.IsZero() && !updatedTm.IsZero() {
		startTm = updatedTm
	}
	if startTm.IsZero() {
		startTm = fileTm
	}
	if startTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "codewhale session timestamp missing")
		return nil
	}

	messageTS := func(index int) string {
		if index >= 0 && index < len(stamps) && !stamps[index].IsZero() {
			return formatTS(stamps[index])
		}
		return formatTS(startTm.Add(time.Duration(index) * time.Millisecond))
	}

	endTm := updatedTm
	if endTm.IsZero() || endTm.Before(startTm) {
		if len(messages) > 0 {
			if len(stamps) == len(messages) && !stamps[len(stamps)-1].IsZero() {
				endTm = stamps[len(stamps)-1]
			} else {
				endTm = startTm.Add(time.Duration(len(messages)-1) * time.Millisecond)
			}
		}
	}
	if endTm.IsZero() || endTm.Before(startTm) {
		endTm = startTm
	}
	if len(stamps) == len(messages) && len(stamps) > 0 && stamps[len(stamps)-1].After(endTm) {
		endTm = stamps[len(stamps)-1]
	}

	sessionID := sources.SessionID(slug, extID)
	b := &builder{
		attr:      attr,
		diag:      diag,
		sessionID: sessionID,
		extID:     extID,
		prompts:   sources.NewPromptScanner(),
		calls:     map[string]callMeta{},
	}

	for i, raw := range messages {
		if i >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional codewhale messages skipped")
			break
		}
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ts := messageTS(i)
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		switch role {
		case "user":
			b.processUser(msg, ts)
		case "assistant":
			b.processAssistant(msg, ts)
		default:
			// system/developer/latest_reminder/assistant_interrupted and any
			// unknown role are harness context or non-human output: never
			// prompt-scanned and never emitted as actions.
		}
	}
	if !b.sawContent && len(b.actions) == 0 {
		return nil
	}

	provider := strings.TrimSpace(sources.Str(metadata, "model_provider"))
	if provider == "" {
		provider = "codewhale"
	}
	model := strings.TrimSpace(sources.Str(metadata, "model"))
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            formatTS(endTm),
		ModelProvider: redact.Cap(redact.Text(provider), 200),
		ModelSlug:     redact.Cap(redact.Text(model), 200),
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         formatTS(startTm),
		EndedAt:           formatTS(endTm),
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if parent := strings.TrimSpace(sources.Str(metadata, "parent_session_id")); parent != "" && parent != extID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	return sess
}

func (b *builder) processUser(msg map[string]any, ts string) {
	content := msg["content"]
	switch c := content.(type) {
	case string:
		if text := strings.TrimSpace(c); text != "" && !isInjectedUserText(text) {
			b.sawContent = true
			b.prompts.ScanText(text)
		}
	case []any:
		for _, raw := range c {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" && !isInjectedUserText(s) {
					b.sawContent = true
					b.prompts.ScanText(s)
				}
				continue
			}
			switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
			case "text":
				text := sources.Str(block, "text")
				if strings.TrimSpace(text) == "" {
					continue
				}
				b.sawContent = true
				if !isInjectedUserText(text) {
					b.prompts.ScanText(text)
				}
			case "tool_result":
				b.sawContent = true
				id := strings.TrimSpace(sources.Str(block, "tool_use_id"))
				if id == "" {
					id = strings.TrimSpace(sources.Str(block, "toolUseId"))
				}
				var exit *int
				if code, ok := exitCodeFromContent(block); ok {
					v := code
					exit = &v
				}
				b.emitResult(id, exit, ts)
			}
		}
	}
}

func (b *builder) processAssistant(msg map[string]any, ts string) {
	blocks, ok := msg["content"].([]any)
	if !ok {
		return
	}
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
		case "tool_use":
			name := strings.TrimSpace(sources.Str(block, "name"))
			if name == "" {
				continue
			}
			b.sawContent = true
			id := strings.TrimSpace(sources.Str(block, "id"))
			b.emitCall(name, id, codewhaleArgsInput(block["input"]), ts)
		case "text":
			if strings.TrimSpace(sources.Str(block, "text")) != "" {
				b.sawContent = true
			}
		}
		// thinking blocks are dropped and never scanned or emitted.
	}
}

func (b *builder) emitCall(name, callID, rawInput, ts string) {
	b.callSeq++
	if callID == "" {
		callID = "codewhale:call:" + strconv.Itoa(b.callSeq)
	}
	b.toolCalls++
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	kind, class, input, signals := sources.Classify(name, rawInput)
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
	b.calls[callID] = meta
	b.calls[strings.ToLower(callID)] = meta
}

func (b *builder) emitResult(callID string, exitCode *int, ts string) {
	if callID == "" || len(b.actions) >= maxActions {
		return
	}
	meta, ok := b.calls[callID]
	if !ok {
		meta, ok = b.calls[strings.ToLower(callID)]
	}
	if !ok {
		// Orphan tool_result without a recorded call: skip rather than invent
		// a tool identity.
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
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
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── content, args, timestamps, and journal helpers ──────────────────

func isInjectedUserText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	for _, prefix := range []string{
		"<turn_meta",
		"<codewhale:runtime_event",
		"<system-reminder",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func codewhaleArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return codewhaleArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandline", "command_line", "shell_command", "argv"} {
			val, ok := t[key]
			if !ok {
				continue
			}
			if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
			if arr, ok := val.([]any); ok {
				var parts []string
				allStr := true
				for _, x := range arr {
					if s, ok := x.(string); ok {
						parts = append(parts, s)
					} else {
						allStr = false
						break
					}
				}
				if allStr && len(parts) > 0 {
					return strings.Join(parts, " ")
				}
			}
		}
		for _, key := range []string{
			"file_path", "filePath", "path", "file", "notebook_path", "url",
			"query", "pattern", "patch", "oldText", "old_string", "search",
			"description", "content",
		} {
			if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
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

func exitCodeFromContent(block map[string]any) (int, bool) {
	text := toolResultText(block)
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

func toolResultText(block map[string]any) string {
	text := anyContentText(block["content"])
	if strings.TrimSpace(text) == "" {
		if blocks, ok := block["content_blocks"].([]any); ok {
			text = anyContentText(blocks)
		}
	}
	return text
}

func anyContentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, raw := range t {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := sources.Str(item, "text"); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := sources.Str(t, "text"); s != "" {
			return s
		}
		if s := sources.Str(t, "content"); s != "" {
			return s
		}
	}
	return ""
}

func journalStamps(v any, expected int) []time.Time {
	if expected <= 0 {
		return nil
	}
	journal, ok := v.(map[string]any)
	if !ok || journal == nil {
		return nil
	}
	leaf := strings.TrimSpace(sources.Str(journal, "leaf_id"))
	if leaf == "" {
		return nil
	}
	entries, ok := journal["entries"].([]any)
	if !ok {
		return nil
	}
	byID := map[string]map[string]any{}
	for _, raw := range entries {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if id := strings.TrimSpace(sources.Str(entry, "id")); id != "" {
			byID[id] = entry
		}
	}
	var branch []map[string]any
	seen := map[string]bool{}
	for cur := leaf; cur != ""; {
		if seen[cur] {
			return nil
		}
		seen[cur] = true
		entry := byID[cur]
		if entry == nil {
			return nil
		}
		branch = append(branch, entry)
		cur = strings.TrimSpace(sources.Str(entry, "parent_id"))
	}
	if len(branch) != expected {
		return nil
	}
	stamps := make([]time.Time, expected)
	for i := range branch {
		entry := branch[len(branch)-1-i]
		tm, ok := parseTimeValue(entry["created_at"])
		if !ok || tm.IsZero() {
			return nil
		}
		stamps[i] = tm
	}
	return stamps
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
