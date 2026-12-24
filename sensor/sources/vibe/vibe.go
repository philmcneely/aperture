// Package vibe reads Mistral Vibe session logs stored as
// <VIBE_HOME>/logs/session/<session-prefix>_<timestamp>_<short-id>/ with
// meta.json session metadata and messages.jsonl OpenAI-style LLMMessage rows.
//
// Vibe relocates state with VIBE_HOME and session logging with the
// session_logging.save_dir config setting / VIBE_SESSION_LOGGING__SAVE_DIR.
// The legacy JSONL log store is read directly (bounded line size); the newer
// append-only unified layout is not decoded. Prompt-secret scanning is limited
// to visible human user prompts; system prompts, injected/reminder messages,
// manual-shell context, subagent prompts, reasoning, assistant text, and tool
// output are never scanned or emitted. Transcript rows carry no per-message
// timestamps or token counters, so actions share the session start/mtime bound
// and usage comes from meta token_usage (or legacy stats) as a rollup turn.
package vibe

import (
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
)

const slug = "vibe"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxActions        = 5000
	maxMetaBytes      = 2 << 20
	maxConfigBytes    = 1 << 20
	maxDurationMS     = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range vibeRoots() {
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
	records := loadSessionMetas(opts, seen, &count)
	childLinks := map[string]bool{}
	for _, rec := range records {
		if links, ok := rec.meta["child_sessions"].([]any); ok {
			for _, raw := range links {
				link, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if id := strings.TrimSpace(anyString(link["session_id"])); id != "" {
					childLinks[strings.ToLower(id)] = true
				}
			}
		}
	}
	for _, rec := range records {
		sess := parseSession(rec, childLinks, opts)
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		key := strings.ToLower(sess.ExternalSessionID)
		if seen["done:"+key] {
			continue
		}
		seen["done:"+key] = true
		out = append(out, *sess)
	}
	return out, nil
}

func vibeRoots() []string {
	var out []string
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." {
			return
		}
		for _, existing := range out {
			if existing == path {
				return
			}
		}
		out = append(out, path)
	}
	if env := strings.TrimSpace(os.Getenv("VIBE_SESSION_LOGGING__SAVE_DIR")); env != "" {
		add(expandHome(env))
		return out
	}
	vibeHome := strings.TrimSpace(os.Getenv("VIBE_HOME"))
	if vibeHome != "" {
		vibeHome = expandHome(vibeHome)
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		vibeHome = filepath.Join(home, ".vibe")
	}
	if vibeHome != "" {
		if saveDir := readVibeConfigSaveDir(filepath.Join(vibeHome, "config.toml")); saveDir != "" && realDir(saveDir) {
			add(saveDir)
			return out
		}
	}
	for _, root := range paths.ResolveAll("vibe.sessions") {
		add(root)
	}
	if len(out) == 0 && vibeHome != "" {
		add(filepath.Join(vibeHome, "logs", "session"))
	}
	return out
}

func expandHome(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// readVibeConfigSaveDir reads session_logging.save_dir with a tiny TOML
// line reader so custom log locations are discovered without a TOML
// dependency. Only absolute (or ~-expanded) values are used.
func readVibeConfigSaveDir(path string) string {
	data, err := sources.ReadFileBounded(path, maxConfigBytes)
	if err != nil {
		return ""
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(strings.Trim(line, "[]"))
			continue
		}
		if section != "session_logging" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "save_dir" {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
		} else if strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") && len(value) >= 2 {
			value = value[1 : len(value)-1]
		}
		value = expandHome(value)
		if value != "" && filepath.IsAbs(value) {
			return filepath.Clean(value)
		}
	}
	return ""
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type sessionRecord struct {
	dir       string
	messages  string
	extID     string
	parentID  string
	startTime time.Time
	endTime   time.Time
	fileTime  time.Time
	fileTS    string
	branch    string
	meta      map[string]any
	model     string
}

func loadSessionMetas(opts sources.ScanOpts, seen map[string]bool, count *int) []sessionRecord {
	var records []sessionRecord
	for _, root := range vibeRoots() {
		if !realDir(root) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "vibe session directory could not be read")
			continue
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			dir := filepath.Join(root, entry.Name())
			if !realDir(dir) {
				continue
			}
			metaPath := filepath.Join(dir, "meta.json")
			messagesPath := filepath.Join(dir, "messages.jsonl")
			if !regularFile(metaPath) || !regularFile(messagesPath) {
				continue
			}
			data, err := sources.ReadFileBounded(metaPath, maxMetaBytes)
			if err != nil {
				opts.Diagnostics.AddCount("malformed-session-meta", 1, "vibe session metadata could not be read")
				continue
			}
			var meta map[string]any
			if err := json.Unmarshal(data, &meta); err != nil || meta == nil {
				opts.Diagnostics.AddCount("malformed-session-meta", 1, "vibe session metadata JSON is malformed")
				continue
			}
			extID := strings.TrimSpace(anyString(meta["session_id"]))
			if extID == "" {
				opts.Diagnostics.AddCount("malformed-session-meta", 1, "vibe session metadata missing session_id")
				continue
			}
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			if *count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional vibe sessions skipped")
				return records
			}
			if info, err := os.Stat(messagesPath); err == nil && info.Size() == 0 {
				if total, ok := anyIntOK(meta["total_messages"]); !ok || total != 0 {
					opts.Diagnostics.AddCount("malformed-session-messages", 1, "vibe session messages file is empty")
					continue
				}
			}
			*count++
			seen[key] = true
			fileMS := sources.FileMTimeMS(messagesPath)
			if fileMS <= 0 {
				fileMS = sources.FileMTimeMS(metaPath)
			}
			fileTime := timeFromMS(fileMS)
			start := parseVibeTime(meta["start_time"])
			end := parseVibeTime(meta["end_time"])
			if start.IsZero() {
				start = fileTime
			}
			if end.IsZero() {
				end = start
			}
			if end.Before(start) {
				end = start
			}
			model := ""
			if cfg, ok := meta["config"].(map[string]any); ok {
				model = strings.TrimSpace(anyString(cfg["model_name"]))
				if model == "" {
					model = strings.TrimSpace(anyString(cfg["active_model"]))
				}
			}
			records = append(records, sessionRecord{
				dir:       dir,
				messages:  messagesPath,
				extID:     extID,
				parentID:  strings.TrimSpace(anyString(meta["parent_session_id"])),
				startTime: start,
				endTime:   end,
				fileTime:  fileTime,
				fileTS:    formatTime(fileTime),
				branch:    strings.TrimSpace(anyString(meta["git_branch"])),
				meta:      meta,
				model:     model,
			})
		}
	}
	return records
}

func parseSession(rec sessionRecord, childLinks map[string]bool, opts sources.ScanOpts) *contract.Session {
	key := strings.ToLower(rec.extID)
	isChild := childLinks[key]
	if !isChild && rec.parentID != "" {
		parentKey := strings.ToLower(rec.parentID)
		for _, field := range []string{"spawned_by_session_id", "started_by_session_id"} {
			if strings.EqualFold(strings.TrimSpace(anyString(rec.meta[field])), parentKey) {
				isChild = true
				break
			}
		}
	}
	subAgentID := ""
	if isChild {
		subAgentID = rec.extID
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, rec, subAgentID, !isChild)
	lines := 0
	_ = sources.EachLineWithDiagnostics(rec.messages, opts.Diagnostics, func(m map[string]any) bool {
		if lines >= maxMessagesPerSes {
			opts.Diagnostics.AddCount("message-limit-reached", 1, "additional vibe messages skipped")
			return false
		}
		lines++
		b.processMessage(m)
		return true
	})
	b.addRollup()
	return b.finalize()
}

// ── builder ─────────────────────────────────────────────────────────

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
}

type builder struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	sessionID   string
	extID       string
	parentID    string
	subAgentID  string
	scanPrompts bool
	fileTS      string
	startTime   time.Time
	endTime     time.Time
	fileTime    time.Time
	model       string
	branch      string
	meta        map[string]any
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	turns       []contract.Turn
	calls       map[string]callMeta
	lastCall    callMeta
	seenCalls   map[string]bool
	sawContent  bool
	seq         int
	toolCalls   int
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, rec sessionRecord, subAgentID string, scanPrompts bool) *builder {
	return &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, rec.extID),
		extID:       rec.extID,
		parentID:    rec.parentID,
		subAgentID:  subAgentID,
		scanPrompts: scanPrompts,
		fileTS:      rec.fileTS,
		startTime:   rec.startTime,
		endTime:     rec.endTime,
		fileTime:    rec.fileTime,
		model:       rec.model,
		branch:      rec.branch,
		meta:        rec.meta,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
	}
}

func (b *builder) eventTS() string {
	if !b.startTime.IsZero() {
		return b.startTime.UTC().Format(time.RFC3339)
	}
	if !b.fileTime.IsZero() {
		return b.fileTime.UTC().Format(time.RFC3339)
	}
	return b.fileTS
}

func (b *builder) processMessage(m map[string]any) {
	role := strings.ToLower(strings.TrimSpace(anyString(m["role"])))
	switch role {
	case "system":
		// System prompts are never scanned or emitted.
		return
	case "user":
		if _, manual := m["manual_shell"].(map[string]any); manual {
			// Manual shell context is command output, not a user prompt.
			return
		}
		text := strings.TrimSpace(contentText(m["content"]))
		if text == "" {
			return
		}
		b.sawContent = true
		if b.scanPrompts && !asBool(m["injected"]) && !isSystemText(text) {
			b.prompts.ScanText(text)
		}
	case "assistant":
		if strings.TrimSpace(contentText(m["content"])) != "" ||
			strings.TrimSpace(contentText(m["reasoning_content"])) != "" {
			b.sawContent = true
		}
		if calls, ok := m["tool_calls"].([]any); ok {
			for _, raw := range calls {
				call, ok := raw.(map[string]any)
				if !ok {
					b.diag.AddCount("malformed-tool-calls", 1, "vibe tool call entry is not an object")
					continue
				}
				fn, _ := call["function"].(map[string]any)
				name := strings.TrimSpace(anyString(fn["name"]))
				if name == "" {
					b.diag.AddCount("malformed-tool-calls", 1, "vibe tool call missing name")
					continue
				}
				args := vibeArgsInput(fn["arguments"])
				callID := firstNonEmpty(strings.TrimSpace(anyString(call["id"])), fmtCallID(b.seq))
				b.addCall(name, callID, args)
			}
		}
	case "tool":
		b.processToolResult(m)
	}
}

func (b *builder) processToolResult(m map[string]any) {
	b.sawContent = true
	callID := strings.TrimSpace(anyString(m["tool_call_id"]))
	meta, ok := b.calls[callID]
	if !ok && callID != "" {
		meta, ok = b.calls[strings.ToLower(callID)]
	}
	if !ok {
		name := strings.TrimSpace(anyString(m["name"]))
		if name == "" {
			name = "tool"
		}
		kind, class, _, _ := sources.Classify(classifyTool(name), "")
		meta = callMeta{tool: name, kind: kind, class: class, callID: callID}
	}
	var exitCode *int
	var duration *int64
	if result, ok := m["tool_result"].(map[string]any); ok {
		if output, ok := result["output"].(map[string]any); ok {
			for _, key := range []string{"exit_code", "exitCode", "returncode", "return_code"} {
				if code, ok := signedInt(output[key]); ok {
					v := code
					exitCode = &v
					break
				}
			}
		}
		if raw, ok := anyFloatOK(result["duration"]); ok && raw > 0 {
			ms := int64(math.Round(raw * 1000))
			if ms >= 0 && ms <= maxDurationMS {
				duration = &ms
			}
		}
	}
	b.addResult(meta, callID, exitCode, duration)
}

func (b *builder) addCall(name, callID, rawInput string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmtCallID(b.seq)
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
	kind, class, input, signals := sources.Classify(classifyTool(name), rawInput)
	eventTS := b.eventTS()
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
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
	b.lastCall = meta
}

func (b *builder) addResult(meta callMeta, callID string, exitCode *int, duration *int64) {
	if len(b.actions) >= maxActions {
		return
	}
	if callID == "" {
		callID = meta.callID
	}
	if callID == "" {
		callID = fmtCallID(b.seq)
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         b.eventTS(),
		ToolName:   redact.Cap(meta.tool, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(callID, 200),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *builder) addRollup() {
	if !b.sawContent && len(b.actions) == 0 {
		return
	}
	var input, output, cacheRead, cacheWrite int64
	usedTokenUsage := false
	if tu, ok := b.meta["token_usage"].(map[string]any); ok && len(tu) > 0 {
		_, hasIn := tu["input_tokens"]
		_, hasOut := tu["output_tokens"]
		if hasIn || hasOut {
			rawIn := nonNeg(anyInt(tu["input_tokens"]))
			rawOut := nonNeg(anyInt(tu["output_tokens"]))
			cached := nonNeg(anyInt(tu["cached_input_tokens"]))
			if cached > rawIn {
				cached = rawIn
			}
			input = rawIn - cached
			output = rawOut
			cacheRead = cached
			usedTokenUsage = true
		}
	}
	if !usedTokenUsage {
		if stats, ok := b.meta["stats"].(map[string]any); ok {
			input = nonNeg(anyInt(stats["session_prompt_tokens"]))
			output = nonNeg(anyInt(stats["session_completion_tokens"]))
		}
	}
	ts := b.eventTS()
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               ts,
		ModelSlug:        redact.Cap(redact.Text(b.model), 200),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	b.turns = []contract.Turn{rollup}
}

func (b *builder) finalize() *contract.Session {
	turns := b.turns
	if len(turns) == 0 {
		return nil
	}
	started := formatTime(b.startTime)
	ended := formatTime(b.endTime)
	if started == "" {
		started = b.fileTS
	}
	if ended == "" {
		ended = started
	}
	if started == "" || ended == "" {
		b.diag.AddCount("malformed-session-meta", 1, "vibe session timestamp missing")
		return nil
	}
	if ended < started {
		ended = started
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.branch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	if b.subAgentID != "" {
		sess.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	return sess
}

// ── helpers ─────────────────────────────────────────────────────────

func classifyTool(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp_") && strings.Contains(trimmed, ".") {
		rest := trimmed[len("mcp_"):]
		if i := strings.Index(rest, "."); i > 0 {
			return "mcp__" + rest[:i] + "__" + rest[i+1:]
		}
	}
	return trimmed
}

func vibeArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return vibeArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		if len(t) == 0 {
			return ""
		}
		if s := sources.PrimaryInput(t); s != "" {
			return s
		}
		for _, key := range []string{"cmd", "commandline", "shell_command", "file"} {
			if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
	}
	return ""
}

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			switch part := item.(type) {
			case string:
				if part != "" {
					parts = append(parts, part)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(anyString(part["type"])))
				if typ == "image" || typ == "image_url" || typ == "input_image" {
					continue
				}
				if s := anyString(part["text"]); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := anyString(t["text"]); s != "" {
			return s
		}
		if s := anyString(t["content"]); s != "" {
			return s
		}
	}
	return ""
}

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func fmtCallID(seq int) string {
	return "vibe:call:" + strconv.Itoa(seq)
}

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return ""
	}
}

func anyFloatOK(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case []byte:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(n)), 64)
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func anyInt(v any) int64 {
	f, ok := anyFloatOK(v)
	if !ok {
		return 0
	}
	return int64(f)
}

func anyIntOK(v any) (int64, bool) {
	f, ok := anyFloatOK(v)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= -2147483648 && i <= 2147483647 {
			return int(i), true
		}
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func parseVibeTime(v any) time.Time {
	s := strings.TrimSpace(anyString(v))
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano, time.RFC3339,
		"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05",
	} {
		if tm, err := time.Parse(layout, s); err == nil {
			return tm.UTC()
		}
	}
	return time.Time{}
}

func timeFromMS(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := firstNonEmpty(sess.EndedAt, sess.StartedAt)
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
