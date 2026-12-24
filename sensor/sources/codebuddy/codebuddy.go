// Package codebuddy reads CodeBuddy Code JSONL transcripts under
// ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/<mangled-cwd>/<session-id>.jsonl
// plus subagent transcripts at <mangled-cwd>/<session-id>/subagents/agent-*.jsonl.
//
// Records are OpenAI Responses-style items: message (user/assistant),
// function_call, function_call_result, reasoning, summary, title/topic,
// turn-metrics, file-history-snapshot, and session-meta. Prompt-secret
// scanning is limited to real human user message text (providerData.skipRun,
// meta/compaction/summary/teammate/sidechain flags, injected reminder/command
// prefixes, reasoning, assistant text, and tool output excluded). Tool calls
// become classified actions with call IDs; function_call_result rows pair by
// callId and derive shell exit codes from the result text's Exit Code line.
// The transcript has no verified token counters, so a zero-token rollup turn
// carries model/tool-call metadata.
package codebuddy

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

const slug = "codebuddy"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxActions        = 5000
	maxProjectDirs    = 500
	maxProjectsFiles  = 2000
)

var exitCodeRe = regexp.MustCompile(`(?mi)^Exit Code:\s*(-?\d+)\s*$`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("codebuddy.projects") {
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
	for _, root := range paths.ResolveAll("codebuddy.projects") {
		if !realDir(root) || count >= maxSessions {
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "codebuddy projects directory could not be read")
			continue
		}
		sort.SliceStable(projects, func(i, j int) bool { return projects[i].Name() > projects[j].Name() })
		projectCount := 0
		for _, project := range projects {
			if projectCount >= maxProjectDirs || count >= maxSessions {
				break
			}
			if !project.IsDir() || project.Type()&os.ModeSymlink != 0 {
				continue
			}
			projectDir := filepath.Join(root, project.Name())
			if !realDir(projectDir) {
				continue
			}
			projectCount++
			entries, err := os.ReadDir(projectDir)
			if err != nil {
				continue
			}
			files := 0
			for _, entry := range entries {
				if files >= maxProjectsFiles || count >= maxSessions {
					break
				}
				name := entry.Name()
				if entry.IsDir() {
					if entry.Type()&os.ModeSymlink != 0 {
						continue
					}
					parentID := strings.TrimSuffix(name, filepath.Ext(name))
					if parentID == "" {
						continue
					}
					subDir := filepath.Join(projectDir, name, "subagents")
					if !realDir(subDir) {
						continue
					}
					subEntries, err := os.ReadDir(subDir)
					if err != nil {
						continue
					}
					for _, sub := range subEntries {
						if files >= maxProjectsFiles || count >= maxSessions {
							break
						}
						subName := sub.Name()
						if sub.IsDir() || sub.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(strings.ToLower(subName), ".jsonl") {
							continue
						}
						fp := filepath.Join(subDir, subName)
						if !regularFile(fp) {
							continue
						}
						files++
						count++
						extID := strings.TrimSuffix(subName, filepath.Ext(subName))
						key := strings.ToLower(extID)
						if seen[key] {
							continue
						}
						seen[key] = true
						if sess := parseFile(fp, extID, parentID, true, opts); sess != nil && !beforeSince(sess, opts.SinceMillis) {
							out = append(out, *sess)
						}
					}
					continue
				}
				if entry.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
					continue
				}
				fp := filepath.Join(projectDir, name)
				if !regularFile(fp) {
					continue
				}
				files++
				count++
				extID := strings.TrimSuffix(name, filepath.Ext(name))
				key := strings.ToLower(extID)
				if seen[key] {
					continue
				}
				seen[key] = true
				if sess := parseFile(fp, extID, "", false, opts); sess != nil && !beforeSince(sess, opts.SinceMillis) {
					out = append(out, *sess)
				}
			}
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

func parseFile(fp, extID, parentID string, subagent bool, opts sources.ScanOpts) *contract.Session {
	if extID == "" {
		return nil
	}
	fileMS := sources.FileMTimeMS(fp)
	fileTime := timeFromMS(float64(fileMS))
	fileTS := timeString(fileTime)
	b := newBuilder(opts.Attribution, opts.Diagnostics, extID, parentID, subagent, fileTS, fileTime)
	lines := 0
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(m map[string]any) bool {
		if lines >= maxMessagesPerSes {
			opts.Diagnostics.AddCount("message-limit-reached", 1, "additional codebuddy records skipped")
			return false
		}
		lines++
		b.processRecord(m)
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
	fileTime    time.Time
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	turns       []contract.Turn
	calls       map[string]callMeta
	lastCall    callMeta
	seenCalls   map[string]bool
	lastModel   string
	startTime   time.Time
	endTime     time.Time
	hasStart    bool
	hasEnd      bool
	sawContent  bool
	seq         int
	toolCalls   int
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, parentID string, subagent bool, fileTS string, fileTime time.Time) *builder {
	subAgentID := ""
	if subagent {
		subAgentID = extID
	}
	return &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, extID),
		extID:       extID,
		parentID:    parentID,
		subAgentID:  subAgentID,
		scanPrompts: !subagent,
		fileTS:      fileTS,
		fileTime:    fileTime,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
	}
}

func (b *builder) observeTime(t time.Time) {
	if t.IsZero() {
		return
	}
	if !b.hasStart || t.Before(b.startTime) {
		b.startTime = t
		b.hasStart = true
	}
	if !b.hasEnd || t.After(b.endTime) {
		b.endTime = t
		b.hasEnd = true
	}
}

func (b *builder) recordTime(m map[string]any) time.Time {
	if t := timeFromAny(m["timestamp"]); !t.IsZero() {
		b.observeTime(t)
		return t
	}
	if b.hasEnd {
		return b.endTime
	}
	if b.hasStart {
		return b.startTime
	}
	return b.fileTime
}

func (b *builder) eventTS(t time.Time) string {
	if !t.IsZero() {
		return t.UTC().Format(time.RFC3339)
	}
	if b.hasStart {
		return b.startTime.UTC().Format(time.RFC3339)
	}
	return b.fileTS
}

func (b *builder) processRecord(m map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(anyString(m["type"])))
	ts := b.recordTime(m)
	switch typ {
	case "message":
		b.processMessage(m, ts)
	case "function_call":
		b.processFunctionCall(m, ts)
	case "function_call_result":
		b.processFunctionResult(m, ts)
	case "reasoning", "summary", "ai-title", "custom-title", "topic", "turn-metrics", "file-history-snapshot", "session-meta":
		// Reasoning and compaction summaries are never scanned or emitted.
		if typ == "session-meta" {
			if model := strings.TrimSpace(anyString(m["model"])); model != "" {
				b.lastModel = model
			}
		}
	default:
		// Unknown/openai response item types are ignored forward-compatibly.
	}
}

func (b *builder) processMessage(m map[string]any, ts time.Time) {
	role := strings.ToLower(strings.TrimSpace(anyString(m["role"])))
	content := m["content"]
	switch role {
	case "user":
		texts := userPromptTexts(content)
		text := strings.TrimSpace(strings.Join(texts, "\n"))
		if text == "" {
			return
		}
		if !realUserRecord(m) {
			// Plumbing, injected reminders, compact prompts, teammate/internal
			// turns, and sidechain records are not human prompts.
			return
		}
		b.sawContent = true
		if b.scanPrompts && !isSystemText(text) {
			b.prompts.ScanText(text)
		}
	case "assistant":
		if text := contentText(content); strings.TrimSpace(text) != "" {
			b.sawContent = true
		}
		if model := strings.TrimSpace(anyString(m["model"])); model != "" {
			b.lastModel = model
		}
		if pd, ok := m["providerData"].(map[string]any); ok {
			if model := strings.TrimSpace(anyString(pd["model"])); model != "" {
				b.lastModel = model
			}
		}
	}
}

func realUserRecord(m map[string]any) bool {
	if asBool(m["isMeta"]) || asBool(m["isCompactInternal"]) || asBool(m["isCompacted"]) ||
		asBool(m["isSummary"]) || asBool(m["isSidechain"]) {
		return false
	}
	if strings.TrimSpace(anyString(m["compactType"])) != "" {
		return false
	}
	if _, has := m["teammateMessage"]; has && m["teammateMessage"] != nil {
		if s, ok := m["teammateMessage"].(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	if pd, ok := m["providerData"].(map[string]any); ok {
		if asBool(pd["skipRun"]) {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(anyString(pd["agent"])), "compact") {
			return false
		}
	}
	return true
}

func userPromptTexts(content any) []string {
	var out []string
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) != "" {
			out = append(out, c)
		}
	case []any:
		for _, raw := range c {
			item, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(anyString(item["type"])))
			if typ != "" && typ != "input_text" && typ != "text" {
				continue
			}
			text := anyString(item["text"])
			if strings.TrimSpace(text) == "" || isInjectedText(text) {
				continue
			}
			out = append(out, text)
		}
	case map[string]any:
		if s := anyString(c["text"]); strings.TrimSpace(s) != "" && !isInjectedText(s) {
			out = append(out, s)
		}
	}
	return out
}

func isInjectedText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	for _, prefix := range []string{
		"<command-name>", "<system-reminder>", "<local-command-stdout>",
		"<teammate-message>", "<task-notification>", "<task-notification",
		"<system_reminder", "<local-command", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func (b *builder) processFunctionCall(m map[string]any, ts time.Time) {
	name := strings.TrimSpace(anyString(m["name"]))
	if name == "" {
		b.diag.AddCount("malformed-tool-calls", 1, "codebuddy function call missing name")
		return
	}
	callID := strings.TrimSpace(anyString(m["callId"]))
	if callID == "" {
		callID = fmtCallID(b.seq)
	}
	rawInput := cbArgsInput(m["arguments"])
	b.addCall(name, callID, rawInput, ts)
}

func (b *builder) processFunctionResult(m map[string]any, ts time.Time) {
	b.sawContent = true
	callID := strings.TrimSpace(anyString(m["callId"]))
	meta, ok := b.calls[callID]
	if !ok && callID != "" {
		meta, ok = b.calls[strings.ToLower(callID)]
	}
	if !ok {
		name := strings.TrimSpace(anyString(m["name"]))
		if name == "" {
			name = "tool"
		}
		kind, class, _, _ := sources.Classify(name, "")
		meta = callMeta{tool: name, kind: kind, class: class, callID: callID}
	}
	var exitCode *int
	var duration *int64
	if out, ok := m["output"].(map[string]any); ok {
		for _, key := range []string{"exit_code", "exitCode", "returncode", "return_code"} {
			if code, ok := signedInt(out[key]); ok {
				v := code
				exitCode = &v
				break
			}
		}
		if exitCode == nil {
			if code, ok := exitCodeFromText(outputText(out)); ok {
				exitCode = &code
			}
		}
	} else if out, ok := m["output"].(string); ok {
		if code, ok := exitCodeFromText(out); ok {
			exitCode = &code
		}
	} else if out, ok := m["output"].([]any); ok {
		if code, ok := exitCodeFromText(outputBlocksText(out)); ok {
			exitCode = &code
		}
	}
	for _, key := range []string{"durationMs", "duration_ms"} {
		if raw, ok := anyFloatOK(m[key]); ok && raw >= 0 {
			ms := int64(math.Round(raw))
			if ms <= 31_536_000_000 {
				duration = &ms
				break
			}
		}
	}
	b.addResult(meta, callID, ts, exitCode, duration)
}

func exitCodeFromText(text string) (int, bool) {
	all := exitCodeRe.FindAllStringSubmatch(text, -1)
	if len(all) == 0 {
		return 0, false
	}
	i, err := strconv.Atoi(strings.TrimSpace(all[len(all)-1][1]))
	if err != nil {
		return 0, false
	}
	return i, true
}

func outputText(out map[string]any) string {
	if s := anyString(out["text"]); s != "" {
		return s
	}
	if blocks, ok := out["content"].([]any); ok {
		return outputBlocksText(blocks)
	}
	if s := anyString(out["content"]); s != "" {
		return s
	}
	return ""
}

func outputBlocksText(blocks []any) string {
	var parts []string
	for _, raw := range blocks {
		switch item := raw.(type) {
		case string:
			parts = append(parts, item)
		case map[string]any:
			if s := anyString(item["text"]); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func (b *builder) addCall(name, callID, rawInput string, ts time.Time) {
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
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	kind, class, input, signals := sources.Classify(name, rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "records", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          b.eventTS(ts),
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
	b.calls[key] = meta
	b.lastCall = meta
}

func (b *builder) addResult(meta callMeta, callID string, ts time.Time, exitCode *int, duration *int64) {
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
		EventID:    sources.EventID(b.sessionID, "records", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         b.eventTS(ts),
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
	ts := b.fileTS
	if b.hasEnd {
		ts = b.endTime.UTC().Format(time.RFC3339)
	} else if b.hasStart {
		ts = b.startTime.UTC().Format(time.RFC3339)
	}
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:    "session_rollup",
		TS:        ts,
		ModelSlug: redact.Cap(redact.Text(b.lastModel), 200),
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	b.turns = []contract.Turn{rollup}
}

func (b *builder) finalize() *contract.Session {
	if len(b.turns) == 0 {
		return nil
	}
	started, ended := "", ""
	if b.hasStart {
		started = b.startTime.UTC().Format(time.RFC3339)
	}
	if b.hasEnd {
		ended = b.endTime.UTC().Format(time.RFC3339)
	}
	if started == "" {
		started = b.fileTS
	}
	if ended == "" {
		ended = started
	}
	if started == "" || ended == "" {
		b.diag.AddCount("malformed-session-header", 1, "codebuddy session timestamp missing")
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
		Turns:             b.turns,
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

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, raw := range t {
			if item, ok := raw.(map[string]any); ok {
				typ := strings.ToLower(strings.TrimSpace(anyString(item["type"])))
				if typ != "" && typ != "output_text" && typ != "input_text" && typ != "text" {
					continue
				}
				if s := anyString(item["text"]); s != "" {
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

func cbArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return cbArgsInput(m)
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

func fmtCallID(seq int) string {
	return "codebuddy:call:" + strconv.Itoa(seq)
}

func timeFromAny(v any) time.Time {
	switch t := v.(type) {
	case float64:
		return timeFromMS(float64(t))
	case int64:
		return timeFromMS(float64(t))
	case int:
		return timeFromMS(float64(t))
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return timeFromMS(f)
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC()
			}
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return timeFromMS(f)
		}
	}
	return time.Time{}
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

func timeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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
	}
	return 0, false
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
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
