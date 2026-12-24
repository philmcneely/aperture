// Package windsurf reads Windsurf Cascade JSONL transcripts written by the
// post_cascade_response_with_transcript hook under
// ~/.windsurf/transcripts/<trajectory-id>.jsonl (with a legacy-style
// ~/.codeium/windsurf/transcripts fallback).
//
// Each line is a JSON object with a step type and status plus type-specific
// data (`user_input`, `planner_response`, `code_action`, and tool/command/file
// step variants). The transcript carries no verified token counters, so each
// session emits one rollup turn (with model when present and tool-call count).
// User prompt text is prompt-secret scanned; planner responses, code/file
// contents, command output, search results, and rules are never emitted.
// Encrypted ~/.codeium/windsurf/cascade/*.pb stores and state.vscdb are
// intentionally not decoded.
package windsurf

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "windsurf"

const (
	maxSessions = 2000
	maxActions  = 5000
	maxTurns    = 2000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("windsurf.transcripts") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range paths.ResolveAll("windsurf.transcripts") {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			extID := strings.TrimSpace(strings.TrimSuffix(name, filepath.Ext(name)))
			if extID == "" || strings.HasPrefix(extID, ".") {
				continue
			}
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional windsurf transcripts skipped")
				return out, nil
			}
			count++
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			fp := filepath.Join(root, name)
			if !regularFile(fp) {
				continue
			}
			sess := parseTranscript(fp, extID, opts)
			if sess == nil || seen[key] || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[key] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type callMeta struct {
	name      string
	kind      string
	class     string
	callID    string
	startedAt time.Time
	hasStart  bool
}

type parser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	fileTS     string
	fileTime   time.Time
	prompts    *sources.PromptScanner
	actions    []contract.ActionEvent
	turns      []contract.Turn
	calls      map[string]callMeta
	lastCall   callMeta
	startTime  time.Time
	endTime    time.Time
	hasTS      bool
	lastTime   time.Time
	lastTS     string
	model      string
	lineSeq    int
	seq        int
	toolCalls  int
	sawContent bool
	sawRecord  bool
	sawLine    bool
}

func parseTranscript(fp, externalID string, opts sources.ScanOpts) *contract.Session {
	fileTime := time.Time{}
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTime = time.UnixMilli(ms).UTC()
		fileTS = fileTime.Format(time.RFC3339)
	}
	p := &parser{
		attr:      opts.Attribution,
		diag:      opts.Diagnostics,
		sessionID: sources.SessionID(slug, externalID),
		extID:     externalID,
		fileTS:    fileTS,
		fileTime:  fileTime,
		prompts:   sources.NewPromptScanner(),
		calls:     map[string]callMeta{},
	}
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	return p.finalize()
}

func (p *parser) consume(rec map[string]any) {
	p.lineSeq++
	p.sawLine = true
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" {
		return
	}
	p.sawRecord = true
	data, nested := stepData(rec, typ)
	if model := extractModel(rec, data); model != "" {
		p.model = model
	}
	recordTime, ts, hasTime := p.observeTime(rec, data)
	if !hasTime {
		recordTime = p.lastTime
		ts = firstNonEmpty(p.lastTS, p.fileTS)
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.fileTS)

	switch {
	case isUserInputType(typ):
		prompt := firstText(data, "user_response", "user_input", "prompt", "text", "message", "content")
		if prompt == "" {
			prompt = firstText(rec, "user_response", "prompt", "text", "message", "content")
		}
		prompt = strings.TrimSpace(prompt)
		if prompt == "" {
			return
		}
		p.sawContent = true
		if !isSystemText(prompt) {
			p.prompts.ScanText(prompt)
		}
	case typ == "planner_response" || strings.Contains(typ, "planner_response"):
		if firstText(data, "response", "text", "message", "content") != "" {
			p.sawContent = true
		}
		p.consumeToolCallArrays(data, recordTime, eventTS)
		if nested {
			p.consumeToolCallArrays(rec, recordTime, eventTS)
		}
	case isToolResultType(typ, data):
		p.consumeToolResult(data, typ, recordTime, eventTS)
	case typ == "code_action" || strings.Contains(typ, "code_action"):
		p.consumeCodeAction(typ, data, recordTime, eventTS)
	default:
		p.consumeGenericAction(typ, data, recordTime, eventTS)
	}
}

func stepData(rec map[string]any, typ string) (map[string]any, bool) {
	if v, ok := rec[typ]; ok {
		if m, ok := v.(map[string]any); ok {
			return m, true
		}
	}
	if v, ok := rec["step"]; ok {
		if m, ok := v.(map[string]any); ok {
			return m, true
		}
	}
	return rec, false
}

func (p *parser) observeTime(rec, data map[string]any) (time.Time, string, bool) {
	for _, m := range []map[string]any{rec, data} {
		for _, key := range []string{"timestamp", "created_at", "createdAt", "time", "ts", "completed_at", "completedAt", "started_at", "startedAt"} {
			if v, ok := m[key]; ok {
				if t, ok := parseTimestamp(v); ok {
					ts := t.Format(time.RFC3339)
					if !p.hasTS || t.Before(p.startTime) {
						p.startTime = t
					}
					if !p.hasTS || t.After(p.endTime) {
						p.endTime = t
					}
					p.hasTS = true
					p.lastTime = t
					p.lastTS = ts
					return t, ts, true
				}
			}
		}
	}
	return time.Time{}, "", false
}

func parseTimestamp(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UTC(), true
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			return epochTime(n)
		}
	case float64:
		return epochTime(t)
	case int:
		return epochTime(float64(t))
	case int64:
		return epochTime(float64(t))
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return epochTime(f)
		}
	}
	return time.Time{}, false
}

func epochTime(n float64) (time.Time, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return time.Time{}, false
	}
	if n < 1e12 {
		sec := int64(n)
		nsec := int64((n - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	}
	return time.UnixMilli(int64(n)).UTC(), true
}

func isUserInputType(typ string) bool {
	return typ == "user_input" || typ == "user_message" ||
		strings.Contains(typ, "user_input") || strings.Contains(typ, "user_message")
}

func isToolResultType(typ string, data map[string]any) bool {
	if strings.Contains(typ, "tool_result") || strings.Contains(typ, "tool_call_result") || typ == "result" {
		return true
	}
	if strings.HasSuffix(typ, "_result") || strings.HasSuffix(typ, "result") {
		if firstText(data, "tool_call_id", "toolCallId", "call_id", "callId") != "" ||
			firstText(data, "tool_name", "toolName", "name") != "" {
			return true
		}
	}
	return false
}

func extractModel(rec, data map[string]any) string {
	for _, m := range []map[string]any{rec, data} {
		if model := firstText(m, "model", "model_id", "modelId", "model_name", "modelName", "selected_model", "selectedModel"); model != "" {
			return strings.TrimSpace(model)
		}
	}
	return ""
}

func (p *parser) consumeToolCallArrays(data map[string]any, recordTime time.Time, eventTS string) {
	for _, key := range []string{"tool_calls", "toolCalls"} {
		raw, ok := data[key]
		if !ok || raw == nil {
			continue
		}
		arr, ok := raw.([]any)
		if !ok {
			p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool_calls field is not an array")
			continue
		}
		for _, item := range arr {
			call, ok := item.(map[string]any)
			if !ok {
				p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool call entry is not an object")
				continue
			}
			name := firstText(call, "name", "tool_name", "toolName")
			if name == "" {
				p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool call missing name")
				continue
			}
			callID := firstText(call, "call_id", "callId", "id", "tool_call_id", "toolCallId")
			rawArgs := firstPresent(call, "args", "arguments", "input", "parameters", "params")
			p.addCall(name, callID, argsInput(rawArgs, name), recordTime, eventTS, actionExtra{})
		}
	}
}

func (p *parser) consumeCodeAction(typ string, data map[string]any, recordTime time.Time, eventTS string) {
	path := firstText(data, "path", "file_path", "filePath", "target_file", "filename", "file", "target_path")
	callID := firstText(data, "id", "call_id", "callId", "tool_call_id")
	if path == "" {
		duration := durationFromData(data)
		if duration == nil && recordTime.IsZero() {
			return
		}
	}
	p.sawContent = true
	p.addCall(firstNonEmpty(typ, "code_action"), callID, path, recordTime, eventTS, actionExtra{durationMS: durationFromData(data)})
}

func (p *parser) consumeToolResult(data map[string]any, typ string, recordTime time.Time, eventTS string) {
	callID := firstText(data, "tool_call_id", "toolCallId", "call_id", "callId", "id")
	fallbackName := firstText(data, "tool_name", "toolName", "name")
	extra := actionExtra{exitCode: exitCodeFromData(data), durationMS: durationFromData(data)}
	p.addResult(callID, fallbackName, recordTime, eventTS, extra)
}

func (p *parser) consumeGenericAction(typ string, data map[string]any, recordTime time.Time, eventTS string) {
	callID := firstText(data, "tool_call_id", "toolCallId", "call_id", "callId", "id")
	extra := actionExtra{exitCode: exitCodeFromData(data), durationMS: durationFromData(data)}

	if strings.Contains(typ, "command") || strings.Contains(typ, "terminal") || strings.Contains(typ, "shell") ||
		hasAnyKey(data, "command", "command_line", "commandLine", "cmd", "shell_command") {
		command := firstText(data, "command", "command_line", "commandLine", "cmd", "shell_command", "input")
		if command == "" {
			command = argsInput(firstPresent(data, "args", "arguments"), typ)
		}
		if command != "" {
			p.addCall(typ, callID, command, recordTime, eventTS, extra)
			return
		}
	}

	if strings.Contains(typ, "mcp") || strings.Contains(typ, "tool_call") || strings.Contains(typ, "tool_use") ||
		firstText(data, "tool_name", "toolName") != "" {
		name := firstNonEmpty(firstText(data, "tool_name", "toolName", "name"), typ)
		raw := firstPresent(data, "arguments", "args", "input", "parameters", "params")
		input := argsInput(raw, name)
		if input == "" {
			input = firstText(data, "command", "command_line", "path", "file_path", "filePath", "url", "query", "pattern", "description")
		}
		if name != "" && (input != "" || strings.Contains(typ, "mcp") || strings.Contains(typ, "tool_")) {
			p.addCall(name, callID, input, recordTime, eventTS, extra)
			return
		}
	}

	if strings.Contains(typ, "web") || strings.Contains(typ, "fetch") || strings.Contains(typ, "url") ||
		strings.Contains(typ, "browse") || hasAnyKey(data, "url", "uri") {
		input := firstText(data, "url", "uri", "query", "prompt", "input")
		if input == "" {
			input = argsInput(firstPresent(data, "args", "arguments"), typ)
		}
		if input != "" {
			p.addCall(typ, callID, input, recordTime, eventTS, extra)
			return
		}
	}

	if strings.Contains(typ, "search") || strings.Contains(typ, "grep") || strings.Contains(typ, "find") ||
		strings.Contains(typ, "list") || strings.Contains(typ, "glob") {
		input := firstText(data, "query", "pattern", "regex", "path", "file_path", "filePath", "directory", "dir", "input")
		if input == "" {
			input = argsInput(firstPresent(data, "args", "arguments"), typ)
		}
		if input != "" {
			p.addCall(typ, callID, input, recordTime, eventTS, extra)
			return
		}
	}

	if strings.Contains(typ, "read") || strings.Contains(typ, "write") || strings.Contains(typ, "edit") ||
		strings.Contains(typ, "replace") || strings.Contains(typ, "patch") || strings.Contains(typ, "delete") ||
		strings.Contains(typ, "view") || strings.Contains(typ, "open") || strings.Contains(typ, "create") ||
		strings.Contains(typ, "file") || hasAnyKey(data, "path", "file_path", "filePath", "target_file", "filename") {
		path := firstText(data, "path", "file_path", "filePath", "target_file", "filename", "file", "target_path", "directory", "dir", "input")
		if path == "" {
			path = argsInput(firstPresent(data, "args", "arguments"), typ)
		}
		if path != "" {
			p.addCall(typ, callID, path, recordTime, eventTS, extra)
			return
		}
	}
}

type actionExtra struct {
	exitCode   *int
	durationMS *int64
}

func (p *parser) addCall(name, callID, rawInput string, recordTime time.Time, eventTS string, extra actionExtra) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmt.Sprintf("ws:call:%d", p.seq)
	}
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID,
		startedAt: recordTime, hasStart: !recordTime.IsZero(),
	}
	p.calls[callID] = meta
	p.lastCall = meta
	p.toolCalls++
	p.sawContent = true
	if len(p.actions) >= maxActions {
		return
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID:   p.sessionID,
		Seq:         p.seq,
		TS:          eventTS,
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
	applyExtra(&a, extra)
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *parser) addResult(callID, fallbackName string, recordTime time.Time, eventTS string, extra actionExtra) {
	callID = strings.TrimSpace(callID)
	meta, ok := p.calls[callID]
	if !ok {
		if callID == "" && p.lastCall.name != "" {
			meta = p.lastCall
		} else {
			name := strings.TrimSpace(fallbackName)
			if name == "" {
				name = "tool"
			}
			kind, class, _, _ := sources.Classify(classifyToolName(name), "")
			meta = callMeta{name: name, kind: kind, class: class, callID: callID}
		}
	}
	p.sawContent = true
	if len(p.actions) >= maxActions {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID: p.sessionID,
		Seq:       p.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	if meta.callID != "" {
		a.ToolCallID = redact.Cap(meta.callID, 200)
	}
	if extra.durationMS == nil && meta.hasStart && !recordTime.IsZero() && !recordTime.Before(meta.startedAt) {
		if ms := recordTime.Sub(meta.startedAt).Milliseconds(); ms >= 0 && ms <= 31_536_000_000 {
			v := ms
			extra.durationMS = &v
		}
	}
	applyExtra(&a, extra)
	p.actions = append(p.actions, a)
	p.seq++
}

func applyExtra(a *contract.ActionEvent, extra actionExtra) {
	if extra.exitCode != nil {
		v := *extra.exitCode
		a.ExitCode = &v
	}
	if extra.durationMS != nil {
		v := *extra.durationMS
		a.DurationMS = &v
	}
}

func (p *parser) finalize() *contract.Session {
	if !p.sawRecord {
		if p.sawLine {
			p.diag.AddCount("malformed-session-header", 1, "windsurf transcript has no typed steps")
		}
		return nil
	}
	if !p.sawContent {
		return nil
	}
	started, ended := p.fileTS, p.fileTS
	if p.hasTS {
		started = p.startTime.UTC().Format(time.RFC3339)
		ended = p.endTime.UTC().Format(time.RFC3339)
	}
	if started == "" && ended == "" {
		p.diag.AddCount("malformed-session-header", 1, "windsurf session timestamp missing")
		return nil
	}
	if started == "" {
		started = ended
	}
	if ended == "" {
		ended = started
	}
	if ended < started {
		ended = started
	}
	model := strings.TrimSpace(p.model)
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            ended,
		ModelProvider: providerForModel(model),
		ModelSlug:     cleanModel(model),
	}
	if p.toolCalls > 0 {
		tc := p.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := p.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         p.sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     p.prompts.Hits(),
	}
}

// ── field extraction helpers ────────────────────────────────────────

func firstText(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := textValue(v); s != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func textValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			switch item := item.(type) {
			case string:
				if item != "" {
					parts = append(parts, item)
				}
			case map[string]any:
				if s := firstText(item, "text", "content"); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := firstText(t, "text", "content", "response", "value"); s != "" {
			return s
		}
	}
	return ""
}

func firstPresent(m map[string]any, keys ...string) any {
	if m == nil {
		return nil
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			return v
		}
	}
	return nil
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, key := range keys {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func argsInput(v any, toolName string) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			return argsInput(m, toolName)
		}
		var scalar string
		if json.Unmarshal([]byte(raw), &scalar) == nil {
			if s := strings.TrimSpace(scalar); s != "" {
				return s
			}
		}
		return raw
	case map[string]any:
		if len(t) == 0 {
			return ""
		}
		if s := firstText(t, "command", "command_line", "commandLine", "cmd",
			"file_path", "filePath", "target_file", "path", "filename", "file",
			"url", "uri", "query", "pattern", "prompt", "description", "input"); s != "" {
			return s
		}
		if s := patchPath(t); s != "" {
			return s
		}
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
		return ""
	default:
		return ""
	}
}

func patchPath(args map[string]any) string {
	for _, key := range []string{"patch", "input", "diff"} {
		v, ok := args[key]
		if !ok {
			continue
		}
		text, ok := v.(string)
		if !ok {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: "} {
				if strings.HasPrefix(line, prefix) {
					if path := strings.TrimSpace(strings.TrimPrefix(line, prefix)); path != "" {
						return path
					}
				}
			}
		}
	}
	return ""
}

func exitCodeFromData(m map[string]any) *int {
	if m == nil {
		return nil
	}
	for _, key := range []string{"exit_code", "exitCode"} {
		if v, ok := m[key]; ok {
			if code, ok := signedInt(v); ok {
				return &code
			}
		}
	}
	for _, key := range []string{"output", "result", "text"} {
		switch v := m[key].(type) {
		case string:
			if code, ok := exitCodeFromText(v); ok {
				return &code
			}
		case map[string]any:
			for _, ck := range []string{"exit_code", "exitCode"} {
				if raw, ok := v[ck]; ok {
					if code, ok := signedInt(raw); ok {
						return &code
					}
				}
			}
		}
	}
	return nil
}

func exitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
		for _, key := range []string{"exit_code", "exitCode"} {
			if code, ok := signedInt(m[key]); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func durationFromData(m map[string]any) *int64 {
	if m == nil {
		return nil
	}
	for _, key := range []string{"duration_ms", "durationMs"} {
		if v, ok := m[key]; ok {
			if n, ok := nonNegInt(v); ok && n <= 31_536_000_000 {
				return &n
			}
		}
	}
	return nil
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
		return 0, false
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
	}
	return 0, false
}

func nonNegInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < 0 || n > 9_007_199_254_740_991 {
			return 0, false
		}
		return int64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i, true
		}
	}
	return 0, false
}

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "mcp__") || l == "mcp" {
		return name
	}
	switch {
	case strings.Contains(l, "command") || strings.Contains(l, "terminal") || strings.Contains(l, "shell") ||
		l == "bash" || l == "exec" || l == "execute" || l == "run":
		return "Bash"
	case l == "code_action" || strings.Contains(l, "code_action") ||
		strings.Contains(l, "write") || strings.Contains(l, "create_file") || strings.Contains(l, "save_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch") || strings.Contains(l, "delete"):
		return "Edit"
	case strings.Contains(l, "web") || strings.Contains(l, "fetch") || strings.Contains(l, "url") || strings.Contains(l, "browse"):
		return "FetchURL"
	case strings.Contains(l, "list") || strings.Contains(l, "glob"):
		return "Glob"
	case strings.Contains(l, "search") || strings.Contains(l, "grep") || strings.Contains(l, "find"):
		return "Grep"
	case strings.Contains(l, "read") || strings.Contains(l, "view") || strings.Contains(l, "open") || l == "cat":
		return "Read"
	default:
		return name
	}
}

func providerForModel(model string) string {
	l := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gemini"):
		return "google"
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai"
	case strings.HasPrefix(l, "grok"):
		return "xai"
	case strings.HasPrefix(l, "muse"):
		return "meta"
	default:
		return ""
	}
}

func cleanModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	return redact.Cap(redact.Text(model), 200)
}

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"<system-reminder", "<system_reminder", "<local-command", "[request interrupted"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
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
