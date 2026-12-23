// Package factorydroid reads Factory Droid CLI session transcripts stored as
// JSONL under ~/.factory/sessions (or FACTORY_HOME / FACTORY_HOME_OVERRIDE):
//
//   - sessions/<projectKey>/<sessionId>.jsonl with sibling
//     <sessionId>.settings.json (also legacy flat sessions/<id>.jsonl and
//     sessions/btw/<id>.jsonl).
//
// Each transcript starts with a session_start header, followed by message
// records whose content blocks are Claude-style (text, thinking, tool_use,
// tool_result). Token usage is not in the transcript; it lives in the sibling
// settings file as cumulative tokenUsage counters, emitted as one session
// rollup turn. Prompt-secret scanning is limited to human user prompts
// (excluding tool results, hidden visibility messages, system reminders, and
// subagent task prompts); tool output and reasoning are never emitted.
package factorydroid

import (
	"encoding/json"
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

const slug = "factory-droid"

const (
	maxTranscriptFiles = 2000
	maxActions         = 5000
	maxSettingsBytes   = 1024 * 1024
	maxDurationMS      = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("factory-droid.sessions") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("factory-droid.sessions") {
		files := listTranscriptFiles(root, opts.Diagnostics)
		for _, fp := range files {
			sess := scanTranscriptFile(fp, opts)
			if sess == nil {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func listTranscriptFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	addFile := func(path string) bool {
		if len(out) >= maxTranscriptFiles {
			diag.AddCount("transcript-file-limit-reached", 1, "additional factory-droid transcripts skipped")
			return false
		}
		out = append(out, path)
		return true
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() {
			if strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				addFile(filepath.Join(root, name))
			}
			continue
		}
		if !entry.Type().IsDir() {
			continue
		}
		subEntries, err := os.ReadDir(filepath.Join(root, name))
		if err != nil {
			continue
		}
		for _, sub := range subEntries {
			if !sub.Type().IsRegular() {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(sub.Name()), ".jsonl") {
				continue
			}
			if !addFile(filepath.Join(root, name, sub.Name())) {
				return out
			}
		}
	}
	return out
}

type droidUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

type droidSettings struct {
	modelProvider string
	modelSlug     string
	usage         *droidUsage
}

type callMeta struct {
	name      string
	kind      string
	class     string
	startedAt time.Time
	hasStart  bool
}

type transcriptParser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	fallbackID string
	fileTS     string

	headerSeen bool
	extID      string
	startedTS  string
	lastTS     string
	parentID   string
	subAgent   bool
	scanPrompt bool

	modelProvider string
	modelSlug     string
	calls         map[string]callMeta
	seenCalls     map[string]bool
	seenResults   map[string]bool
	actions       []contract.ActionEvent
	prompts       *sources.PromptScanner
	seq           int
	toolCalls     int
	sawMessage    bool
}

func scanTranscriptFile(fp string, opts sources.ScanOpts) *contract.Session {
	stem := strings.TrimSuffix(filepath.Base(fp), ".jsonl")
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	p := &transcriptParser{
		attr:        opts.Attribution,
		diag:        opts.Diagnostics,
		fallbackID:  stem,
		fileTS:      fileTS,
		scanPrompt:  true,
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
		prompts:     sources.NewPromptScanner(),
	}
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	settings := readSettings(strings.TrimSuffix(fp, ".jsonl")+".settings.json", opts.Diagnostics)
	if settings.modelProvider != "" {
		p.modelProvider = settings.modelProvider
	}
	if settings.modelSlug != "" {
		p.modelSlug = settings.modelSlug
	}
	if !p.headerSeen || strings.TrimSpace(p.extID) == "" {
		opts.Diagnostics.AddCount("malformed-session-header", 1, "factory-droid session header missing or invalid")
		return nil
	}
	if !p.sawMessage && settings.usage == nil {
		return nil
	}
	startedISO := firstNonEmpty(p.startedTS, p.lastTS, fileTS)
	endedISO := firstNonEmpty(p.lastTS, p.startedTS, fileTS, startedISO)
	if startedISO == "" {
		return nil
	}
	if endedISO == "" {
		endedISO = startedISO
	}
	usage := settings.usage
	var input, output, cacheRead, cacheWrite int64
	if usage != nil {
		input, output, cacheRead, cacheWrite = usage.input, usage.output, usage.cacheRead, usage.cacheWrite
	}
	toolCount := p.toolCalls
	sess := contract.Session{
		SessionID:         sources.SessionID(slug, p.extID),
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         startedISO,
		EndedAt:           endedISO,
		Turns: []contract.Turn{{
			TurnID:           "session_rollup",
			TS:               endedISO,
			ModelProvider:    redact.Cap(p.modelProvider, 200),
			ModelSlug:        redact.Cap(p.modelSlug, 200),
			InputTokens:      input,
			OutputTokens:     output,
			CacheReadTokens:  cacheRead,
			CacheWriteTokens: cacheWrite,
			ToolCallCount:    &toolCount,
		}},
		Actions:       p.actions,
		PromptSecrets: p.prompts.Hits(),
	}
	if p.parentID != "" && p.parentID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.parentID)
	}
	if p.subAgent {
		sess.SubAgentID = redact.Cap(p.extID, 200)
	}
	return &sess
}

func (p *transcriptParser) consume(rec map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	ts := tsFromAny(rec["timestamp"])
	if ts == "" {
		ts = tsFromAny(rec["time"])
	}
	if ts != "" {
		if p.startedTS == "" {
			p.startedTS = ts
		}
		p.lastTS = ts
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.startedTS, p.fileTS)
	switch typ {
	case "session_start":
		if p.headerSeen {
			return
		}
		p.headerSeen = true
		id := strings.TrimSpace(sources.Str(rec, "id"))
		if id == "" {
			id = strings.TrimSpace(sources.Str(rec, "sessionId"))
		}
		if id == "" {
			id = strings.TrimSpace(p.fallbackID)
		}
		p.extID = id
		if p.startedTS == "" {
			if headerTS := tsFromAny(rec["createdAt"]); headerTS != "" {
				p.startedTS = headerTS
				p.lastTS = headerTS
			}
		}
		if calling := strings.TrimSpace(sources.Str(rec, "callingSessionId")); calling != "" {
			p.parentID = parentExternalID(calling)
			p.subAgent = true
			p.scanPrompt = false
		} else {
			for _, key := range []string{"parent", "parentSession", "parentSessionId", "parent_id"} {
				if parent := strings.TrimSpace(sources.Str(rec, key)); parent != "" {
					p.parentID = parentExternalID(parent)
					break
				}
			}
		}
	case "message":
		if !p.headerSeen || p.extID == "" {
			return
		}
		msg := sources.Sub(rec, "message")
		if msg == nil || eventTS == "" {
			return
		}
		p.sawMessage = true
		p.handleMessage(msg, eventTS)
	}
}

func (p *transcriptParser) handleMessage(msg map[string]any, eventTS string) {
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	visibility := strings.ToLower(strings.TrimSpace(sources.Str(msg, "visibility")))
	if model := firstNonEmpty(sources.Str(msg, "model"), sources.Str(msg, "modelId")); model != "" {
		p.modelSlug = model
	}
	blocks := messageBlocks(msg["content"])
	if role == "user" && p.scanPrompt {
		p.maybeScanPrompt(blocks, visibility)
	}
	for _, block := range blocks {
		bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
		if bt == "" {
			bt = "text"
		}
		switch bt {
		case "tool_use":
			p.handleToolUse(block, eventTS)
		case "tool_result":
			p.handleToolResult(block, eventTS)
		}
	}
}

func (p *transcriptParser) maybeScanPrompt(blocks []map[string]any, visibility string) {
	if visibility == "user_only" || visibility == "llm_only" {
		return
	}
	for _, block := range blocks {
		if strings.EqualFold(strings.TrimSpace(sources.Str(block, "type")), "tool_result") {
			return
		}
	}
	for _, block := range blocks {
		bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
		if bt != "" && bt != "text" {
			continue
		}
		text := sources.Str(block, "text")
		if text != "" && !isSystemText(text) {
			p.prompts.ScanText(text)
		}
	}
}

func (p *transcriptParser) handleToolUse(block map[string]any, eventTS string) {
	if len(p.actions) >= maxActions {
		return
	}
	callID := strings.TrimSpace(sources.Str(block, "id"))
	name := strings.TrimSpace(sources.Str(block, "name"))
	if name == "" {
		return
	}
	if callID != "" && p.seenCalls[callID] {
		return
	}
	rawInput := droidInput(block["input"])
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID(), "messages", p.seq),
		SessionID:   p.sessionID(),
		Seq:         p.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
	}
	if callID != "" {
		a.ToolCallID = redact.Cap(callID, 200)
		p.seenCalls[callID] = true
		started, _ := time.Parse(time.RFC3339, eventTS)
		p.calls[callID] = callMeta{name: name, kind: kind, class: class, startedAt: started, hasStart: !started.IsZero()}
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	p.actions = append(p.actions, a)
	p.seq++
	p.toolCalls++
}

func (p *transcriptParser) handleToolResult(block map[string]any, eventTS string) {
	if len(p.actions) >= maxActions {
		return
	}
	callID := strings.TrimSpace(sources.Str(block, "tool_use_id"))
	if callID == "" {
		callID = strings.TrimSpace(sources.Str(block, "toolUseId"))
	}
	if callID == "" || p.seenResults[callID] {
		return
	}
	meta, ok := p.calls[callID]
	if !ok {
		return
	}
	p.seenResults[callID] = true
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(p.sessionID(), "messages", p.seq),
		SessionID: p.sessionID(),
		Seq:       p.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	a.ToolCallID = redact.Cap(callID, 200)
	if meta.hasStart {
		if ended, err := time.Parse(time.RFC3339, eventTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d >= 0 && d <= maxDurationMS {
				v := d
				a.DurationMS = &v
			}
		}
	}
	if v, ok := intField(block["exitCode"]); ok {
		a.ExitCode = &v
	} else if v, ok := intField(block["exit_code"]); ok {
		a.ExitCode = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *transcriptParser) sessionID() string {
	if p.extID == "" {
		return ""
	}
	return sources.SessionID(slug, p.extID)
}

func messageBlocks(content any) []map[string]any {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": v}}
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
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

func classifyToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "execute", "script":
		return "Bash"
	case "create":
		return "Write"
	case "str_replace", "strreplace", "applypatch", "apply_patch", "multiedit":
		return "Edit"
	case "ls":
		return "Glob"
	default:
		return name
	}
}

func droidInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil {
			if primary := sources.PrimaryInput(obj); primary != "" {
				return primary
			}
			return raw
		}
		return raw
	case map[string]any:
		if primary := sources.PrimaryInput(t); primary != "" {
			return primary
		}
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
		return ""
	default:
		return ""
	}
}

func readSettings(fp string, diag *sources.Diagnostics) droidSettings {
	var out droidSettings
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("settings-file-unreadable", 1, "factory-droid settings file could not be read")
		}
		return out
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		diag.AddCount("settings-file-unreadable", 1, "factory-droid settings file could not be read")
		return out
	}
	data, err := sources.ReadFileBounded(fp, maxSettingsBytes)
	if err != nil {
		diag.AddCount("settings-file-unreadable", 1, "factory-droid settings file could not be read")
		return out
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-settings-json", 1, "factory-droid settings file is malformed")
		return out
	}
	out.modelSlug = strings.TrimSpace(sources.Str(raw, "model"))
	out.modelProvider = strings.TrimSpace(sources.Str(raw, "provider"))
	if out.modelProvider == "" {
		out.modelProvider = strings.TrimSpace(sources.Str(raw, "providerLock"))
	}
	usageMap := sources.Sub(raw, "tokenUsage")
	if usageMap == nil {
		if childMap := sources.Sub(raw, "childInclusiveTokenUsageBySessionId"); len(childMap) == 0 {
			usageMap = sources.Sub(raw, "inclusiveTokenUsage")
		}
	}
	if usageMap != nil {
		u := &droidUsage{
			input:      nonNeg(numField(usageMap, "inputTokens", "input_tokens")),
			output:     nonNeg(numField(usageMap, "outputTokens", "output_tokens")),
			cacheRead:  nonNeg(numField(usageMap, "cacheReadTokens", "cache_read_tokens")),
			cacheWrite: nonNeg(numField(usageMap, "cacheCreationTokens", "cache_creation_tokens")),
		}
		out.usage = u
	}
	return out
}

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				if n >= 0 {
					return int64(n)
				}
			case int64:
				return n
			case int:
				return int64(n)
			case json.Number:
				if i, err := n.Int64(); err == nil {
					return i
				}
			}
		}
	}
	return 0
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func intField(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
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

func tsFromAny(v any) string {
	switch t := v.(type) {
	case string:
		return sources.NormalizeTS(t)
	case float64:
		if t <= 0 {
			return ""
		}
		return sources.NormalizeTS(t)
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			return time.UnixMilli(t).UTC().Format(time.RFC3339)
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return tsFromAny(i)
		}
		if f, err := t.Float64(); err == nil {
			return tsFromAny(f)
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimSuffix(raw, ".jsonl")
	return raw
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
