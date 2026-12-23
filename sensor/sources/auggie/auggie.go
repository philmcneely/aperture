// Package auggie reads Auggie (Augment Code CLI) session stores:
//
//   - Auggie 1.x keeps Pi-format session tree JSONL files under
//     ~/.augment/sessions-v2 (or AUGGIE_CODING_AGENT_DIR / AUGMENT_HOME),
//     one .jsonl per session grouped by working folder. Those reuse the Pi
//     session parser with the auggie tool slug.
//   - Auggie 0.x keeps legacy conversation JSON files under
//     ~/.augment/sessions/<conversationId>.json with chatHistory exchanges,
//     response_nodes (tool_use/token_usage) and tool_result_node entries.
//
// Prompt-secret scanning applies to user prompts (1.x message text, legacy
// request_message); assistant text, thinking, tool results, and shell output
// are never scanned or emitted.
package auggie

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
	"github.com/aperture-security/aperture/sensor/sources/pi"
)

const slug = "auggie"

const (
	maxLegacyFiles     = 1000
	maxLegacyJSONBytes = 16 * 1024 * 1024
	maxActions         = 5000
	maxDurationMS      = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	return paths.Resolve("auggie.sessions-v2") != "" || paths.Resolve("auggie.sessions") != ""
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("auggie.sessions-v2") {
		for _, fp := range sources.WalkJSONL(root, false, 1000) {
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := pi.ParseSessionFile(fp, slug, opts.Attribution, opts.Diagnostics)
			if sess == nil || beforeSince(sess, opts.SinceMillis) || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	for _, root := range paths.ResolveAll("auggie.sessions") {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		count := 0
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".json") {
				continue
			}
			if count >= maxLegacyFiles {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional auggie legacy sessions skipped")
				break
			}
			count++
			sess := parseLegacyFile(filepath.Join(root, name), opts)
			if sess == nil || beforeSince(sess, opts.SinceMillis) || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

// ── legacy 0.x JSON sessions ────────────────────────────────────────

type callMeta struct {
	name      string
	kind      string
	class     string
	startedAt time.Time
	hasStart  bool
}

type legacyParser struct {
	attr      contract.Attribution
	diag      *sources.Diagnostics
	fallback  string
	fileTS    string
	extID     string
	parentID  string
	createdTS string
	modified  string
	firstTS   string
	lastTS    string
	provider  string
	modelSlug string
	turns     []contract.Turn
	actions   []contract.ActionEvent
	calls     map[string]callMeta
	seenCalls map[string]bool
	seenRes   map[string]bool
	prompts   *sources.PromptScanner
	seq       int
	toolCalls int
}

func parseLegacyFile(fp string, opts sources.ScanOpts) *contract.Session {
	stem := strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	data, err := sources.ReadFileBounded(fp, maxLegacyJSONBytes)
	if err != nil {
		opts.Diagnostics.AddCount("session-file-unreadable", 1, "auggie legacy session file could not be read")
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		opts.Diagnostics.AddCount("malformed-session-json", 1, "auggie legacy session JSON is malformed")
		return nil
	}
	p := &legacyParser{
		attr:      opts.Attribution,
		diag:      opts.Diagnostics,
		fallback:  stem,
		fileTS:    fileTS,
		calls:     map[string]callMeta{},
		seenCalls: map[string]bool{},
		seenRes:   map[string]bool{},
		prompts:   sources.NewPromptScanner(),
	}
	p.extID = strings.TrimSpace(sources.Str(raw, "sessionId"))
	if p.extID == "" {
		p.extID = strings.TrimSpace(stem)
	}
	for _, key := range []string{"parentSessionId", "parent_session_id", "parentSession", "forkedFrom"} {
		if parent := strings.TrimSpace(sources.Str(raw, key)); parent != "" {
			p.parentID = parentExternalID(parent)
			break
		}
	}
	p.createdTS = tsFromAny(raw["created"])
	p.modified = tsFromAny(raw["modified"])
	agentState := sources.Sub(raw, "agentState")
	if agentState != nil {
		p.modelSlug = strings.TrimSpace(sources.Str(agentState, "modelId"))
		p.provider = firstNonEmpty(
			strings.TrimSpace(sources.Str(agentState, "provider")),
			strings.TrimSpace(sources.Str(agentState, "modelProvider")),
		)
	}
	if p.modelSlug == "" {
		p.modelSlug = strings.TrimSpace(sources.Str(raw, "model"))
	}
	if p.provider == "" {
		p.provider = strings.TrimSpace(sources.Str(raw, "provider"))
	}
	if history, ok := raw["chatHistory"].([]any); ok {
		for _, item := range history {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p.consumeExchange(entry)
		}
	}
	return p.finalize()
}

func (p *legacyParser) sessionID() string {
	if p.extID == "" {
		return ""
	}
	return sources.SessionID(slug, p.extID)
}

func (p *legacyParser) consumeExchange(item map[string]any) {
	ex := sources.Sub(item, "exchange")
	if ex == nil {
		return
	}
	ts := firstNonEmpty(
		tsFromAny(item["finishedAt"]),
		tsFromAny(ex["timestamp"]),
		p.lastTS,
		p.createdTS,
		p.fileTS,
	)
	if ts != "" {
		if p.firstTS == "" {
			p.firstTS = ts
		}
		p.lastTS = ts
	}
	if ts == "" {
		return
	}
	if prompt := sources.ContentText(ex["request_message"]); strings.TrimSpace(prompt) != "" && !isSystemText(prompt) {
		p.prompts.ScanText(prompt)
	}
	model := strings.TrimSpace(sources.Str(ex, "model_id"))
	if model == "" {
		model = p.modelSlug
	}
	if reqNodes, ok := ex["request_nodes"].([]any); ok {
		for _, item := range reqNodes {
			node, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tr := sources.Sub(node, "tool_result_node")
			if tr == nil {
				if strings.EqualFold(strings.TrimSpace(sources.Str(node, "type")), "tool_result") {
					tr = node
				} else {
					continue
				}
			}
			callID := firstNonEmpty(strings.TrimSpace(sources.Str(tr, "tool_use_id")), strings.TrimSpace(sources.Str(tr, "toolUseId")))
			p.addResult(callID, tr, ts)
		}
	}
	var input, output, cacheRead, cacheWrite int64
	hasUsage := false
	var toolCallsInExchange int
	if nodes, ok := ex["response_nodes"].([]any); ok {
		for _, item := range nodes {
			node, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if tu := sources.Sub(node, "tool_use"); tu != nil {
				name := firstNonEmpty(strings.TrimSpace(sources.Str(tu, "tool_name")), strings.TrimSpace(sources.Str(tu, "name")))
				callID := firstNonEmpty(strings.TrimSpace(sources.Str(tu, "tool_use_id")), strings.TrimSpace(sources.Str(tu, "id")))
				if name != "" {
					inputText := auggieInput(tu["input_json"], tu["input"])
					p.addCall(name, callID, inputText, ts)
					toolCallsInExchange++
				}
			}
			if usage := sources.Sub(node, "token_usage"); usage != nil {
				hasUsage = true
				input += nonNeg(numField(usage, "input_tokens", "inputTokens", "input"))
				output += nonNeg(numField(usage, "output_tokens", "outputTokens", "output"))
				cacheRead += nonNeg(numField(usage, "cache_read_input_tokens", "cacheReadInputTokens", "cacheRead"))
				cacheWrite += nonNeg(numField(usage, "cache_creation_input_tokens", "cacheCreationInputTokens", "cacheWrite"))
			}
		}
	}
	if hasUsage || toolCallsInExchange > 0 || strings.TrimSpace(sources.Str(ex, "response_text")) != "" {
		turnID := strings.TrimSpace(sources.Str(ex, "request_id"))
		if turnID == "" {
			turnID = fmtTurnID(len(p.turns))
		}
		p.turns = append(p.turns, contract.Turn{
			TurnID:           redact.Cap(turnID, 200),
			TS:               ts,
			ModelProvider:    redact.Cap(p.provider, 200),
			ModelSlug:        redact.Cap(model, 200),
			InputTokens:      input,
			OutputTokens:     output,
			CacheReadTokens:  cacheRead,
			CacheWriteTokens: cacheWrite,
		})
	}
}

func (p *legacyParser) addCall(name, callID, input, eventTS string) {
	if len(p.actions) >= maxActions {
		return
	}
	if callID != "" && p.seenCalls[callID] {
		return
	}
	kind, class, redacted, signals := sources.Classify(auggieToolClass(name), input)
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID(), "messages", p.seq),
		SessionID:   p.sessionID(),
		Seq:         p.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       redacted,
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
		a.TargetHost = sources.TargetHost(redacted)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(redacted)
	}
	p.actions = append(p.actions, a)
	p.seq++
	p.toolCalls++
}

func (p *legacyParser) addResult(callID string, details map[string]any, eventTS string) {
	if len(p.actions) >= maxActions || callID == "" || p.seenRes[callID] {
		return
	}
	meta, ok := p.calls[callID]
	if !ok {
		return
	}
	p.seenRes[callID] = true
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
	if v, ok := intField(details["exit_code"]); ok {
		a.ExitCode = &v
	} else if v, ok := intField(details["exitCode"]); ok {
		a.ExitCode = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

func (p *legacyParser) finalize() *contract.Session {
	if p.extID == "" {
		p.diag.AddCount("malformed-session-header", 1, "auggie legacy session id missing")
		return nil
	}
	started := firstNonEmpty(p.createdTS, p.firstTS, p.lastTS, p.fileTS)
	ended := firstNonEmpty(p.modified, p.lastTS, p.firstTS, p.fileTS, started)
	if p.lastTS > ended {
		ended = p.lastTS
	}
	if started == "" {
		return nil
	}
	if ended == "" {
		ended = started
	}
	turns := p.turns
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: redact.Cap(p.provider, 200),
			ModelSlug:     redact.Cap(p.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         p.sessionID(),
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           p.actions,
		PromptSecrets:     p.prompts.Hits(),
	}
	if p.parentID != "" && p.parentID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.parentID)
	}
	return &sess
}

func auggieToolClass(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "launch-process", "launch_process", "bash", "shell", "execute", "exec":
		return "Bash"
	case "view", "read":
		return "Read"
	case "str-replace-editor", "str_replace_editor", "str_replace", "edit":
		return "Edit"
	case "save-file", "save_file", "create-file", "create_file", "write":
		return "Write"
	case "codebase-retrieval", "codebase_retrieval":
		return "Grep"
	case "remove-files", "remove_files":
		return "Write"
	default:
		return name
	}
}

func auggieInput(rawJSON, rawInput any) string {
	if s, ok := rawJSON.(string); ok && strings.TrimSpace(s) != "" {
		var obj map[string]any
		if json.Unmarshal([]byte(s), &obj) == nil {
			if primary := sources.PrimaryInput(obj); primary != "" {
				return primary
			}
			return strings.TrimSpace(s)
		}
		return strings.TrimSpace(s)
	}
	switch v := rawInput.(type) {
	case map[string]any:
		if primary := sources.PrimaryInput(v); primary != "" {
			return primary
		}
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return ""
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

func fmtTurnID(n int) string {
	return "turn_" + strconv.Itoa(n)
}

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				return int64(n)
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
	raw = strings.TrimSuffix(raw, ".json")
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
