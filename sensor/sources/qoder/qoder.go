// Package qoder reads Qoder CLI per-project session JSONL transcripts under
// ${QODER_CONFIG_DIR:-~/.qoder}/projects/<encoded-project>/<session-uuid>.jsonl.
//
// Records are Claude-Code-shaped user/assistant/progress lines with message
// content blocks. Prompt-secret scanning is limited to visible human user text
// blocks (sidechain/subagent turns, meta/compaction records, injected
// reminder/command prefixes, reasoning, assistant text, and tool output are
// excluded). Assistant tool_use blocks become classified actions with call IDs;
// following tool_result blocks pair by tool_use_id with derived durations and
// text-derived shell exit codes. The parser is slug-scoped to qoder and does
// not alter Claude Code ingestion.
package qoder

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

const (
	slug            = "qoder"
	maxTurns        = 2000
	maxActions      = 5000
	maxDurationMS   = 31_536_000_000
	maxCallsPerTurn = 40
)

var exitCodeRe = regexp.MustCompile(`(?mi)^Exit Code:\s*(-?\d+)\s*$`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("qoder.projects") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	for _, root := range paths.ResolveAll("qoder.projects") {
		for _, fp := range sources.WalkJSONL(root, false, 2000) {
			if !regularFile(fp) {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			if sess := parseFile(fp, opts.Attribution, opts.Diagnostics); sess != nil && !beforeSince(sess, opts.SinceMillis) {
				out = append(out, *sess)
			}
		}
	}
	return out, nil
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type rawCall struct {
	id    string
	name  string
	input string
}

type callMeta struct {
	name   string
	kind   string
	class  string
	callID string
}

type resultMeta struct {
	ts      time.Time
	isError bool
	exit    *int
	durMS   *int64
}

type turnAgg struct {
	turn     contract.Turn
	calls    []rawCall
	provider string
	callTime time.Time
}

type builder struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	turns      map[string]*turnAgg
	turnOrder  []string
	results    map[string]resultMeta
	prompts    *sources.PromptScanner
	actions    []contract.ActionEvent
	seq        int
	startedAt  string
	endedAt    string
	gitBranch  string
	lastTS     time.Time
	sawContent bool
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	b := &builder{
		attr:    attr,
		diag:    diag,
		turns:   map[string]*turnAgg{},
		results: map[string]resultMeta{},
		prompts: sources.NewPromptScanner(),
	}
	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		b.processRecord(m)
		return true
	})
	if b.extID == "" {
		b.extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
	}
	if b.extID == "" {
		return nil
	}
	b.sessionID = sources.SessionID(slug, b.extID)
	if b.startedAt == "" {
		if ms := sources.FileMTimeMS(fp); ms > 0 {
			ts := time.UnixMilli(ms).UTC().Format(time.RFC3339)
			b.startedAt, b.endedAt = ts, ts
		}
	}
	if b.startedAt == "" || len(b.turnOrder) == 0 {
		diag.AddCount("malformed-session-header", 1, "qoder session timestamp or usage turns missing")
		return nil
	}
	b.emitActions()
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	turns := make([]contract.Turn, 0, len(b.turnOrder))
	for _, key := range b.turnOrder {
		if len(turns) >= maxTurns {
			break
		}
		agg := b.turns[key]
		if agg == nil {
			continue
		}
		tc := len(agg.calls)
		t := agg.turn
		t.ToolCallCount = &tc
		turns = append(turns, t)
	}
	if len(turns) == 0 {
		return nil
	}
	ended := b.endedAt
	if ended == "" {
		ended = b.startedAt
	}
	if ended < b.startedAt {
		ended = b.startedAt
	}
	return &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         b.startedAt,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
}

func (b *builder) processRecord(m map[string]any) {
	if b.extID == "" {
		b.extID = strings.TrimSpace(sources.Str(m, "sessionId"))
	}
	if b.gitBranch == "" {
		b.gitBranch = strings.TrimSpace(sources.Str(m, "gitBranch"))
	}
	tsText := sources.NormalizeTS(m["timestamp"])
	ts, tsOK := parseTimeValue(m["timestamp"])
	if tsText != "" {
		if b.startedAt == "" {
			b.startedAt = tsText
		}
		b.endedAt = tsText
	}
	if tsOK && !ts.IsZero() {
		b.lastTS = ts
	}
	typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	switch typ {
	case "user":
		b.processUser(m, ts)
	case "assistant":
		b.processAssistant(m, tsText, ts)
	default:
		// progress/system/queue-operation/other record types carry no transcript prompt.
	}
}

func (b *builder) processUser(m map[string]any, ts time.Time) {
	msg := sources.Sub(m, "message")
	if msg == nil {
		return
	}
	content := msg["content"]
	if isRealUserRecord(m) {
		texts := userPromptTexts(content)
		text := strings.TrimSpace(strings.Join(texts, "\n"))
		if text != "" {
			b.sawContent = true
			b.prompts.ScanText(text)
		}
	}
	// tool_result blocks are output, never prompt text; collect pairing metadata.
	if blocks, ok := content.([]any); ok {
		for _, raw := range blocks {
			block, ok := raw.(map[string]any)
			if !ok || strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) != "tool_result" {
				continue
			}
			id := strings.TrimSpace(sources.Str(block, "tool_use_id"))
			if id == "" {
				id = strings.TrimSpace(sources.Str(block, "toolUseId"))
			}
			if id == "" {
				continue
			}
			res := resultMeta{ts: ts, isError: asBool(block["is_error"]) || asBool(block["isError"])}
			if code, ok := exitCodeFromContent(block["content"]); ok {
				res.exit = &code
			}
			if rawMs, ok := anyFloatOK(block["durationMs"]); ok && rawMs >= 0 && rawMs <= maxDurationMS {
				v := int64(math.Round(rawMs))
				res.durMS = &v
			}
			b.results[id] = res
		}
	}
	b.sawContent = true
}

func (b *builder) processAssistant(m map[string]any, tsText string, ts time.Time) {
	msg := sources.Sub(m, "message")
	if msg == nil {
		return
	}
	calls := collectCalls(msg["content"])
	usage := sources.Sub(msg, "usage")
	if usage == nil {
		// Assistant records without usage still contribute model identity/actions
		// only when they carry tool calls; otherwise ignore streaming noise.
		if len(calls) == 0 {
			return
		}
	}
	key := strings.TrimSpace(sources.Str(m, "requestId"))
	if key == "" {
		key = strings.TrimSpace(sources.Str(m, "uuid"))
	}
	if key == "" || tsText == "" {
		return
	}
	provider := "anthropic"
	if strings.HasPrefix(sources.Str(msg, "id"), "msg_bdrk_") {
		provider = "anthropic-bedrock"
	}
	agg, ok := b.turns[key]
	if !ok {
		agg = &turnAgg{callTime: ts, turn: contract.Turn{TS: tsText}}
		b.turns[key] = agg
		b.turnOrder = append(b.turnOrder, key)
	}
	if tsText != "" && (agg.turn.TS == "" || (!ts.IsZero() && ts.Before(agg.callTime))) {
		agg.turn.TS = tsText
		agg.callTime = ts
	}
	agg.provider = provider
	if usage != nil {
		agg.turn = contract.Turn{
			TurnID:           redact.Cap(key, 200),
			TS:               agg.turn.TS,
			ModelProvider:    provider,
			ModelSlug:        sources.Str(msg, "model"),
			InputTokens:      sources.Num(usage, "input_tokens"),
			OutputTokens:     sources.Num(usage, "output_tokens"),
			CacheReadTokens:  sources.Num(usage, "cache_read_input_tokens"),
			CacheWriteTokens: sources.Num(usage, "cache_creation_input_tokens"),
		}
	}
	if len(calls) > len(agg.calls) {
		agg.calls = calls
	}
	b.sawContent = true
}

func (b *builder) emitActions() {
	for _, key := range b.turnOrder {
		agg := b.turns[key]
		if agg == nil {
			continue
		}
		for _, rc := range agg.calls {
			if len(b.actions) >= maxActions {
				return
			}
			callID := strings.TrimSpace(rc.id)
			if callID == "" {
				callID = fmtCallID(b.seq)
			}
			kind, class, input, signals := sources.Classify(rc.name, rc.input)
			a := contract.ActionEvent{
				EventID:     sources.EventID(b.sessionID, "messages", b.seq),
				SessionID:   b.sessionID,
				TurnID:      agg.turn.TurnID,
				Seq:         b.seq,
				TS:          agg.turn.TS,
				ToolName:    redact.Cap(rc.name, 200),
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
				EventType:   contract.DefaultEventType(kind),
				ToolCallID:  redact.Cap(callID, 200),
				SourceType:  "artifact",
				Confidence:  "high",
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
			b.actions = append(b.actions, a)
			b.seq++
			if res, ok := b.results[callID]; ok && len(b.actions) < maxActions {
				eventType := "tool.result"
				if kind == "bash" {
					eventType = "command.result"
				}
				resultTS := agg.turn.TS
				if ts := formatTime(res.ts); ts != "" {
					resultTS = ts
				}
				r := contract.ActionEvent{
					EventID:    sources.EventID(b.sessionID, "messages", b.seq),
					SessionID:  b.sessionID,
					TurnID:     agg.turn.TurnID,
					Seq:        b.seq,
					TS:         resultTS,
					ToolName:   redact.Cap(rc.name, 200),
					Kind:       kind,
					ToolClass:  class,
					EventType:  eventType,
					ToolCallID: redact.Cap(callID, 200),
					SourceType: "artifact",
					Confidence: "high",
				}
				if res.exit != nil {
					v := *res.exit
					r.ExitCode = &v
				}
				if res.durMS != nil {
					v := *res.durMS
					r.DurationMS = &v
				} else if !agg.callTime.IsZero() && !res.ts.IsZero() && !res.ts.Before(agg.callTime) {
					ms := res.ts.Sub(agg.callTime).Milliseconds()
					if ms >= 0 && ms <= maxDurationMS {
						r.DurationMS = &ms
					}
				}
				b.actions = append(b.actions, r)
				b.seq++
			}
		}
	}
}

// ── content and prompt gating ───────────────────────────────────────

func isRealUserRecord(m map[string]any) bool {
	if asBool(m["isSidechain"]) || asBool(m["isMeta"]) || asBool(m["isCompactSummary"]) || asBool(m["isCompacted"]) {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "compactType")) != "" {
		return false
	}
	if _, has := m["teammateMessage"]; has && m["teammateMessage"] != nil {
		if s, ok := m["teammateMessage"].(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	return true
}

func userPromptTexts(content any) []string {
	var out []string
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) != "" && !isInjectedText(c) {
			out = append(out, c)
		}
	case []any:
		for _, raw := range c {
			item, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" && !isInjectedText(s) {
					out = append(out, s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
			if typ != "" && typ != "text" && typ != "input_text" {
				continue
			}
			if asBool(item["synthetic"]) {
				continue
			}
			text := sources.Str(item, "text")
			if strings.TrimSpace(text) == "" || isInjectedText(text) {
				continue
			}
			out = append(out, text)
		}
	}
	return out
}

func isInjectedText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	for _, prefix := range []string{
		"<command-name>", "<system-reminder>", "<local-command-stdout>",
		"<teammate-message>", "<task-notification>", "<system_reminder",
		"<local-command", "[request interrupted", "[system:",
		"[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func collectCalls(content any) []rawCall {
	arr, ok := content.([]any)
	if !ok {
		return nil
	}
	var out []rawCall
	for _, raw := range arr {
		block, ok := raw.(map[string]any)
		if !ok || strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) != "tool_use" {
			continue
		}
		name := sources.Str(block, "name")
		if name == "" {
			continue
		}
		id := strings.TrimSpace(sources.Str(block, "id"))
		out = append(out, rawCall{id: id, name: name, input: qoderArgsInput(block["input"])})
		if len(out) >= maxCallsPerTurn {
			break
		}
	}
	return out
}

func qoderArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return qoderArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		if s := sources.PrimaryInput(t); s != "" {
			return s
		}
		for _, key := range []string{"cmd", "commandline", "shell_command", "file"} {
			if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		if len(t) > 0 {
			if b, err := json.Marshal(t); err == nil {
				return string(b)
			}
		}
	}
	return ""
}

func exitCodeFromContent(content any) (int, bool) {
	text := contentText(content)
	if text == "" {
		return 0, false
	}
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

func contentText(v any) string {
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

func fmtCallID(seq int) string {
	return "qoder:call:" + strconv.Itoa(seq)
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

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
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
