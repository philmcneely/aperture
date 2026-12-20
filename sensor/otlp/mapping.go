package otlp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

// MapOptions controls deterministic timestamp fallback.
type MapOptions struct {
	Now func() time.Time
}

// MapResult is the normalized output of one OTLP logs request.
type MapResult struct {
	Sessions []contract.Session
	Accepted int
	Skipped  int
}

type attrMap map[string]value

func buildAttrMap(groups ...[]keyValue) attrMap {
	out := attrMap{}
	for _, group := range groups {
		for _, kv := range group {
			out[kv.Key] = kv.Value
		}
	}
	return out
}

func (a attrMap) get(keys ...string) (value, bool) {
	for _, key := range keys {
		if v, ok := a[key]; ok {
			return v, true
		}
	}
	return value{}, false
}

func scalarString(v value) string {
	switch v.Kind {
	case valueString:
		return v.Str
	case valueInt:
		return strconv.FormatInt(v.Int, 10)
	case valueDouble:
		return strconv.FormatFloat(v.Double, 'f', -1, 64)
	case valueBool:
		if v.Bool {
			return "true"
		}
		return "false"
	case valueBytes:
		return v.Str
	default:
		return ""
	}
}

func (a attrMap) str(keys ...string) string {
	for _, key := range keys {
		if v, ok := a[key]; ok {
			if s := scalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func (a attrMap) hasAny(keys ...string) bool {
	for _, key := range keys {
		if _, ok := a[key]; ok {
			return true
		}
	}
	return false
}

func valueToAny(v value, depth int) any {
	if depth > 8 {
		return "..."
	}
	switch v.Kind {
	case valueString:
		return v.Str
	case valueBool:
		return v.Bool
	case valueInt:
		return v.Int
	case valueDouble:
		return v.Double
	case valueBytes:
		return v.Str
	case valueArray:
		out := make([]any, 0, len(v.Array))
		for _, item := range v.Array {
			out = append(out, valueToAny(item, depth+1))
		}
		return out
	case valueKV:
		out := make(map[string]any, len(v.KV))
		for _, item := range v.KV {
			out[item.Key] = valueToAny(item.Value, depth+1)
		}
		return out
	default:
		return nil
	}
}

func valueText(v value, max int) string {
	var s string
	switch v.Kind {
	case valueString, valueInt, valueDouble, valueBool, valueBytes:
		s = scalarString(v)
	case valueArray, valueKV:
		if raw, err := json.Marshal(valueToAny(v, 0)); err == nil {
			s = string(raw)
		}
	}
	return redact.Cap(s, max)
}

func attrInt(a attrMap, keys ...string) (int64, bool) {
	for _, key := range keys {
		v, ok := a[key]
		if !ok {
			continue
		}
		switch v.Kind {
		case valueInt:
			return v.Int, true
		case valueDouble:
			if v.Double >= math.MinInt64 && v.Double <= math.MaxInt64 {
				return int64(v.Double), true
			}
		case valueString:
			if n, err := strconv.ParseInt(strings.TrimSpace(v.Str), 10, 64); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.':
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == ' ' || r == '/' || r == ':' || r == '@':
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-._")
	if len(out) > 80 {
		out = out[:80]
	}
	if out == "" {
		return "otlp"
	}
	return out
}

func lookupSlug(a attrMap) string {
	for _, key := range []string{"service.name", "gen_ai.system", "gen_ai.provider.name", "telemetry.sdk.name"} {
		if s := a.str(key); s != "" {
			return slugify(s)
		}
	}
	return "otlp"
}

func lookupAgentID(a attrMap, toolSlug string) string {
	if s := a.str("gen_ai.agent.id", "gen_ai.agent.name", "aperture.actor.id", "agent.id", "actor.id"); s != "" {
		if v := strings.TrimSpace(redact.Cap(redact.Text(s), 200)); v != "" {
			return v
		}
	}
	return toolSlug + ":otlp"
}

func normalizeTraceID(s string) string {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	isHex := func(v string) bool {
		if v == "" || len(v) > 64 {
			return false
		}
		for _, r := range v {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				return false
			}
		}
		return true
	}
	if isHex(lower) && (len(lower) == 16 || len(lower) == 32 || len(lower) == 64) {
		return lower
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) > 0 && len(b) <= 32 {
			return hex.EncodeToString(b)
		}
	}
	return strings.TrimSpace(redact.Cap(redact.Text(raw), 64))
}

func recordTime(rec logRecord, now time.Time) time.Time {
	ns := rec.TimeUnixNano
	if ns == 0 {
		ns = rec.ObservedTimeUnixNano
	}
	if ns > 0 && ns <= math.MaxInt64 {
		t := time.Unix(0, int64(ns)).UTC()
		if t.Year() >= 1970 && t.Year() <= 9999 {
			return t
		}
	}
	return now.UTC()
}

var eventNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:/-]{2,99}$`)

func looksLikeEventName(s string) bool {
	s = strings.TrimSpace(s)
	if !eventNameRe.MatchString(s) {
		return false
	}
	return strings.ContainsAny(s, "._:/")
}

func eventNameFor(rec logRecord, attrs attrMap) string {
	if s := strings.TrimSpace(rec.EventName); s != "" {
		return strings.ToLower(s)
	}
	if s := attrs.str("event.name", "event_name"); s != "" {
		return strings.ToLower(strings.TrimSpace(s))
	}
	if rec.Body != nil && rec.Body.Kind == valueString && looksLikeEventName(rec.Body.Str) {
		return strings.ToLower(strings.TrimSpace(rec.Body.Str))
	}
	return ""
}

func containsAny(s string, values ...string) bool {
	for _, v := range values {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func isInferenceOperation(op string) bool {
	if op == "" {
		return false
	}
	switch op {
	case "chat", "text_completion", "generate_content", "embeddings", "invoke_model", "responses", "conversation":
		return true
	}
	return containsAny(op, "chat", "completion", "embedding", "inference", "generate_content", "invoke_model")
}

func isInferenceEvent(name string) bool {
	return containsAny(name, "inference", "chat", ".completion", "text_completion", ".llm", "gen_ai.client")
}

func isResultEvent(name, op string, attrs attrMap) bool {
	if containsAny(name, "result", "response", "complete", "finish") || containsAny(op, "result") {
		return true
	}
	return attrs.hasAny("gen_ai.tool.call.result", "gen_ai.tool.result", "tool.result", "tool.output", "gen_ai.tool.call.output")
}

func toolInputValue(attrs attrMap) string {
	for _, key := range []string{"command", "gen_ai.tool.call.command", "tool.command", "process.command_line"} {
		if v, ok := attrs[key]; ok {
			if s := valueText(v, 8000); s != "" {
				return s
			}
		}
	}
	for _, key := range []string{
		"gen_ai.tool.call.arguments", "gen_ai.tool.arguments", "tool.arguments",
		"tool.input", "gen_ai.tool.input", "arguments", "input",
	} {
		v, ok := attrs[key]
		if !ok {
			continue
		}
		if v.Kind == valueKV {
			for _, kv := range v.KV {
				if strings.EqualFold(kv.Key, "command") || strings.EqualFold(kv.Key, "cmd") {
					if s := valueText(kv.Value, 8000); s != "" {
						return s
					}
				}
			}
		}
		if s := valueText(v, 8000); s != "" {
			return s
		}
	}
	return ""
}

func hostFromValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		return redact.Cap(redact.Text(sources.TargetHost(s)), 253)
	}
	if i := strings.IndexAny(s, "/?# "); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.Count(s, ":") == 1 {
		if i := strings.LastIndex(s, ":"); i >= 0 {
			s = s[:i]
		}
	}
	s = strings.Trim(s, "[]")
	if s == "" || len(s) > 253 {
		return ""
	}
	return redact.Cap(redact.Text(s), 253)
}

func targetHostFor(attrs attrMap, input string) string {
	for _, key := range []string{"server.address", "net.peer.name", "http.host", "url.host", "target.host", "gen_ai.tool.call.host"} {
		if s := attrs.str(key); s != "" {
			if h := hostFromValue(s); h != "" {
				return h
			}
		}
	}
	for _, key := range []string{"url.full", "url", "http.url"} {
		if s := attrs.str(key); s != "" {
			if h := hostFromValue(s); h != "" {
				return h
			}
		}
	}
	return redact.Cap(sources.TargetHost(input), 253)
}

func targetPathFor(attrs attrMap, input string) string {
	for _, key := range []string{"file.path", "file_path", "target.path", "path", "gen_ai.tool.call.path"} {
		if s := attrs.str(key); s != "" {
			return redact.Cap(redact.Text(s), 1024)
		}
	}
	for _, key := range []string{"gen_ai.tool.call.arguments", "tool.arguments", "tool.input", "arguments"} {
		v, ok := attrs[key]
		if !ok || v.Kind != valueKV {
			continue
		}
		for _, kv := range v.KV {
			if strings.EqualFold(kv.Key, "file_path") || strings.EqualFold(kv.Key, "path") || strings.EqualFold(kv.Key, "file") {
				if s := valueText(kv.Value, 1024); s != "" {
					return redact.Cap(redact.Text(s), 1024)
				}
			}
		}
	}
	if p := sources.TargetPath(input); p != "" {
		return redact.Cap(redact.Text(p), 1024)
	}
	return ""
}

func appendSignal(signals []string, signal string) []string {
	if signal == "" {
		return signals
	}
	for _, s := range signals {
		if s == signal {
			return signals
		}
	}
	if len(signals) >= 8 {
		return signals
	}
	return append(signals, signal)
}

func validDecision(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow", "deny", "ask", "hold", "block":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func validDialect(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "posix", "powershell", "cmd":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func stableHash(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return prefix + hex.EncodeToString(sum[:16])
}

func sessionExternalID(attrs attrMap, traceID, toolSlug string, ts time.Time) string {
	for _, key := range []string{"gen_ai.conversation.id", "session.id", "gen_ai.session.id", "aperture.session.id", "conversation.id"} {
		if s := attrs.str(key); s != "" {
			return redact.Cap(redact.Text(s), 200)
		}
	}
	if traceID != "" {
		return redact.Cap("trace-"+traceID, 200)
	}
	return redact.Cap(fmt.Sprintf("otlp-%s-%s", toolSlug, ts.UTC().Format("2006010215")), 200)
}

type sessionBuilder struct {
	session    contract.Session
	start, end time.Time
	turnSeen   map[string]bool
}

func (sb *sessionBuilder) touch(ts time.Time) {
	if sb.start.IsZero() || ts.Before(sb.start) {
		sb.start = ts
		sb.session.StartedAt = ts.UTC().Format(time.RFC3339Nano)
	}
	if sb.end.IsZero() || ts.After(sb.end) {
		sb.end = ts
		sb.session.EndedAt = ts.UTC().Format(time.RFC3339Nano)
	}
}

func (sb *sessionBuilder) addTurn(turn contract.Turn) {
	if turn.TurnID == "" || sb.turnSeen[turn.TurnID] {
		return
	}
	sb.turnSeen[turn.TurnID] = true
	sb.session.Turns = append(sb.session.Turns, turn)
}

type mapper struct {
	now         time.Time
	sessions    map[string]*sessionBuilder
	occurrences map[string]int
	result      MapResult
}

func newMapper(opts MapOptions) *mapper {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	return &mapper{now: now, sessions: map[string]*sessionBuilder{}, occurrences: map[string]int{}}
}

func (m *mapper) eventID(base string) string {
	n := m.occurrences[base]
	m.occurrences[base] = n + 1
	return stableHash("evt_", base, strconv.Itoa(n))[:36]
}

func (m *mapper) sessionFor(externalID, toolSlug, agentID, subAgentID string, ts time.Time, attrs attrMap) *sessionBuilder {
	sessionID := sources.SessionID(toolSlug, externalID)
	if sb, ok := m.sessions[sessionID]; ok {
		if sb.session.SubAgentID == "" && subAgentID != "" {
			sb.session.SubAgentID = subAgentID
		}
		return sb
	}
	local := sources.LocalAttribution(toolSlug)
	local.ToolSlug = toolSlug
	local.AgentID = agentID
	sess := contract.Session{
		SessionID: sessionID, ExternalSessionID: externalID, Attribution: local,
		StartedAt: ts.UTC().Format(time.RFC3339Nano),
		Turns:     []contract.Turn{}, Actions: []contract.ActionEvent{},
		SubAgentID: subAgentID, Tags: []string{"source:otlp"},
	}
	if parent := attrs.str("gen_ai.parent.conversation.id", "parent.session.id", "parent.conversation.id"); parent != "" {
		sess.ParentSessionID = sources.SessionID(toolSlug, redact.Cap(redact.Text(parent), 200))
	}
	if tree := attrs.str("gen_ai.session.tree_id", "session.tree_id"); tree != "" {
		sess.SessionTreeID = redact.Cap(redact.Text(tree), 200)
	}
	if repo := attrs.str("vcs.repository.url.full", "vcs.repository.url", "git.repo.remote"); repo != "" {
		sess.RepoRemote = redact.Cap(redact.Text(repo), 500)
	}
	if branch := attrs.str("vcs.ref.head.name", "git.branch"); branch != "" {
		sess.GitBranch = redact.Cap(redact.Text(branch), 250)
	}
	sb := &sessionBuilder{session: sess, turnSeen: map[string]bool{}}
	m.sessions[sessionID] = sb
	return sb
}

func (m *mapper) appendAction(sb *sessionBuilder, action contract.ActionEvent, ts time.Time, turn *contract.Turn) {
	action.Seq = len(sb.session.Actions)
	action.TS = ts.UTC().Format(time.RFC3339Nano)
	sb.touch(ts)
	sb.session.Actions = append(sb.session.Actions, action)
	if turn != nil {
		sb.addTurn(*turn)
	}
}

func (m *mapper) mapRecord(resourceAttrs, scopeAttrs attrMap, rec logRecord) bool {
	attrs := attrMap{}
	for k, v := range resourceAttrs {
		attrs[k] = v
	}
	for k, v := range scopeAttrs {
		attrs[k] = v
	}
	for _, kv := range rec.Attributes {
		attrs[kv.Key] = kv.Value
	}

	op := strings.ToLower(strings.TrimSpace(attrs.str("gen_ai.operation.name", "gen_ai.operation", "operation.name")))
	eventName := eventNameFor(rec, attrs)
	toolNameRaw := attrs.str("gen_ai.tool.name", "tool.name", "gen_ai.tool.call.name", "tool_name", "toolName")
	isTool := toolNameRaw != "" || containsAny(op, "tool") || containsAny(eventName, "tool.call", "tool_call", "tool.result", "tool_result", "execute_tool")
	isAgent := !isTool && (containsAny(op, "invoke_agent", "create_agent") || containsAny(eventName, "invoke_agent", "create_agent", "agent.start", "agent.invoke"))
	isInference := !isTool && !isAgent && (isInferenceOperation(op) || isInferenceEvent(eventName))
	if !isTool && !isAgent && !isInference {
		return false
	}

	ts := recordTime(rec, m.now)
	toolSlug := lookupSlug(attrs)
	agentID := lookupAgentID(attrs, toolSlug)
	subAgentID := ""
	if s := attrs.str("gen_ai.agent.id", "gen_ai.agent.name"); s != "" {
		subAgentID = redact.Cap(redact.Text(s), 200)
	}
	traceID := normalizeTraceID(rec.TraceID)
	spanID := normalizeTraceID(rec.SpanID)
	externalID := sessionExternalID(attrs, traceID, toolSlug, ts)
	sessionID := sources.SessionID(toolSlug, externalID)
	confidence := "medium"
	if op != "" || toolNameRaw != "" || eventName != "" {
		confidence = "high"
	}
	baseTS := strconv.FormatInt(ts.UnixNano(), 10)

	var action contract.ActionEvent
	var turn *contract.Turn

	switch {
	case isTool:
		rawTool := toolNameRaw
		if rawTool == "" {
			if op != "" {
				rawTool = "gen_ai." + slugify(op)
			} else {
				rawTool = "tool"
			}
		}
		toolName := redact.Cap(redact.Text(rawTool), 200)
		rawInput := toolInputValue(attrs)
		kind, class, input, signals := sources.Classify(toolName, rawInput)
		result := isResultEvent(eventName, op, attrs)
		eventType := contract.DefaultEventType(kind)
		if result {
			if kind == "bash" {
				eventType = "command.result"
			} else {
				eventType = "tool.result"
			}
		}
		toolCallID := attrs.str("gen_ai.tool.call.id", "tool.call.id", "tool_call_id", "toolCallId", "gen_ai.tool.call_id", "call.id")
		if toolCallID == "" {
			if spanID != "" {
				toolCallID = "span_" + spanID
			} else {
				toolCallID = stableHash("call_", sessionID, baseTS, eventName, op, toolName)
			}
		}
		toolCallID = redact.Cap(redact.Text(toolCallID), 200)
		host := targetHostFor(attrs, input)
		path := targetPathFor(attrs, input)
		if host != "" {
			signals = appendSignal(signals, "egress_path")
		}
		decision := validDecision(attrs.str("gen_ai.tool.call.decision", "decision", "aperture.event.decision"))
		var exitCode *int
		if n, ok := attrInt(attrs, "exit_code", "exitCode", "process.exit.code", "gen_ai.tool.call.exit_code"); ok &&
			n >= math.MinInt32 && n <= math.MaxInt32 {
			v := int(n)
			exitCode = &v
		}
		var durationMS *int64
		if n, ok := attrInt(attrs, "duration_ms", "durationMs", "gen_ai.tool.call.duration_ms"); ok && n >= 0 && n <= 31_536_000_000 {
			v := n
			durationMS = &v
		}
		action = contract.ActionEvent{
			EventID:   m.eventID(strings.Join([]string{sessionID, baseTS, eventName, op, toolName, toolCallID, traceID, spanID, eventType}, "|")),
			SessionID: sessionID, ToolName: toolName, Kind: kind, ToolClass: class,
			Input: input, TargetHost: host, TargetPath: path, RiskSignals: signals,
			EventType: eventType, ToolCallID: toolCallID, SubAgentID: subAgentID,
			SourceType: "otel", Confidence: confidence,
			CommandDialect: validDialect(attrs.str("shell.dialect", "command.dialect", "gen_ai.tool.call.command_dialect")),
			Decision:       decision, ExitCode: exitCode, DurationMS: durationMS,
		}

	case isAgent:
		rawTool := toolNameRaw
		if rawTool == "" {
			rawTool = attrs.str("gen_ai.agent.name", "gen_ai.agent.id")
		}
		if rawTool == "" {
			if op != "" {
				rawTool = "gen_ai." + slugify(op)
			} else {
				rawTool = "agent"
			}
		}
		toolName := redact.Cap(redact.Text(rawTool), 200)
		eventType := "tool.call"
		if isResultEvent(eventName, op, attrs) {
			eventType = "tool.result"
		}
		toolCallID := attrs.str("gen_ai.agent.invocation.id", "gen_ai.tool.call.id", "tool_call_id", "call.id")
		if toolCallID == "" {
			if spanID != "" {
				toolCallID = "span_" + spanID
			} else {
				toolCallID = stableHash("call_", sessionID, baseTS, eventName, op, toolName)
			}
		}
		toolCallID = redact.Cap(redact.Text(toolCallID), 200)
		var signals []string
		host := targetHostFor(attrs, "")
		if host != "" {
			signals = appendSignal(signals, "egress_path")
		}
		var durationMS *int64
		if n, ok := attrInt(attrs, "duration_ms", "durationMs"); ok && n >= 0 && n <= 31_536_000_000 {
			v := n
			durationMS = &v
		}
		action = contract.ActionEvent{
			EventID:   m.eventID(strings.Join([]string{sessionID, baseTS, eventName, op, toolName, toolCallID, traceID, spanID, eventType}, "|")),
			SessionID: sessionID, ToolName: toolName, Kind: "agent", ToolClass: "write",
			TargetHost: host, RiskSignals: signals, EventType: eventType, ToolCallID: toolCallID,
			SubAgentID: subAgentID, SourceType: "otel", Confidence: confidence,
			Decision: validDecision(attrs.str("decision", "aperture.event.decision")), DurationMS: durationMS,
		}

	case isInference:
		label := op
		if label == "" {
			label = "inference"
		}
		toolName := redact.Cap("gen_ai."+slugify(label), 200)
		toolCallID := attrs.str("gen_ai.response.id", "gen_ai.request.id", "response.id")
		if toolCallID == "" {
			if spanID != "" {
				toolCallID = "span_" + spanID
			} else {
				toolCallID = stableHash("call_", sessionID, baseTS, eventName, op, toolName)
			}
		}
		toolCallID = redact.Cap(redact.Text(toolCallID), 200)
		var signals []string
		host := targetHostFor(attrs, "")
		if host != "" {
			signals = appendSignal(signals, "egress_path")
		}
		action = contract.ActionEvent{
			EventID:   m.eventID(strings.Join([]string{sessionID, baseTS, eventName, op, toolName, toolCallID, traceID, spanID, "prompt.user"}, "|")),
			SessionID: sessionID, ToolName: toolName, Kind: "other", ToolClass: "sensitive",
			TargetHost: host, RiskSignals: signals, EventType: "prompt.user",
			ToolCallID: toolCallID, SubAgentID: subAgentID, SourceType: "otel", Confidence: confidence,
		}
		turn = buildTurn(sessionID, ts, attrs)
	}

	sb := m.sessionFor(externalID, toolSlug, agentID, subAgentID, ts, attrs)
	m.appendAction(sb, action, ts, turn)
	m.result.Accepted++
	return true
}

func buildTurn(sessionID string, ts time.Time, attrs attrMap) *contract.Turn {
	provider := redact.Cap(redact.Text(attrs.str("gen_ai.provider.name", "gen_ai.system", "gen_ai.provider")), 100)
	model := redact.Cap(redact.Text(attrs.str("gen_ai.response.model", "gen_ai.request.model", "gen_ai.model")), 120)
	readTokens := func(keys ...string) int64 {
		n, ok := attrInt(attrs, keys...)
		if !ok || n < 0 {
			return 0
		}
		if n > 1_000_000_000_000_000 {
			return 1_000_000_000_000_000
		}
		return n
	}
	input := readTokens("gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens", "llm.usage.prompt_tokens")
	output := readTokens("gen_ai.usage.output_tokens", "gen_ai.usage.completion_tokens", "llm.usage.completion_tokens")
	cacheRead := readTokens("gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.cache_read.input_tokens", "gen_ai.usage.cache_read_tokens")
	cacheWrite := readTokens("gen_ai.usage.cache_creation_input_tokens", "gen_ai.usage.cache_write.input_tokens", "gen_ai.usage.cache_write_tokens")
	if provider == "" && model == "" && input == 0 && output == 0 && cacheRead == 0 && cacheWrite == 0 {
		return nil
	}
	responseID := attrs.str("gen_ai.response.id", "gen_ai.request.id")
	turnID := stableHash("turn_otlp_", sessionID, responseID, provider, model, strconv.FormatInt(ts.UnixNano(), 10))
	turn := &contract.Turn{
		TurnID: turnID, TS: ts.UTC().Format(time.RFC3339Nano),
		ModelProvider: provider, ModelSlug: model,
		InputTokens: input, OutputTokens: output, CacheReadTokens: cacheRead, CacheWriteTokens: cacheWrite,
	}
	if n, ok := attrInt(attrs, "gen_ai.usage.tool_call_count", "tool_call_count"); ok && n >= 0 && n <= 1_000_000_000 {
		v := int(n)
		turn.ToolCallCount = &v
	}
	return turn
}

// MapLogs maps parsed OTLP logs into normalized schema v2 sessions/actions.
// Unrecognized telemetry is skipped; raw log bodies are never copied.
func MapLogs(logs *parsedLogs, opts MapOptions) MapResult {
	m := newMapper(opts)
	if logs == nil {
		return m.result
	}
	for _, rl := range logs.ResourceLogs {
		resourceAttrs := buildAttrMap(rl.ResourceAttributes)
		for _, sl := range rl.ScopeLogs {
			scopeAttrs := buildAttrMap(sl.ScopeAttributes)
			for _, rec := range sl.Logs {
				if !m.mapRecord(resourceAttrs, scopeAttrs, rec) {
					m.result.Skipped++
				}
			}
		}
	}
	m.result.Sessions = make([]contract.Session, 0, len(m.sessions))
	for _, sb := range m.sessions {
		m.result.Sessions = append(m.result.Sessions, sb.session)
	}
	sort.Slice(m.result.Sessions, func(i, j int) bool {
		return m.result.Sessions[i].SessionID < m.result.Sessions[j].SessionID
	})
	return m.result
}
