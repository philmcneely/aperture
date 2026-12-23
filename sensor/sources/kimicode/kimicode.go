// Package kimicode reads Kimi Code CLI session stores under ~/.kimi-code
// (or KIMI_CODE_HOME). Each session lives in sessions/<workspaceId>/
// <sessionId>/ with state.json metadata and per-agent wire.jsonl journals
// under agents/<agentId>/wire.jsonl (main plus subagent instances).
//
// The wire journal is an append-only event log: turn.prompt and
// context.append_message carry prompts/messages, context.append_loop_event
// carries content.part/tool.call/tool.result/step.end events, and
// usage.record records token usage. Prompt-secret scanning is limited to
// human-origin prompts from the main agent; injected/system content,
// subagent prompts, reasoning, tool output, and shell output are excluded.
package kimicode

import (
	"encoding/json"
	"fmt"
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

const slug = "kimi-code"

const (
	maxWorkspaces     = 100
	maxSessions       = 2000
	maxAgentsPerSess  = 100
	maxTurns          = 2000
	maxActions        = 5000
	maxStateJSONBytes = 2 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("kimi-code.state") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	scanned := 0
	for _, stateDir := range paths.ResolveAll("kimi-code.state") {
		sessionsRoot := filepath.Join(stateDir, "sessions")
		workspaces, err := os.ReadDir(sessionsRoot)
		if err == nil {
			workspaceCount := 0
			for _, ws := range workspaces {
				if !ws.Type().IsDir() {
					continue
				}
				if workspaceCount >= maxWorkspaces {
					opts.Diagnostics.AddCount("workspace-limit-reached", 1, "additional kimi-code workspaces skipped")
					break
				}
				workspaceCount++
				sessionDirs, err := os.ReadDir(filepath.Join(sessionsRoot, ws.Name()))
				if err != nil {
					continue
				}
				for _, sd := range sessionDirs {
					if !sd.Type().IsDir() {
						continue
					}
					if scanned >= maxSessions {
						opts.Diagnostics.AddCount("session-limit-reached", 1, "additional kimi-code sessions skipped")
						break
					}
					scanned++
					processSessionDir(filepath.Join(sessionsRoot, ws.Name(), sd.Name()), sd.Name(), opts, seen, &out)
				}
			}
		}
		// Imported sessions use a flat imported_sessions/<sessionId>/ layout.
		importedRoot := filepath.Join(stateDir, "imported_sessions")
		if entries, err := os.ReadDir(importedRoot); err == nil {
			for _, entry := range entries {
				if !entry.Type().IsDir() {
					continue
				}
				if scanned >= maxSessions {
					opts.Diagnostics.AddCount("session-limit-reached", 1, "additional kimi-code sessions skipped")
					break
				}
				scanned++
				processSessionDir(filepath.Join(importedRoot, entry.Name()), entry.Name(), opts, seen, &out)
			}
		}
	}
	return out, nil
}

type stateMeta struct {
	id        string
	createdTS string
	updatedTS string
	parentID  string
}

func processSessionDir(dir, fallbackID string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	meta := readStateMeta(dir, opts.Diagnostics)
	sessionID := strings.TrimSpace(meta.id)
	if sessionID == "" {
		sessionID = strings.TrimSpace(fallbackID)
	}
	if sessionID == "" || seen[sessionID] {
		return
	}
	wireFiles := collectWireFiles(dir, opts.Diagnostics)
	if len(wireFiles) == 0 {
		return
	}
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionID, meta.createdTS, meta.updatedTS, meta.parentID)
	for _, wf := range wireFiles {
		p := &wireParser{
			b:           b,
			agentID:     wf.agentID,
			isMain:      wf.agentID == "main",
			calls:       map[string]callMeta{},
			seenCalls:   map[string]bool{},
			seenResults: map[string]bool{},
		}
		_ = sources.EachLineWithDiagnostics(wf.path, opts.Diagnostics, func(rec map[string]any) bool {
			p.consume(rec)
			return true
		})
	}
	sess := b.finalize()
	if sess == nil || beforeSince(sess, opts.SinceMillis) {
		return
	}
	seen[sessionID] = true
	*out = append(*out, *sess)
}

func readStateMeta(dir string, diag *sources.Diagnostics) stateMeta {
	var meta stateMeta
	candidates := []string{
		filepath.Join(dir, "state.json"),
		filepath.Join(dir, "session-meta", "state.json"),
	}
	var raw map[string]any
	found := false
	for _, fp := range candidates {
		info, err := os.Lstat(fp)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			diag.AddCount("state-file-unreadable", 1, "kimi-code state.json could not be read")
			return meta
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("state-file-unreadable", 1, "kimi-code state.json could not be read")
			return meta
		}
		data, err := sources.ReadFileBounded(fp, maxStateJSONBytes)
		if err != nil {
			diag.AddCount("state-file-unreadable", 1, "kimi-code state.json could not be read")
			return meta
		}
		if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
			diag.AddCount("malformed-state-json", 1, "kimi-code state.json is malformed")
			return meta
		}
		found = true
		break
	}
	if !found {
		return meta
	}
	meta.id = strings.TrimSpace(sources.Str(raw, "id"))
	meta.createdTS = tsFromAny(raw["createdAt"])
	meta.updatedTS = tsFromAny(raw["updatedAt"])
	if fork := strings.TrimSpace(sources.Str(raw, "forkedFrom")); fork != "" {
		meta.parentID = parentExternalID(fork)
	}
	if custom := sources.Sub(raw, "custom"); custom != nil && meta.parentID == "" {
		if parent := strings.TrimSpace(sources.Str(custom, "parent_session_id")); parent != "" {
			meta.parentID = parentExternalID(parent)
		}
	}
	return meta
}

type wireFile struct {
	agentID string
	path    string
}

func collectWireFiles(sessionDir string, diag *sources.Diagnostics) []wireFile {
	var out []wireFile
	agentsDir := filepath.Join(sessionDir, "agents")
	agentEntries, err := os.ReadDir(agentsDir)
	if err == nil && len(agentEntries) > 0 {
		sort.Slice(agentEntries, func(i, j int) bool {
			if agentEntries[i].Name() == "main" {
				return true
			}
			if agentEntries[j].Name() == "main" {
				return false
			}
			return agentEntries[i].Name() < agentEntries[j].Name()
		})
		for _, entry := range agentEntries {
			if !entry.Type().IsDir() || len(out) >= maxAgentsPerSess {
				continue
			}
			wirePath := filepath.Join(agentsDir, entry.Name(), "wire.jsonl")
			if regularNonSymlink(wirePath) {
				out = append(out, wireFile{agentID: entry.Name(), path: wirePath})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	// Legacy layout: wire.jsonl at the session root plus subagents/<id>/wire.jsonl.
	if regularNonSymlink(filepath.Join(sessionDir, "wire.jsonl")) {
		out = append(out, wireFile{agentID: "main", path: filepath.Join(sessionDir, "wire.jsonl")})
	}
	subagentsDir := filepath.Join(sessionDir, "subagents")
	if entries, err := os.ReadDir(subagentsDir); err == nil {
		for _, entry := range entries {
			if !entry.Type().IsDir() || len(out) >= maxAgentsPerSess {
				continue
			}
			wirePath := filepath.Join(subagentsDir, entry.Name(), "wire.jsonl")
			if regularNonSymlink(wirePath) {
				out = append(out, wireFile{agentID: entry.Name(), path: wirePath})
			}
		}
	}
	if len(out) > maxAgentsPerSess {
		diag.AddCount("agent-limit-reached", 1, "additional kimi-code agents skipped")
	}
	return out
}

func regularNonSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type sessionBuilder struct {
	attr      contract.Attribution
	diag      *sources.Diagnostics
	extID     string
	sessionID string

	stateStart string
	stateEnd   string
	parentID   string

	firstTS string
	lastTS  string
	started bool

	stepTurns  []contract.Turn
	usageTurns []contract.Turn
	actions    []contract.ActionEvent
	prompts    *sources.PromptScanner
	seq        int
	modelProv  string
	modelSlug  string
	activity   bool
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, sessionID, start, end, parent string) *sessionBuilder {
	return &sessionBuilder{
		attr:       attr,
		diag:       diag,
		extID:      sessionID,
		sessionID:  sources.SessionID(slug, sessionID),
		stateStart: start,
		stateEnd:   end,
		parentID:   parent,
		prompts:    sources.NewPromptScanner(),
	}
}

func (b *sessionBuilder) touchTS(ts string) {
	if ts == "" {
		return
	}
	if !b.started || b.firstTS == "" {
		b.firstTS = ts
		b.started = true
	}
	b.lastTS = ts
}

func (b *sessionBuilder) appendAction(a contract.ActionEvent) {
	if len(b.actions) >= maxActions {
		return
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *sessionBuilder) appendTurn(dst *[]contract.Turn, t contract.Turn) {
	if len(*dst) >= maxTurns {
		last := &(*dst)[len(*dst)-1]
		last.InputTokens += t.InputTokens
		last.OutputTokens += t.OutputTokens
		last.CacheReadTokens += t.CacheReadTokens
		last.CacheWriteTokens += t.CacheWriteTokens
		return
	}
	*dst = append(*dst, t)
}

func (b *sessionBuilder) finalize() *contract.Session {
	if !b.activity {
		return nil
	}
	startedTS := firstNonEmpty(b.stateStart, b.firstTS, b.stateEnd)
	endedTS := firstNonEmpty(b.lastTS, b.stateEnd, b.stateStart, startedTS)
	if b.stateEnd != "" && b.stateEnd > endedTS {
		endedTS = b.stateEnd
	}
	if startedTS == "" {
		return nil
	}
	if endedTS == "" {
		endedTS = startedTS
	}
	turns := b.stepTurns
	if len(turns) == 0 {
		turns = b.usageTurns
	}
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(b.modelProv, 200),
			ModelSlug:     redact.Cap(b.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           b.actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	return &sess
}

type callMeta struct {
	name  string
	kind  string
	class string
}

type wireParser struct {
	b           *sessionBuilder
	agentID     string
	isMain      bool
	calls       map[string]callMeta
	seenCalls   map[string]bool
	seenResults map[string]bool
}

func (p *wireParser) consume(rec map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" || typ == "metadata" {
		return
	}
	ts := tsFromAny(rec["time"])
	if ts == "" {
		ts = tsFromAny(rec["timestamp"])
	}
	if ts != "" {
		p.b.touchTS(ts)
	}
	eventTS := firstNonEmpty(ts, p.b.lastTS, p.b.firstTS, p.b.stateStart, p.b.stateEnd)
	if eventTS == "" {
		return
	}
	switch typ {
	case "turn.prompt", "turn.steer":
		p.b.activity = true
		if p.isMain && isHumanOrigin(sources.Sub(rec, "origin")) {
			p.b.prompts.ScanText(sources.ContentText(rec["input"]))
		}
	case "context.append_message", "agent.message.appended":
		if msg := sources.Sub(rec, "message"); msg != nil {
			p.handleMessage(msg, eventTS)
		}
	case "context.append_loop_event":
		if ev := sources.Sub(rec, "event"); ev != nil {
			p.handleLoopEvent(ev, eventTS)
		}
	case "usage.record":
		if usage := sources.Sub(rec, "usage"); usage != nil {
			p.b.activity = true
			p.appendUsageTurn(rec, usage, eventTS)
		}
	}
}

func (p *wireParser) handleMessage(msg map[string]any, eventTS string) {
	p.b.activity = true
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	origin := sources.Sub(msg, "origin")
	if origin == nil {
		if attrs := sources.Sub(msg, "attributes"); attrs != nil {
			origin = sources.Sub(attrs, "origin")
		}
	}
	switch role {
	case "user":
		if p.isMain && isHumanOrigin(origin) {
			p.b.prompts.ScanText(sources.ContentText(msg["content"]))
		}
	case "assistant":
		tcs, _ := msg["toolCalls"].([]any)
		for _, item := range tcs {
			tc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p.addToolCallObject(tc, eventTS)
		}
	case "tool":
		callID := strings.TrimSpace(sources.Str(msg, "toolCallId"))
		details := map[string]any{}
		if attrs := sources.Sub(msg, "attributes"); attrs != nil {
			details = attrs
		}
		for _, key := range []string{"durationMs", "exitCode", "status"} {
			if _, ok := details[key]; !ok {
				if v, exists := msg[key]; exists {
					details[key] = v
				}
			}
		}
		p.addToolResult(callID, details, eventTS)
	}
}

func (p *wireParser) addToolCallObject(tc map[string]any, eventTS string) {
	name := strings.TrimSpace(sources.Str(tc, "name"))
	args := tc["arguments"]
	if fn := sources.Sub(tc, "function"); fn != nil {
		if name == "" {
			name = strings.TrimSpace(sources.Str(fn, "name"))
		}
		if args == nil {
			args = fn["arguments"]
		}
	}
	if name == "" {
		return
	}
	callID := strings.TrimSpace(sources.Str(tc, "id"))
	p.addToolCall(name, callID, wireInput(args), eventTS)
}

func (p *wireParser) handleLoopEvent(ev map[string]any, eventTS string) {
	et := strings.ToLower(strings.TrimSpace(sources.Str(ev, "type")))
	p.b.activity = true
	switch et {
	case "tool.call":
		name := strings.TrimSpace(sources.Str(ev, "name"))
		if name == "" {
			return
		}
		callID := strings.TrimSpace(sources.Str(ev, "toolCallId"))
		args := ev["args"]
		if raw := strings.TrimSpace(sources.Str(ev, "argsRaw")); raw != "" {
			args = raw
		}
		p.addToolCall(name, callID, wireInput(args), eventTS)
	case "tool.result":
		callID := strings.TrimSpace(sources.Str(ev, "toolCallId"))
		details := sources.Sub(ev, "result")
		if details == nil {
			details = map[string]any{}
		}
		p.addToolResult(callID, details, eventTS)
	case "step.end":
		provider := strings.TrimSpace(sources.Str(ev, "provider"))
		model := strings.TrimSpace(sources.Str(ev, "model"))
		if provider != "" {
			p.b.modelProv = provider
		}
		if model != "" {
			p.b.modelSlug = model
		}
		if usage := sources.Sub(ev, "usage"); usage != nil {
			id := strings.TrimSpace(sources.Str(ev, "uuid"))
			if id == "" {
				id = fmt.Sprintf("step_%d", len(p.b.stepTurns))
			}
			in, out, cr, cw := tokensFromUsage(usage)
			p.b.appendTurn(&p.b.stepTurns, contract.Turn{
				TurnID:           redact.Cap(id, 200),
				TS:               eventTS,
				ModelProvider:    redact.Cap(provider, 200),
				ModelSlug:        redact.Cap(model, 200),
				InputTokens:      in,
				OutputTokens:     out,
				CacheReadTokens:  cr,
				CacheWriteTokens: cw,
			})
		}
	}
}

func (p *wireParser) appendUsageTurn(rec map[string]any, usage map[string]any, eventTS string) {
	provider := strings.TrimSpace(sources.Str(rec, "provider"))
	model := strings.TrimSpace(sources.Str(rec, "model"))
	if provider != "" && p.b.modelProv == "" {
		p.b.modelProv = provider
	}
	if model != "" {
		p.b.modelSlug = model
	}
	in, out, cr, cw := tokensFromUsage(usage)
	p.b.appendTurn(&p.b.usageTurns, contract.Turn{
		TurnID:           fmt.Sprintf("usage_%d", len(p.b.usageTurns)),
		TS:               eventTS,
		ModelProvider:    redact.Cap(provider, 200),
		ModelSlug:        redact.Cap(model, 200),
		InputTokens:      in,
		OutputTokens:     out,
		CacheReadTokens:  cr,
		CacheWriteTokens: cw,
	})
}

func (p *wireParser) addToolCall(name, callID, input, eventTS string) {
	if callID != "" {
		if _, exists := p.calls[callID]; !exists {
			kind, class, _, _ := sources.Classify(name, input)
			p.calls[callID] = callMeta{name: name, kind: kind, class: class}
		}
		if p.seenCalls[callID] {
			return
		}
		p.seenCalls[callID] = true
	}
	if len(p.b.actions) >= maxActions {
		return
	}
	kind, class, redacted, signals := sources.Classify(name, input)
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.b.sessionID, "wire", p.b.seq),
		SessionID:   p.b.sessionID,
		Seq:         p.b.seq,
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
	}
	if !p.isMain {
		a.SubAgentID = redact.Cap(p.agentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(redacted)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(redacted)
	}
	p.b.appendAction(a)
}

func (p *wireParser) addToolResult(callID string, details map[string]any, eventTS string) {
	if callID == "" || p.seenResults[callID] {
		return
	}
	meta, ok := p.calls[callID]
	if !ok {
		return
	}
	p.seenResults[callID] = true
	if len(p.b.actions) >= maxActions {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(p.b.sessionID, "wire", p.b.seq),
		SessionID: p.b.sessionID,
		Seq:       p.b.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	a.ToolCallID = redact.Cap(callID, 200)
	if !p.isMain {
		a.SubAgentID = redact.Cap(p.agentID, 200)
	}
	if details != nil {
		if v, ok := intField(details["durationMs"]); ok && v >= 0 {
			d := int64(v)
			if d <= maxDurationMS {
				a.DurationMS = &d
			}
		}
		if v, ok := intField(details["exitCode"]); ok {
			a.ExitCode = &v
		}
		switch strings.ToLower(strings.TrimSpace(sources.Str(details, "status"))) {
		case "denied":
			a.Decision = "deny"
		case "blocked":
			a.Decision = "block"
		}
	}
	p.b.appendAction(a)
}

func wireInput(v any) string {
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
		var s string
		if json.Unmarshal([]byte(raw), &s) == nil {
			return s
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

func isHumanOrigin(origin map[string]any) bool {
	if origin == nil {
		return true
	}
	kind := strings.ToLower(strings.TrimSpace(sources.Str(origin, "kind")))
	return kind == "" || kind == "user"
}

func tokensFromUsage(u map[string]any) (input, output, cacheRead, cacheWrite int64) {
	input = nonNeg(numField(u, "inputOther", "input_other", "input"))
	output = nonNeg(numField(u, "output"))
	cacheRead = nonNeg(numField(u, "inputCacheRead", "input_cache_read", "cacheRead"))
	cacheWrite = nonNeg(numField(u, "inputCacheCreation", "input_cache_creation", "cacheWrite"))
	return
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
	raw = strings.TrimSuffix(raw, ".jsonl")
	raw = strings.TrimSuffix(raw, ".zst")
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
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
