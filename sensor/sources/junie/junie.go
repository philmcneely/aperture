// Package junie reads JetBrains Junie session stores under ~/.junie
// (or JUNIE_HOME):
//
//	sessions/index.jsonl                       session metadata (createdAt/updatedAt/title/project)
//	sessions/<session-id>/events.jsonl         event-sourced transcript
//
// UserPromptEvent records carry human prompts (prompt-secret scanned);
// SessionA2uxEvent wrapper records carry nested agentEvent payloads:
// LlmResponseMetadataEvent modelUsage rows (usage turns), block update events
// for terminal commands, viewed files, file changes, and generic tool blocks
// (coalesced by stepId, last write wins), plus markdown/result blocks that are
// never prompt-scanned or emitted.
package junie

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

const slug = "junie"

const (
	maxSessions   = 2000
	maxIndexBytes = 8 * 1024 * 1024
	maxActions    = 5000
	maxTurns      = 2000
	maxDurationMS = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("junie.sessions") != "" }

type indexMeta struct {
	createdTS string
	updatedTS string
	parentID  string
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("junie.sessions") {
		stateDir := filepath.Dir(root)
		index := loadIndex(root, stateDir, opts.Diagnostics)
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		count := 0
		for _, entry := range entries {
			if !entry.Type().IsDir() {
				continue
			}
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional junie sessions skipped")
				break
			}
			count++
			sessionID := entry.Name()
			eventsPath := filepath.Join(root, sessionID, "events.jsonl")
			info, err := os.Lstat(eventsPath)
			if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if seen[sessionID] {
				continue
			}
			sess := parseSession(eventsPath, sessionID, index[sessionID], opts)
			if sess == nil || beforeSince(sess, opts.SinceMillis) || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func loadIndex(sessionsRoot, stateDir string, diag *sources.Diagnostics) map[string]indexMeta {
	out := map[string]indexMeta{}
	candidates := []string{
		filepath.Join(sessionsRoot, "index.jsonl"),
		filepath.Join(stateDir, "index.jsonl"),
	}
	for _, fp := range candidates {
		info, err := os.Lstat(fp)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			diag.AddCount("index-file-unreadable", 1, "junie session index could not be read")
			return out
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("index-file-unreadable", 1, "junie session index could not be read")
			return out
		}
		data, err := sources.ReadFileBounded(fp, maxIndexBytes)
		if err != nil {
			diag.AddCount("index-file-unreadable", 1, "junie session index could not be read")
			return out
		}
		malformed := 0
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil || m == nil {
				malformed++
				continue
			}
			id := firstNonEmpty(
				strings.TrimSpace(sources.Str(m, "sessionId")),
				strings.TrimSpace(sources.Str(m, "id")),
			)
			id = parentExternalID(id)
			if id == "" {
				continue
			}
			meta := out[id]
			if ts := tsFromAny(m["createdAt"]); ts != "" {
				meta.createdTS = ts
			}
			if ts := tsFromAny(m["updatedAt"]); ts != "" {
				meta.updatedTS = ts
			}
			for _, key := range []string{"parentSessionId", "parent_session_id", "parentSession", "parent"} {
				if parent := strings.TrimSpace(sources.Str(m, key)); parent != "" {
					meta.parentID = parentExternalID(parent)
					break
				}
			}
			out[id] = meta
		}
		diag.AddCount("malformed-index-jsonl", malformed, "junie session index lines skipped")
		return out
	}
	return out
}

type blockChange struct {
	path string
	kind string // edit or write
}

type blockState struct {
	order    int
	kind     string
	stepID   string
	ts       string
	command  string
	exitCode *int
	files    []string
	changes  []blockChange
	toolName string
	toolIn   string
}

type sessionParser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	meta       indexMeta
	fileTS     string
	fallbackTS string
	firstTS    string
	lastTS     string
	modelProv  string
	modelSlug  string
	turns      []contract.Turn
	prompts    *sources.PromptScanner
	blocks     map[string]*blockState
	blockOrder []string
	nextOrder  int
	lineSeq    int
	seenUsage  map[string]bool
}

func parseSession(fp, sessionID string, meta indexMeta, opts sources.ScanOpts) *contract.Session {
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	p := &sessionParser{
		attr:       opts.Attribution,
		diag:       opts.Diagnostics,
		sessionID:  sources.SessionID(slug, sessionID),
		extID:      sessionID,
		meta:       meta,
		fileTS:     fileTS,
		fallbackTS: sessionTimeFromID(sessionID),
		prompts:    sources.NewPromptScanner(),
		blocks:     map[string]*blockState{},
		seenUsage:  map[string]bool{},
	}
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	return p.finalize()
}

func (p *sessionParser) consume(rec map[string]any) {
	p.lineSeq++
	topKind := strings.TrimSpace(sources.Str(rec, "kind"))
	if topKind == "AgentStateUpdatedEvent" || topKind == "AgentCurrentStatusUpdatedEvent" || topKind == "AgentPatchCreatedEvent" {
		return
	}
	payload := rec
	kind := topKind
	if ev := sources.Sub(rec, "event"); ev != nil {
		if agent := sources.Sub(ev, "agentEvent"); agent != nil {
			payload = agent
			if kind == "" || kind == "SessionA2uxEvent" {
				kind = strings.TrimSpace(sources.Str(agent, "kind"))
			}
		}
	}
	if kind == "" {
		return
	}
	ts := tsFromAny(rec["timestampMs"])
	if ts == "" {
		ts = tsFromAny(rec["timestamp"])
	}
	if ts != "" {
		if p.firstTS == "" {
			p.firstTS = ts
		}
		p.lastTS = ts
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.firstTS, p.meta.createdTS, p.fallbackTS, p.fileTS)
	switch kind {
	case "UserPromptEvent":
		prompt := firstNonEmpty(
			strings.TrimSpace(sources.Str(rec, "presentablePrompt")),
			strings.TrimSpace(sources.Str(rec, "prompt")),
			strings.TrimSpace(sources.Str(rec, "text")),
			strings.TrimSpace(sources.Str(rec, "message")),
		)
		if prompt != "" && !isSystemText(prompt) {
			p.prompts.ScanText(prompt)
		}
	case "LlmResponseMetadataEvent":
		p.consumeUsage(payload, eventTS)
	case "TerminalBlockUpdatedEvent", "ViewFilesBlockUpdatedEvent", "FileChangesBlockUpdatedEvent", "ToolBlockUpdatedEvent":
		p.consumeBlock(kind, payload, eventTS)
	}
}

func (p *sessionParser) consumeUsage(payload map[string]any, eventTS string) {
	usages, _ := payload["modelUsage"].([]any)
	for idx, item := range usages {
		u, ok := item.(map[string]any)
		if !ok {
			continue
		}
		model := strings.TrimSpace(sources.Str(u, "model"))
		if model == "" {
			continue
		}
		input := nonNeg(numField(u, "inputTokens", "input"))
		output := nonNeg(numField(u, "outputTokens", "output"))
		cacheRead := nonNeg(numField(u, "cacheInputTokens", "cacheReadInputTokens", "cacheRead"))
		cacheWrite := nonNeg(numField(u, "cacheCreateTokens", "cacheCreationInputTokens", "cacheWrite"))
		provider := strings.TrimSpace(sources.Str(u, "provider"))
		if provider != "" {
			p.modelProv = provider
		}
		p.modelSlug = model
		key := fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d", eventTS, model, input, output, cacheRead, cacheWrite, idx)
		if p.seenUsage[key] {
			continue
		}
		p.seenUsage[key] = true
		if len(p.turns) >= maxTurns {
			last := &p.turns[len(p.turns)-1]
			last.InputTokens += input
			last.OutputTokens += output
			last.CacheReadTokens += cacheRead
			last.CacheWriteTokens += cacheWrite
			continue
		}
		p.turns = append(p.turns, contract.Turn{
			TurnID:           redact.Cap(fmt.Sprintf("line_%d_usage_%d", p.lineSeq, idx), 200),
			TS:               eventTS,
			ModelProvider:    redact.Cap(provider, 200),
			ModelSlug:        redact.Cap(model, 200),
			InputTokens:      input,
			OutputTokens:     output,
			CacheReadTokens:  cacheRead,
			CacheWriteTokens: cacheWrite,
		})
	}
}

func (p *sessionParser) consumeBlock(kind string, payload map[string]any, eventTS string) {
	stepID := strings.TrimSpace(sources.Str(payload, "stepId"))
	key := stepID
	if key == "" {
		key = fmt.Sprintf("_line_%d", p.lineSeq)
	}
	state, ok := p.blocks[key]
	if !ok {
		state = &blockState{order: p.nextOrder, stepID: stepID}
		p.nextOrder++
		p.blocks[key] = state
		p.blockOrder = append(p.blockOrder, key)
	}
	state.ts = eventTS
	switch kind {
	case "TerminalBlockUpdatedEvent":
		state.kind = "terminal"
		state.command = sources.Str(payload, "command")
		state.exitCode = nil
		if v, ok := intField(payload["exitCode"]); ok {
			state.exitCode = &v
		}
	case "ViewFilesBlockUpdatedEvent":
		state.kind = "view"
		state.files = viewFiles(payload)
	case "FileChangesBlockUpdatedEvent":
		state.kind = "edit"
		state.changes = fileChanges(payload)
	case "ToolBlockUpdatedEvent":
		state.kind = "tool"
		state.toolName = firstNonEmpty(
			strings.TrimSpace(sources.Str(payload, "toolType")),
			strings.TrimSpace(sources.Str(payload, "toolName")),
			strings.TrimSpace(sources.Str(payload, "name")),
			"tool",
		)
		state.toolIn = toolInput(payload)
	}
}

func (p *sessionParser) finalize() *contract.Session {
	started := firstNonEmpty(p.meta.createdTS, p.firstTS, p.lastTS, p.fallbackTS, p.fileTS)
	ended := firstNonEmpty(p.meta.updatedTS, p.lastTS, p.meta.createdTS, p.fallbackTS, p.fileTS, started)
	if p.lastTS > ended {
		ended = p.lastTS
	}
	if started == "" {
		p.diag.AddCount("malformed-session-header", 1, "junie session timestamp missing")
		return nil
	}
	if ended == "" {
		ended = started
	}
	if len(p.turns) == 0 {
		p.turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: redact.Cap(p.modelProv, 200),
			ModelSlug:     redact.Cap(p.modelSlug, 200),
		}}
	}
	keys := append([]string(nil), p.blockOrder...)
	sort.SliceStable(keys, func(i, j int) bool {
		a, b := p.blocks[keys[i]], p.blocks[keys[j]]
		if a.order != b.order {
			return a.order < b.order
		}
		return keys[i] < keys[j]
	})
	var actions []contract.ActionEvent
	seq := 0
	addAction := func(a contract.ActionEvent) bool {
		if len(actions) >= maxActions {
			return false
		}
		a.EventID = sources.EventID(p.sessionID, "events", seq)
		a.SessionID = p.sessionID
		a.Seq = seq
		actions = append(actions, a)
		seq++
		return true
	}
	for _, key := range keys {
		st := p.blocks[key]
		switch st.kind {
		case "terminal":
			if strings.TrimSpace(st.command) == "" {
				continue
			}
			kind, class, input, signals := sources.Classify("bash", st.command)
			a := contract.ActionEvent{
				TS: st.ts, ToolName: "terminal", Kind: kind, ToolClass: class,
				Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
			}
			if st.stepID != "" {
				a.ToolCallID = redact.Cap(st.stepID, 200)
			}
			if st.exitCode != nil {
				v := *st.exitCode
				a.ExitCode = &v
			}
			if !addAction(a) {
				break
			}
		case "view":
			for i, path := range st.files {
				if strings.TrimSpace(path) == "" {
					continue
				}
				kind, class, input, signals := sources.Classify("Read", path)
				a := contract.ActionEvent{
					TS: st.ts, ToolName: "view_files", Kind: kind, ToolClass: class,
					Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
					TargetPath: sources.TargetPath(input),
				}
				if st.stepID != "" {
					callID := st.stepID
					if len(st.files) > 1 {
						callID = fmt.Sprintf("%s#%d", st.stepID, i)
					}
					a.ToolCallID = redact.Cap(callID, 200)
				}
				if !addAction(a) {
					break
				}
			}
		case "edit":
			for i, change := range st.changes {
				if strings.TrimSpace(change.path) == "" {
					continue
				}
				kind, class, input, signals := sources.Classify(change.kind, change.path)
				a := contract.ActionEvent{
					TS: st.ts, ToolName: "file_changes", Kind: kind, ToolClass: class,
					Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
					TargetPath: sources.TargetPath(input),
				}
				if st.stepID != "" {
					callID := st.stepID
					if len(st.changes) > 1 {
						callID = fmt.Sprintf("%s#%d", st.stepID, i)
					}
					a.ToolCallID = redact.Cap(callID, 200)
				}
				if !addAction(a) {
					break
				}
			}
		case "tool":
			kind, class, input, signals := sources.Classify(st.toolName, st.toolIn)
			a := contract.ActionEvent{
				TS: st.ts, ToolName: redact.Cap(st.toolName, 200), Kind: kind, ToolClass: class,
				Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
			}
			if st.stepID != "" {
				a.ToolCallID = redact.Cap(st.stepID, 200)
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
			if !addAction(a) {
				break
			}
		}
	}
	sess := contract.Session{
		SessionID:         p.sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             p.turns,
		Actions:           actions,
		PromptSecrets:     p.prompts.Hits(),
	}
	if p.meta.parentID != "" && p.meta.parentID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.meta.parentID)
	}
	return &sess
}

func viewFiles(payload map[string]any) []string {
	var files []string
	raw, _ := payload["files"].([]any)
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			if p := strings.TrimSpace(v); p != "" {
				files = append(files, p)
			}
		case map[string]any:
			p := firstNonEmpty(
				strings.TrimSpace(sources.Str(v, "relativePath")),
				strings.TrimSpace(sources.Str(v, "path")),
				strings.TrimSpace(sources.Str(v, "absolutePath")),
			)
			if p != "" {
				files = append(files, p)
			}
		}
	}
	return files
}

func fileChanges(payload map[string]any) []blockChange {
	var out []blockChange
	raw, _ := payload["changes"].([]any)
	for _, item := range raw {
		change, ok := item.(map[string]any)
		if !ok {
			continue
		}
		path := firstNonEmpty(
			strings.TrimSpace(sources.Str(change, "afterRelativePath")),
			strings.TrimSpace(sources.Str(change, "afterPath")),
			strings.TrimSpace(sources.Str(change, "beforeRelativePath")),
			strings.TrimSpace(sources.Str(change, "beforePath")),
			strings.TrimSpace(sources.Str(change, "path")),
		)
		if path == "" {
			continue
		}
		kind := "Write"
		if before := firstNonEmpty(sources.Str(change, "beforeContent"), sources.Str(change, "before")); before != "" {
			kind = "Edit"
		}
		out = append(out, blockChange{path: path, kind: kind})
	}
	return out
}

func toolInput(payload map[string]any) string {
	for _, key := range []string{"input", "arguments", "args"} {
		if v, ok := payload[key]; ok {
			if s := valueInput(v); s != "" {
				return s
			}
		}
	}
	for _, key := range []string{"command", "file_path", "filePath", "path", "url", "query", "pattern", "description"} {
		if s := strings.TrimSpace(sources.Str(payload, key)); s != "" {
			return s
		}
	}
	return ""
}

func valueInput(v any) string {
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

func sessionTimeFromID(id string) string {
	parts := strings.Split(id, "-")
	if len(parts) < 3 || parts[0] != "session" || len(parts[1]) != 6 || len(parts[2]) != 6 {
		return ""
	}
	t, err := time.Parse("060102150405", parts[1]+parts[2])
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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
	raw = strings.TrimSuffix(raw, "/")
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
