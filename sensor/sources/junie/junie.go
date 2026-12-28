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

const slug = "junie"

const (
	maxSessions    = 2000
	maxIndexBytes  = 8 * 1024 * 1024
	maxEventsBytes = 64 * 1024 * 1024
	maxBlocks      = 10_000
	maxActions     = 5000
	maxTurns       = 2000
	maxDurationMS  = 31_536_000_000
	maxResultText  = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	junieReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "attachments", "attachment", "image",
		"memory", "memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info",
		"project_layout", "files", "folders", "external_links", "skill", "skills",
		"timestamp", "additional_metadata", "user_settings_change",
		"additional_data", "user_rules", "workspace_layout", "active_file",
		"current_file", "ide_state", "open_files", "workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("junie.sessions") {
		if realJunieDir(root) {
			return true
		}
	}
	return false
}

func realJunieDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

type indexMeta struct {
	createdTS  string
	updatedTS  string
	parentID   string
	subAgentID string
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range paths.ResolveAll("junie.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "junie sessions root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-junie-artifact", 1, "symlinked or non-regular junie sessions root refused")
			continue
		}
		stateDir := filepath.Dir(root)
		index := loadIndex(root, stateDir, diag)
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "junie sessions root could not be read")
			continue
		}
		count := 0
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-junie-artifact", 1, "symlinked junie session directory refused")
				continue
			}
			if !entry.IsDir() {
				continue
			}
			if count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional junie sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional junie sessions skipped")
				break
			}
			count++
			sessionID := entry.Name()
			eventsPath := filepath.Join(root, sessionID, "events.jsonl")
			info, err := os.Lstat(eventsPath)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "junie session events file could not be inspected")
				}
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-junie-artifact", 1, "symlinked or non-regular junie events.jsonl refused")
				continue
			}
			if info.Size() > maxEventsBytes {
				diag.AddCount("parse-limit-reached", 1, "junie session events file exceeds size limit")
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
			diag.AddCount("unsafe-junie-artifact", 1, "symlinked or non-regular junie session index refused")
			diag.AddCount("index-file-unreadable", 1, "junie session index could not be read")
			return out
		}
		if info.Size() > maxIndexBytes {
			diag.AddCount("parse-limit-reached", 1, "junie session index exceeds size limit")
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
			for _, key := range []string{"subAgentId", "subagentId", "sub_agent_id"} {
				if sub := strings.TrimSpace(sources.Str(m, key)); sub != "" {
					meta.subAgentID = parentExternalID(sub)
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

type junieOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledged     bool
	success          bool
	text             string
}

type blockState struct {
	order    int
	kind     string
	stepID   string
	ts       string
	firstTS  string
	lastTS   string
	command  string
	exitCode *int
	files    []string
	changes  []blockChange
	toolName string
	toolIn   string
	outcome  junieOutcome
}

type sessionParser struct {
	attr          contract.Attribution
	diag          *sources.Diagnostics
	sessionID     string
	extID         string
	sourcePath    string
	meta          indexMeta
	fileTS        string
	fallbackTS    string
	firstTS       string
	lastTS        string
	modelProv     string
	modelSlug     string
	turns         []contract.Turn
	prompts       *sources.PromptScanner
	blocks        map[string]*blockState
	blockOrder    []string
	nextOrder     int
	lineSeq       int
	seenUsage     map[string]bool
	limitReported bool
}

func parseSession(fp, sessionID string, meta indexMeta, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "junie session events file could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-junie-artifact", 1, "symlinked or non-regular junie events.jsonl refused")
		return nil
	}
	if info.Size() > maxEventsBytes {
		diag.AddCount("parse-limit-reached", 1, "junie session events file exceeds size limit")
		return nil
	}
	fileTS := ""
	if ms := info.ModTime().UnixMilli(); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	p := &sessionParser{
		attr:       opts.Attribution,
		diag:       diag,
		sessionID:  sources.SessionID(slug, sessionID),
		extID:      sessionID,
		sourcePath: fp,
		meta:       meta,
		fileTS:     fileTS,
		fallbackTS: sessionTimeFromID(sessionID),
		prompts:    sources.NewPromptScanner(),
		blocks:     map[string]*blockState{},
		seenUsage:  map[string]bool{},
	}
	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	return p.finalize()
}

func (p *sessionParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func junieTargetPath(input string) string {
	if p := sources.TargetPath(input); p != "" {
		return p
	}
	lower := strings.ToLower(input)
	if strings.HasPrefix(lower, "file://") {
		rest := input[len("file://"):]
		if len(rest) >= 3 && rest[0] == '/' && rest[2] == ':' &&
			((rest[1] >= 'a' && rest[1] <= 'z') || (rest[1] >= 'A' && rest[1] <= 'Z')) {
			rest = rest[1:]
		}
		if p := sources.TargetPath(rest); p != "" {
			return p
		}
	}
	return ""
}

func (p *sessionParser) reportLimit(message string) {
	if p.limitReported {
		return
	}
	p.limitReported = true
	p.diag.AddCount("parse-limit-reached", 1, message)
}

func (p *sessionParser) consume(rec map[string]any) {
	p.lineSeq++
	topKind := strings.TrimSpace(sources.Str(rec, "kind"))
	if topKind == "AgentStateUpdatedEvent" || topKind == "AgentCurrentStatusUpdatedEvent" || topKind == "AgentPatchCreatedEvent" {
		return
	}
	payload := rec
	kind := topKind
	var eventMap map[string]any
	if ev := sources.Sub(rec, "event"); ev != nil {
		eventMap = ev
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
		if p.firstTS == "" || timestampEarlier(ts, p.firstTS) {
			p.firstTS = ts
		}
		if p.lastTS == "" || timestampEarlier(p.lastTS, ts) {
			p.lastTS = ts
		}
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.firstTS, p.meta.createdTS, p.fallbackTS, p.fileTS)
	switch kind {
	case "UserPromptEvent":
		if p.meta.subAgentID == "" && promptEligible(rec, eventMap, payload) {
			for _, part := range juniePromptParts(payload, rec) {
				cleaned := stripJunieReminders(part)
				if validPromptText(cleaned) {
					p.prompts.ScanText(cleaned)
				}
			}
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
			p.reportLimit("additional junie turns skipped")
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
	stepID := firstNonEmpty(
		strings.TrimSpace(sources.Str(payload, "stepId")),
		strings.TrimSpace(sources.Str(payload, "step_id")),
		strings.TrimSpace(sources.Str(payload, "messageId")),
	)
	key := stepID
	if key == "" {
		key = fmt.Sprintf("_line_%d", p.lineSeq)
	}
	state, ok := p.blocks[key]
	if !ok {
		if len(p.blocks) >= maxBlocks {
			p.reportLimit("additional junie blocks skipped")
			return
		}
		state = &blockState{order: p.nextOrder, stepID: stepID}
		p.nextOrder++
		p.blocks[key] = state
		p.blockOrder = append(p.blockOrder, key)
	}
	if state.firstTS == "" {
		state.firstTS = eventTS
	}
	state.lastTS = eventTS
	state.ts = eventTS
	state.outcome = inspectJunieOutcome(payload)
	switch kind {
	case "TerminalBlockUpdatedEvent":
		state.kind = "terminal"
		state.command = firstNonEmpty(
			sources.Str(payload, "command"),
			sources.Str(payload, "commandLine"),
			sources.Str(payload, "command_line"),
		)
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
		state.toolIn = toolInput(state.toolName, payload)
	}
}

func (p *sessionParser) finalize() *contract.Session {
	started := minTimestamp(p.meta.createdTS, p.firstTS)
	if started == "" {
		started = firstNonEmpty(p.fallbackTS, p.fileTS)
	}
	ended := maxTimestamp(p.meta.updatedTS, p.lastTS, p.firstTS, started)
	if ended == "" {
		ended = firstNonEmpty(p.fallbackTS, p.fileTS, started)
	}
	if started == "" {
		p.diag.AddCount("malformed-session-header", 1, "junie session timestamp missing")
		return nil
	}
	if ended == "" || timestampEarlier(ended, started) {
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
			p.reportLimit("additional junie actions skipped")
			return false
		}
		a.EventID = sources.EventID(p.sessionID, "events", seq)
		a.SessionID = p.sessionID
		a.Seq = seq
		if a.SourceType == "" {
			a.SourceType = "artifact"
		}
		if a.Confidence == "" {
			a.Confidence = "high"
		}
		if a.SourceRef == nil {
			a.SourceRef = p.sourceRef()
		}
		if p.meta.subAgentID != "" && a.SubAgentID == "" {
			a.SubAgentID = redact.Cap(p.meta.subAgentID, 200)
		}
		actions = append(actions, a)
		seq++
		return true
	}
	for _, key := range keys {
		st := p.blocks[key]
		callBase := st.stepID
		if callBase == "" {
			callBase = fmt.Sprintf("junie:call:%d", st.order+1)
		}
		turnID := redact.Cap(redact.Text(callBase), 200)
		switch st.kind {
		case "terminal":
			if strings.TrimSpace(st.command) == "" {
				continue
			}
			kind, class, input, signals := sources.Classify("bash", st.command)
			exit, duration, decision := finalizeJunieOutcome(st.outcome, kind, st, true)
			a := contract.ActionEvent{
				TS: st.ts, TurnID: turnID, ToolName: "terminal", Kind: kind, ToolClass: class,
				Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
				ToolCallID: redact.Cap(callBase, 200), Decision: decision,
			}
			if exit != nil {
				v := *exit
				a.ExitCode = &v
			}
			if duration != nil {
				v := *duration
				a.DurationMS = &v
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
				callID := callBase
				if len(st.files) > 1 {
					callID = fmt.Sprintf("%s#%d", callBase, i)
				}
				a := contract.ActionEvent{
					TS: st.ts, TurnID: turnID, ToolName: "view_files", Kind: kind, ToolClass: class,
					Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
					TargetPath: junieTargetPath(input), ToolCallID: redact.Cap(callID, 200),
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
				callID := callBase
				if len(st.changes) > 1 {
					callID = fmt.Sprintf("%s#%d", callBase, i)
				}
				a := contract.ActionEvent{
					TS: st.ts, TurnID: turnID, ToolName: "file_changes", Kind: kind, ToolClass: class,
					Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
					TargetPath: junieTargetPath(input), ToolCallID: redact.Cap(callID, 200),
				}
				if !addAction(a) {
					break
				}
			}
		case "tool":
			kind, class, input, signals := sources.Classify(junieToolClass(st.toolName), st.toolIn)
			exit, duration, decision := finalizeJunieOutcome(st.outcome, kind, st, false)
			a := contract.ActionEvent{
				TS: st.ts, TurnID: turnID, ToolName: redact.Cap(redact.Text(st.toolName), 200), Kind: kind, ToolClass: class,
				Input: input, RiskSignals: signals, EventType: contract.DefaultEventType(kind),
				ToolCallID: redact.Cap(callBase, 200), Decision: decision,
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = junieTargetPath(input)
			}
			if exit != nil {
				v := *exit
				a.ExitCode = &v
			}
			if duration != nil {
				v := *duration
				a.DurationMS = &v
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
	if p.meta.subAgentID != "" && p.meta.subAgentID != p.extID {
		sess.SubAgentID = redact.Cap(p.meta.subAgentID, 200)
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

func junieToolClass(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" {
		return ""
	}
	if l == "mcp" || strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp:") ||
		strings.HasPrefix(l, "mcp_") || strings.Contains(l, "mcptool") {
		if l == "mcp" {
			return "mcp"
		}
		rest := l
		switch {
		case strings.HasPrefix(rest, "mcp:"):
			rest = strings.TrimPrefix(rest, "mcp:")
		case strings.HasPrefix(rest, "mcp__"):
			rest = strings.TrimPrefix(rest, "mcp__")
		case strings.HasPrefix(rest, "mcp_"):
			rest = strings.TrimPrefix(rest, "mcp_")
		}
		rest = strings.NewReplacer("/", "__", ":", "__", ".", "__", "-", "_").Replace(rest)
		rest = strings.TrimLeft(rest, "_")
		if rest == "" {
			return "mcp"
		}
		return "mcp__" + rest
	}
	switch l {
	case "terminal", "shell", "bash", "run_command", "execute_command", "run_terminal_cmd", "exec", "execute", "run", "cmd":
		return "Bash"
	case "read", "view", "view_file", "view_files", "read_file", "cat", "open_file":
		return "Read"
	case "write", "write_file", "save_file", "create", "create_file":
		return "Write"
	case "edit", "edit_file", "str_replace", "str_replace_editor", "apply_patch", "applypatch", "patch", "multi_edit", "modify_file", "file_changes", "file_change":
		return "Edit"
	case "grep", "search", "search_files", "codebase_search", "semantic_search":
		return "Grep"
	case "glob", "list", "list_dir", "list_files", "find", "ls":
		return "Glob"
	case "web_fetch", "webfetch", "fetch", "fetch_url", "fetchurl", "web_search", "search_web", "read_url_content", "browser_navigate":
		return "FetchURL"
	case "task", "agent", "subagent", "delegate":
		return "Task"
	case "askuser", "ask_user", "ask_question", "questionnaire":
		return "AskUser"
	}
	switch {
	case strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case strings.Contains(l, "fetch") || strings.Contains(l, "http"):
		return "FetchURL"
	case strings.Contains(l, "grep") || strings.Contains(l, "search"):
		return "Grep"
	case strings.Contains(l, "list") || strings.Contains(l, "glob") || strings.Contains(l, "find"):
		return "Glob"
	case strings.Contains(l, "write") || strings.Contains(l, "save") || strings.Contains(l, "create_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch"):
		return "Edit"
	case strings.Contains(l, "read") || strings.Contains(l, "view") || strings.Contains(l, "cat"):
		return "Read"
	default:
		return name
	}
}

func toolInput(args ...any) string {
	var toolName string
	var payload map[string]any
	switch len(args) {
	case 0:
		return ""
	case 1:
		payload, _ = args[0].(map[string]any)
	default:
		if s, ok := args[0].(string); ok {
			toolName = s
		}
		payload, _ = args[1].(map[string]any)
	}
	if payload == nil {
		return ""
	}
	var source any = payload
	for _, key := range []string{"input", "arguments", "args", "params", "parameters"} {
		if v, ok := payload[key]; ok && v != nil {
			source = v
			break
		}
	}
	return junieSafeInput(toolName, source)
}

func valueInput(v any) string {
	return junieSafeInput("", v)
}

func junieSafeInput(toolName string, v any) string {
	m, raw := junieArgsValue(v)
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(junieToolClass(toolName))
	if len(m) == 0 {
		if raw == "" {
			return ""
		}
		if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
			return ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
			return ""
		}
		if junieRawScalarAllowed(lower, kind) {
			return raw
		}
		return ""
	}
	return junieExtractArgs(m, toolName, 0)
}

func junieArgsValue(v any) (map[string]any, string) {
	switch t := v.(type) {
	case map[string]any:
		return t, ""
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				switch p := parsed.(type) {
				case map[string]any:
					return p, ""
				case string:
					return nil, strings.TrimSpace(p)
				default:
					return nil, ""
				}
			}
			return nil, ""
		}
		return nil, raw
	}
	return nil, ""
}

func junieRawScalarAllowed(lower, kind string) bool {
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		return false
	}
	switch kind {
	case "bash", "read", "write", "edit", "grep", "glob", "fetchurl", "task", "askuser":
		return true
	}
	switch {
	case strings.Contains(lower, "read"), strings.Contains(lower, "write"), strings.Contains(lower, "edit"),
		strings.Contains(lower, "grep"), strings.Contains(lower, "search"), strings.Contains(lower, "fetch"),
		strings.Contains(lower, "url"), strings.Contains(lower, "list"), strings.Contains(lower, "glob"),
		strings.Contains(lower, "task"), strings.Contains(lower, "agent"), strings.Contains(lower, "ask"),
		strings.Contains(lower, "patch"):
		return true
	}
	return false
}

func junieNormalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func junieNormalizeArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[junieNormalizeKey(k)] = v
	}
	return out
}

func junieExtractArgs(args map[string]any, toolName string, depth int) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind := strings.ToLower(junieToolClass(toolName))
	norm := junieNormalizeArgs(args)
	if strings.HasPrefix(lower, "mcp") || kind == "mcp" {
		if lower == "mcp_tool" || lower == "mcp" || lower == "mcp_tool_use" || lower == "mcp_tool_call" {
			if tc := sources.Sub(args, "tool_call"); tc != nil {
				if nested, _ := junieArgsValue(tc["arguments"]); len(nested) > 0 {
					if v := junieMCPSafeInput(nested); v != "" {
						return v
					}
				}
				if v := junieMCPSafeInput(tc); v != "" {
					return v
				}
			}
		}
		if v := junieMCPSafeInput(args); v != "" {
			return v
		}
	}
	isPatch := lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch")
	if isPatch {
		if v := juniePatchPath(norm); v != "" {
			return v
		}
	}
	switch {
	case kind == "bash" || strings.Contains(lower, "command") || strings.Contains(lower, "terminal") || strings.Contains(lower, "shell"):
		if v := junieCommandInput(norm); v != "" {
			return v
		}
	case kind == "fetchurl" || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "web"):
		if v := junieFirstScalar(norm, "url", "uri", "endpoint", "link", "targeturl"); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "query", "queries", "q", "searchterm", "searchquery", "description"); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir"); v != "" {
			return v
		}
	case kind == "grep" || strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "query"):
		if v := junieFirstScalar(norm, "query", "queries", "pattern", "patterns", "regex", "regexpattern", "searchterm", "searchquery", "glob", "include", "filepattern", "description"); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "searchpath", "searchdirectory", "targetdirectory"); v != "" {
			return v
		}
	case kind == "glob" || strings.Contains(lower, "list") || strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls":
		if strings.Contains(lower, "glob") || strings.Contains(lower, "find") {
			if v := junieFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
				return v
			}
		}
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "directory", "dir", "targetdirectory", "directorypath", "searchpath", "searchdirectory", "absolutepath"); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "pattern", "patterns", "glob", "include", "filepattern"); v != "" {
			return v
		}
	case kind == "read":
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file", "resourceuri", "uri", "url"); v != "" {
			return v
		}
	case kind == "write" || strings.Contains(lower, "write") || strings.Contains(lower, "save") || strings.Contains(lower, "create_file"):
		if v := juniePatchPath(norm); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "targetfileuri", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "edit" || strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		if v := juniePatchPath(norm); v != "" {
			return v
		}
		if v := junieFirstScalar(norm, "path", "paths", "filepath", "files", "targetfile", "absolutepath", "absolutepathuri", "filename", "file"); v != "" {
			return v
		}
	case kind == "task" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if v := junieFirstScalar(norm, "description", "name", "title", "agenttype", "agent_type", "subagenttype", "subagent_type"); v != "" {
			return v
		}
	case kind == "askuser" || strings.Contains(lower, "askuser") || strings.Contains(lower, "ask_user") || strings.Contains(lower, "questionnaire"):
		if v := junieFirstScalar(norm, "questionnaire", "question", "questions", "title", "name"); v != "" {
			return v
		}
	}
	if strings.Contains(lower, "skill") {
		if v := junieFirstScalar(norm, "skill", "skillname", "name", "title"); v != "" {
			return v
		}
	}
	if v := junieFirstScalar(norm,
		"command", "cmd", "path", "paths", "filepath", "targetfile", "absolutepath", "absolutepathuri",
		"directory", "dir", "cwd", "workdir", "workingdirectory", "url", "uri", "endpoint",
		"query", "pattern", "regex", "glob", "include", "description", "name", "title", "id", "target",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "skill", "mode",
		"operation", "agenttype", "subagenttype", "question", "questionnaire"); v != "" {
		return v
	}
	if depth < 2 {
		for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
			if raw, ok := norm[container]; ok && raw != nil {
				if nested, _ := junieArgsValue(raw); len(nested) > 0 {
					if v := junieExtractArgs(nested, toolName, depth+1); v != "" {
						return v
					}
				}
			}
		}
	}
	return ""
}

func junieFirstScalar(norm map[string]any, keys ...string) string {
	for _, key := range keys {
		k := junieNormalizeKey(key)
		if v, ok := norm[k]; ok && v != nil {
			if s := junieScalarValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func junieScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return junieUnwrapArgString(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return strings.TrimSpace(x.String())
	case []any:
		for _, item := range x {
			if s := junieScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func junieUnwrapArgString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var decoded string
		if err := json.Unmarshal([]byte(s), &decoded); err == nil {
			return strings.TrimSpace(decoded)
		}
	}
	return s
}

func junieCommandInput(norm map[string]any) string {
	var extra []any
	for _, key := range []string{"args", "argv", "commandlineargs", "commandargs"} {
		if arr, ok := norm[key].([]any); ok && len(arr) > 0 {
			extra = arr
			break
		}
	}
	for _, key := range []string{"commandline", "command", "cmd", "shellcommand", "script", "commandtext"} {
		if v, ok := norm[key]; ok && v != nil {
			base := junieCommandValue(v)
			if base == "" {
				continue
			}
			if len(extra) > 0 {
				tokens := []string{base}
				okAll := true
				for _, item := range extra {
					s := junieScalarValue(item)
					if s == "" {
						okAll = false
						break
					}
					tokens = append(tokens, s)
				}
				if okAll {
					if reduced := junieReduceShellInvocation(tokens); reduced != "" {
						return reduced
					}
					return strings.Join(tokens, " ")
				}
			}
			return base
		}
	}
	return ""
}

func junieCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		raw := junieUnwrapArgString(c)
		if strings.HasPrefix(raw, "[") {
			var arr []any
			if json.Unmarshal([]byte(raw), &arr) == nil {
				if s := junieCommandValue(arr); s != "" {
					return s
				}
			}
		}
		return raw
	case []any:
		var parts []string
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				parts = append(parts, junieUnwrapArgString(item))
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); strings.TrimSpace(s) != "" {
					parts = append(parts, junieUnwrapArgString(s))
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		if len(parts) == 0 {
			return ""
		}
		if reduced := junieReduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func junieReduceShellInvocation(parts []string) string {
	if len(parts) < 3 {
		return ""
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(parts[0])))
	switch base {
	case "bash", "sh", "zsh", "fish", "dash", "ksh":
	default:
		return ""
	}
	for i := 1; i < len(parts)-1; i++ {
		p := strings.TrimSpace(parts[i])
		if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
			return strings.Join(parts[i+1:], " ")
		}
	}
	return ""
}

func juniePatchPath(norm map[string]any) string {
	if v := junieFirstScalar(norm, "path", "filepath", "targetfile", "absolutepath", "filename", "file"); v != "" {
		return v
	}
	for _, key := range []string{"input", "patch", "patchcontent", "diff"} {
		if v, ok := norm[key]; ok {
			if s, ok := v.(string); ok {
				if m := patchFileRe.FindStringSubmatch(s); len(m) == 2 {
					return strings.TrimSpace(m[1])
				}
			}
		}
	}
	return ""
}

func junieMCPSafeInput(args map[string]any) string {
	norm := junieNormalizeArgs(args)
	safeKeys := []string{
		"query", "queries", "searchterm", "searchquery", "pattern", "patterns", "regex", "glob",
		"path", "paths", "filepath", "files", "url", "uri", "endpoint", "description", "name",
		"title", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "dir", "mode",
		"server", "servername", "tool", "toolname", "resource", "resourceuri", "operation",
		"skill", "question", "questionnaire",
	}
	if v := junieFirstScalar(norm, safeKeys...); v != "" {
		return v
	}
	for _, container := range []string{"arguments", "argumentsjson", "args", "params", "parameters", "input", "mcptoolarguments"} {
		if raw, ok := norm[container]; ok && raw != nil {
			if nested, _ := junieArgsValue(raw); len(nested) > 0 {
				if v := junieFirstScalar(junieNormalizeArgs(nested), safeKeys...); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func juniePromptParts(maps ...map[string]any) []string {
	keys := []string{"presentablePrompt", "prompt", "text", "message", "content"}
	for _, m := range maps {
		if m == nil {
			continue
		}
		for _, key := range keys {
			v, ok := m[key]
			if !ok || v == nil {
				continue
			}
			if parts := juniePromptPartsValue(v); len(parts) > 0 {
				return parts
			}
		}
	}
	return nil
}

func juniePromptPartsValue(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			switch it := item.(type) {
			case string:
				if strings.TrimSpace(it) != "" {
					out = append(out, it)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(it, "type")))
				if typ != "" && typ != "text" && typ != "input_text" {
					continue
				}
				if s := sources.Str(it, "text"); strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
			}
		}
		return out
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(x, "type")))
		if typ != "" && typ != "text" && typ != "input_text" {
			return nil
		}
		if s := sources.Str(x, "text"); strings.TrimSpace(s) != "" {
			return []string{s}
		}
		if s := sources.Str(x, "content"); strings.TrimSpace(s) != "" {
			return []string{s}
		}
	}
	return nil
}

func promptEligible(maps ...map[string]any) bool {
	var expanded []map[string]any
	for _, m := range maps {
		if m == nil {
			continue
		}
		expanded = append(expanded, m)
		for _, key := range []string{"metadata", "meta", "user_input", "userInput", "message", "content"} {
			if sub := sources.Sub(m, key); sub != nil {
				expanded = append(expanded, sub)
			}
		}
	}
	for _, m := range expanded {
		if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
			return false
		}
		for _, key := range []string{
			"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
			"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
			"is_auto", "isAuto", "is_automated", "isAutomated",
			"subagent", "subAgent", "isSubagent", "is_subagent", "interAgent", "inter_agent",
		} {
			if truthyValue(m[key]) {
				return false
			}
		}
		for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
			if v, exists := m[key]; exists && v != nil && !truthyValue(v) {
				return false
			}
		}
		if v, exists := m["sender"]; exists && v != nil {
			return false
		}
		for _, key := range []string{"fromAgent", "from_agent", "senderAgent", "sender_agent", "subagentId", "subAgentId", "subagent_id", "sub_agent_id"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
		}
		if strings.TrimSpace(sources.Str(m, "hookEventName")) != "" ||
			strings.TrimSpace(sources.Str(m, "hookStatus")) != "" ||
			strings.TrimSpace(sources.Str(m, "hook_event_name")) != "" ||
			strings.TrimSpace(sources.Str(m, "hook_status")) != "" {
			return false
		}
		if agent := sources.Sub(m, "agent"); agent != nil {
			for _, key := range []string{"kind", "type", "role", "name"} {
				lower := strings.ToLower(strings.TrimSpace(sources.Str(agent, key)))
				if lower != "" && (strings.Contains(lower, "sub") || strings.Contains(lower, "worker") ||
					strings.Contains(lower, "child") || strings.Contains(lower, "delegate")) {
					return false
				}
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
			switch source {
			case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
				"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
			default:
				return false
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
			switch source {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "assistant", "model":
				return false
			}
		}
	}
	return true
}

func stripJunieReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range junieReminderBlocks {
			open := "<" + name
			idx := strings.Index(low, open)
			if idx < 0 {
				continue
			}
			after := idx + len(open)
			if after < len(low) {
				c := low[after]
				if c != '>' && c != ' ' && c != '\t' && c != '\r' && c != '\n' {
					continue
				}
			}
			if bestIdx < 0 || idx < bestIdx {
				bestIdx = idx
				bestName = name
			}
		}
		if bestIdx < 0 {
			return strings.TrimSpace(s)
		}
		gtRel := strings.Index(low[bestIdx:], ">")
		if gtRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		gt := bestIdx + gtRel
		closeNeedle := "</" + bestName
		closeRel := strings.Index(low[gt+1:], closeNeedle)
		if closeRel < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		closeAbs := gt + 1 + closeRel + len(closeNeedle)
		gt2 := strings.Index(low[closeAbs:], ">")
		if gt2 < 0 {
			return strings.TrimSpace(s[:bestIdx])
		}
		s = s[:bestIdx] + " " + s[closeAbs+gt2+1:]
	}
	return strings.TrimSpace(s)
}

func validPromptText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasPrefix(trimmed, "<") || isSystemText(trimmed) {
		return false
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			return false
		}
	}
	return true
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

// ── outcome inspection ──────────────────────────────────────────────

func inspectJunieOutcome(payload map[string]any) junieOutcome {
	var out junieOutcome
	applyMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					cv := v
					out.explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"duration_ms", "durationMs", "elapsed_ms", "elapsedMs", "elapsed_time_ms", "elapsedTimeMs", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt(raw); ok && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"duration_seconds", "durationSeconds", "elapsed_seconds", "elapsedSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := signedFloat(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthyValue(m[key]) {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok && !v {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected"} {
			if truthyValue(m[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthyValue(m[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background"} {
			if truthyValue(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
				lower := strings.ToLower(s)
				if !strings.Contains(lower, "complete") && !strings.Contains(lower, "done") && !strings.Contains(lower, "success") &&
					(strings.Contains(lower, "acknowledg") || strings.Contains(lower, "ack")) {
					out.acknowledged = true
				}
			}
		}
	}
	applyMap(payload)
	for _, key := range []string{"metadata", "result", "output", "action_result", "actionResult", "tool_result", "toolResult", "toolUseResult"} {
		if sub := sources.Sub(payload, key); sub != nil {
			applyMap(sub)
		}
	}
	text := collectJunieText(payload)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	out.text = text
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lower, marker) {
			out.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	return out
}

func (o *junieOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
		strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "acknowledg"):
		o.acknowledged = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func statusString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, k := range []string{"status", "state", "value", "name", "type"} {
			if s := sources.Str(x, k); strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func collectJunieText(payload map[string]any) string {
	keys := []string{"content", "output", "result", "text", "message", "combined_output", "combinedOutput",
		"combined", "raw_output", "rawOutput", "stdout", "stderr", "stdout_buffer", "stderr_buffer",
		"error", "error_message", "errorMessage"}
	var b strings.Builder
	var appendValue func(v any)
	appendValue = func(v any) {
		if b.Len() >= maxResultText {
			return
		}
		switch x := v.(type) {
		case string:
			remaining := maxResultText - b.Len()
			if remaining <= 0 {
				return
			}
			if len(x) > remaining {
				x = x[:remaining]
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(x)
		case map[string]any:
			for _, k := range []string{"text", "content", "output", "result", "message"} {
				if vv, ok := x[k]; ok {
					appendValue(vv)
				}
			}
		case []any:
			for _, item := range x {
				appendValue(item)
			}
		}
	}
	for _, k := range keys {
		if v, ok := payload[k]; ok && v != nil {
			appendValue(v)
		}
	}
	if sub := sources.Sub(payload, "result"); sub != nil {
		for _, k := range keys {
			if v, ok := sub[k]; ok && v != nil {
				appendValue(v)
			}
		}
	}
	return b.String()
}

func finalizeJunieOutcome(out junieOutcome, kind string, st *blockState, terminal bool) (*int, *int64, string) {
	var exit *int
	if out.explicitExit != nil {
		exit = clampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledged {
		exit = nil
	} else if kind == "bash" {
		if code, ok := exitCodeFromText(out.text); ok {
			exit = clampInt32(code)
		} else if noExitAcknowledgement(strings.ToLower(out.text)) {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else if terminal || out.success {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	} else if st != nil && st.firstTS != "" && st.lastTS != "" && st.firstTS != st.lastTS {
		startTs, serr := time.Parse(time.RFC3339Nano, st.firstTS)
		endTs, eerr := time.Parse(time.RFC3339Nano, st.lastTS)
		if serr == nil && eerr == nil && endTs.After(startTs) {
			if d := endTs.Sub(startTs).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				duration = &v
			}
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return exit, duration, decision
}

func exitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
				if v, ok := signedInt(m[key]); ok {
					return v, true
				}
			}
			for _, container := range []string{"result", "output"} {
				if sub := sources.Sub(m, container); sub != nil {
					for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
						if v, ok := signedInt(sub[key]); ok {
							return v, true
						}
					}
				}
			}
		}
	}
	matches := exitCodeRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return 0, false
	}
	last := matches[len(matches)-1]
	if len(last) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(last[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "backgrounded", "took longer than expected", "timed out",
		"command timed out", "timeout", "timed_out", "terminated by signal",
		"command was aborted before completion", "command aborted", "operation aborted",
		"interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined",
		"exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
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
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil && i >= 0 {
			return i, true
		}
	}
	return 0, false
}

func signedFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func mapValueOptional(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func truthyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func timestampEarlier(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	at, aerr := time.Parse(time.RFC3339Nano, a)
	bt, berr := time.Parse(time.RFC3339Nano, b)
	if aerr == nil && berr == nil {
		return at.Before(bt)
	}
	return a < b
}

func minTimestamp(vals ...string) string {
	var best string
	for _, v := range vals {
		if v == "" {
			continue
		}
		if best == "" || timestampEarlier(v, best) {
			best = v
		}
	}
	return best
}

func maxTimestamp(vals ...string) string {
	var best string
	for _, v := range vals {
		if v == "" {
			continue
		}
		if best == "" || timestampEarlier(best, v) {
			best = v
		}
	}
	return best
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
			if n, ok := nonNegInt(v); ok {
				return n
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
	return signedInt(v)
}

func tsFromAny(v any) string {
	const maxUnixMillis = int64(253402300799999)
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return ""
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return tsFromAny(f)
		}
	case float64:
		if t <= 0 || math.IsNaN(t) || math.IsInf(t, 0) {
			return ""
		}
		ms := int64(math.Round(t))
		if t < 1e12 {
			ms = int64(math.Round(t * 1000))
		}
		if ms <= 0 || ms > maxUnixMillis {
			return ""
		}
		return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			if t > maxUnixMillis {
				return ""
			}
			return time.UnixMilli(t).UTC().Format(time.RFC3339Nano)
		}
		if t > 253402300799 {
			return ""
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339Nano)
	case int:
		return tsFromAny(int64(t))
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
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
