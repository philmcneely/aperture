// Package pi reads Pi coding-agent session transcripts stored as JSONL under
// ~/.pi/agent/sessions/<encoded-cwd>/<timestamp>_<session-id>.jsonl (or the
// PI_CODING_AGENT_DIR / PI_CODING_AGENT_SESSION_DIR overrides).
//
// Session files contain a header followed by a tree of typed entries linked by
// id/parentId. The active leaf is the last entry; walking parentId reconstructs
// the active branch without mixing abandoned branches. Version 1 linear files
// fall back to line order. Entry types include message (system, user,
// assistant, toolResult, bashExecution, legacy custom), model_change,
// thinking_level_change, usage, compaction, branch_summary, context_edit,
// custom_message, custom, label, and session_info.
//
// Prompt-secret scanning is limited to visible human user text in message
// entries (string content or text blocks; images and other payloads excluded,
// leading runtime reminder wrappers stripped). System/custom/developer
// messages, custom_message/compaction/branch summaries, assistant text and
// thinking, tool arguments, tool results, bash output, and metadata are never
// scanned or emitted as prompts. Subagent/fork lineage comes from the header
// parentSession path.
//
// Assistant messages with usage emit usage turns (input/output/cache read/cache
// write preserved separately, per-message tool-call counts); toolResult,
// usage, compaction, and branch_summary usage records emit additional turns.
// Sessions without usage emit a zero-token session_rollup with tool-call count.
// Tool-call blocks become classified actions with native/synthesized call IDs
// and safe scalar inputs only (commands, paths, patterns, URLs/queries,
// descriptions, successful MCP scalars; never file contents, edit old/new
// text, patches, prompts, or outputs). Tool results pair by toolCallId with
// structured or bash exit-code text, foreground success 0, errors/denials 1,
// cancelled/timeout/background acknowledgements without invented exits,
// explicit durationMs or explicit-timestamp call-to-result durations, and
// bashExecution records emit paired call/result actions. Symlinked/non-regular
// artifacts are refused and parse failures emit content-free diagnostics.
package pi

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

const slug = "pi"

const (
	maxFiles        = 1000
	maxSessions     = 2000
	maxEntries      = 20_000
	maxWalkDepth    = 6
	maxTurns        = 2000
	maxActions      = 5000
	maxDurationMS   = 31_536_000_000
	maxResultText   = 256 * 1024
	maxOutcomeDepth = 8
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	piReminderBlocks = [][2]string{
		{"<system-reminder>", "</system-reminder>"},
		{"<task-notification>", "</task-notification>"},
		{"<system-alert>", "</system-alert>"},
		{"<environment_details>", "</environment_details>"},
		{"<environment-details>", "</environment-details>"},
		{"<user_info>", "</user_info>"},
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range piRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func piRoots() []string {
	return paths.ResolveAll("pi.sessions")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range piRoots() {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "Pi sessions root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-"+slug+"-artifact", 1, "symlinked or non-regular Pi sessions root refused")
			continue
		}
		for _, fp := range walkPiSessionFiles(root, diag) {
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := parseFileForSlug(fp, slug, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if len(out) >= maxSessions {
				diag.AddCount("parse-limit-reached", 1, "additional Pi sessions skipped")
				return out, nil
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	return out, nil
}

func isPiSessionFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func walkPiSessionFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxWalkDepth || limitReported {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "Pi sessions directory could not be read")
			return
		}
		for _, entry := range entries {
			if limitReported {
				return
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			fp := filepath.Join(dir, name)
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Pi session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-"+slug+"-artifact", 1, "symlinked Pi session artifact refused")
				continue
			}
			if info.IsDir() {
				walk(fp, depth+1)
				continue
			}
			if !isPiSessionFile(name) {
				continue
			}
			if !info.Mode().IsRegular() {
				diag.AddCount("unsafe-"+slug+"-artifact", 1, "non-regular Pi session artifact refused")
				continue
			}
			if len(out) >= maxFiles {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional Pi session files skipped")
				return
			}
			out = append(out, fp)
		}
	}
	walk(root, 0)
	return out
}

// ParseSessionFile parses one Pi-format session JSONL file using toolSlug for
// derived session identifiers. Hosts embedding the Pi session format (for
// example Auggie 1.x and oh-my-pi) can reuse this parser without duplicating
// its logic.
func ParseSessionFile(fp, toolSlug string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if strings.TrimSpace(toolSlug) == "" {
		toolSlug = slug
	}
	return parseFileForSlug(fp, toolSlug, attr, diag)
}

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	return parseFileForSlug(fp, slug, attr, diag)
}

// ── session parsing ─────────────────────────────────────────────────

type piCall struct {
	callID string
	tool   string
	kind   string
	class  string
	turnID string
	ts     time.Time
}

type piPendingResult struct {
	exit     *int
	duration *int64
	ts       time.Time
	tsText   string
}

type piBuilder struct {
	sessionID   string
	sourcePath  string
	diag        *sources.Diagnostics
	seq         int
	callSeq     int
	toolCalls   int
	actions     []contract.ActionEvent
	calls       map[string]piCall
	pending     map[string]piPendingResult
	seenCalls   map[string]bool
	resultSeen  map[string]bool
	seenTurnIDs map[string]bool
	turns       []contract.Turn
	limitReport bool
}

func newPiBuilder(sessionID, sourcePath string, diag *sources.Diagnostics) *piBuilder {
	return &piBuilder{
		sessionID: sessionID, sourcePath: sourcePath, diag: diag,
		calls: map[string]piCall{}, pending: map[string]piPendingResult{},
		seenCalls: map[string]bool{}, resultSeen: map[string]bool{},
		seenTurnIDs: map[string]bool{},
	}
}

func (b *piBuilder) reportLimit(kind, msg string) {
	if b.limitReport {
		return
	}
	b.limitReport = true
	b.diag.AddCount(kind, 1, msg)
}

func (b *piBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *piBuilder) uniqueTurnID(base string) string {
	base = redact.Cap(redact.Text(strings.TrimSpace(base)), 200)
	if base == "" {
		base = "turn"
	}
	id := base
	for n := 2; b.seenTurnIDs[id]; n++ {
		suffix := ":" + strconv.Itoa(n)
		trimmed := base
		if max := 200 - len(suffix); len(trimmed) > max {
			trimmed = trimmed[:max]
		}
		id = trimmed + suffix
	}
	b.seenTurnIDs[id] = true
	return id
}

func (b *piBuilder) addTurn(turn contract.Turn) bool {
	if len(b.turns) >= maxTurns {
		b.reportLimit("parse-limit-reached", "additional Pi turns skipped")
		return false
	}
	b.turns = append(b.turns, turn)
	return true
}

func (b *piBuilder) addCall(name, callID, rawInput string, tm time.Time, ts, turnID string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		b.callSeq++
		callID = fmt.Sprintf("pi:call:%d", b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return callID, false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	normName := normalizePiToolName(name)
	kind, class, input, signals := sources.Classify(normName, rawInput)
	meta := piCall{callID: callID, tool: name, kind: kind, class: class, turnID: turnID, ts: tm}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportLimit("parse-limit-reached", "additional Pi actions skipped")
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(redact.Text(name), 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(redact.Text(callID), 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   b.sourceRef(),
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		b.actions = append(b.actions, a)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *piBuilder) addResult(callID string, exit *int, duration *int64, tm time.Time, ts string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen[key] {
		return
	}
	if meta, ok := b.calls[key]; ok {
		b.emitResult(meta, key, piPendingResult{exit: exit, duration: duration, ts: tm, tsText: ts})
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = piPendingResult{exit: exit, duration: duration, ts: tm, tsText: ts}
	}
}

func (b *piBuilder) emitResult(meta piCall, key string, rr piPendingResult) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		b.reportLimit("parse-limit-reached", "additional Pi actions skipped")
		return
	}
	duration := rr.duration
	if duration == nil && !meta.ts.IsZero() && !rr.ts.IsZero() {
		if ms := rr.ts.Sub(meta.ts).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	ts := rr.tsText
	if ts == "" && !rr.ts.IsZero() {
		ts = formatPiTS(rr.ts)
	}
	if ts == "" && !meta.ts.IsZero() {
		ts = formatPiTS(meta.ts)
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(meta.tool), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if rr.exit != nil {
		v := *rr.exit
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func parseFileForSlug(fp, toolSlug string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Pi session file could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-"+toolSlug+"-artifact", 1, "symlinked or non-regular Pi session transcript refused")
		return nil
	}
	fileTm := info.ModTime().UTC()

	var header map[string]any
	var entries []map[string]any
	limitHit := false
	readErr := sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		if m == nil {
			return true
		}
		typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
		if typ == "session" {
			if header == nil {
				header = m
			}
			return true
		}
		if header == nil {
			return true
		}
		if len(entries) >= maxEntries {
			limitHit = true
			return false
		}
		entries = append(entries, m)
		return true
	})
	if limitHit {
		diag.AddCount("parse-limit-reached", 1, "additional Pi session entries skipped")
	}
	if header == nil {
		if readErr == nil {
			diag.AddCount("malformed-session-header", 1, toolSlug+" session header missing or invalid")
		}
		return nil
	}
	externalID := strings.TrimSpace(sources.Str(header, "id"))
	if externalID == "" {
		diag.AddCount("malformed-session-header", 1, toolSlug+" session id missing")
		return nil
	}
	version := int64(1)
	if v, ok := header["version"]; ok && v != nil {
		n, ok := piInt64(v)
		if !ok || n < 1 {
			diag.AddCount("malformed-session-header", 1, toolSlug+" session format version invalid")
			return nil
		}
		if n > 3 {
			diag.AddCount("unsupported-session-format", 1, toolSlug+" session format version unsupported")
			return nil
		}
		version = n
	}

	active := piActiveEntries(entries, version)
	if len(active) == 0 {
		return nil
	}
	sessionID := sources.SessionID(toolSlug, externalID)
	b := newPiBuilder(sessionID, fp, diag)
	prompts := sources.NewPromptScanner()
	modelProvider, modelSlug := "", ""
	sawContent := false

	headerTm, hasHeaderTm := parsePiTime(header["timestamp"])
	var startedTm, endedTm time.Time
	updateBounds := func(tm time.Time, ok bool) {
		if !ok || tm.IsZero() {
			return
		}
		if startedTm.IsZero() || tm.Before(startedTm) {
			startedTm = tm
		}
		if endedTm.IsZero() || tm.After(endedTm) {
			endedTm = tm
		}
	}
	updateBounds(headerTm, hasHeaderTm)
	lastTm := headerTm
	if !hasHeaderTm {
		lastTm = fileTm
	}

	for entryIndex, entry := range active {
		typ := strings.ToLower(strings.TrimSpace(sources.Str(entry, "type")))
		entryID := strings.TrimSpace(sources.Str(entry, "id"))
		msg := sources.Sub(entry, "message")
		tm, hasTm := parsePiTime(entry["timestamp"])
		if !hasTm && msg != nil {
			tm, hasTm = parsePiTime(msg["timestamp"])
		}
		if hasTm {
			lastTm = tm
			updateBounds(tm, true)
		} else {
			tm = lastTm
		}
		ts := formatPiTS(tm)

		switch typ {
		case "model_change":
			if p := strings.TrimSpace(sources.Str(entry, "provider")); p != "" {
				modelProvider = p
			}
			if m := firstNonEmpty(sources.Str(entry, "modelId"), sources.Str(entry, "model_id"), sources.Str(entry, "model")); m != "" {
				modelSlug = m
			}

		case "message":
			if msg == nil {
				diag.AddCount("malformed-session-entry", 1, "Pi message entry missing message object")
				continue
			}
			role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
			switch role {
			case "user":
				if strings.TrimSpace(sources.Str(msg, "customType")) != "" || strings.TrimSpace(sources.Str(msg, "custom_type")) != "" {
					break
				}
				texts, present := piUserContent(msg["content"])
				if present {
					sawContent = true
				}
				for _, text := range texts {
					if cleaned := stripLeadingPiReminders(text); strings.TrimSpace(cleaned) != "" {
						prompts.ScanText(cleaned)
					}
				}

			case "assistant":
				sawContent = true
				if p := firstNonEmpty(sources.Str(msg, "provider"), sources.Str(msg, "responseProvider"), sources.Str(msg, "response_provider")); p != "" {
					modelProvider = p
				}
				if m := firstNonEmpty(sources.Str(msg, "responseModel"), sources.Str(msg, "model"), sources.Str(msg, "response_model")); m != "" {
					modelSlug = m
				}
				turnID := b.uniqueTurnID(piTurnID(entryID, len(b.turns)))
				calls, _ := piAssistantCalls(msg)
				msgCalls := 0
				for _, call := range calls {
					if _, ok := b.addCall(call.name, call.id, piToolInput(call.name, call.args), tm, ts, turnID); ok {
						msgCalls++
					}
				}
				if usage := sources.Sub(msg, "usage"); usage != nil {
					counts, _ := parsePiUsage(usage)
					turn := contract.Turn{
						TurnID:           turnID,
						TS:               ts,
						ModelProvider:    piProvider(modelProvider, modelSlug),
						ModelSlug:        piModelSlug(modelSlug),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}
					if msgCalls > 0 {
						tc := msgCalls
						turn.ToolCallCount = &tc
					}
					b.addTurn(turn)
				}

			case "toolresult", "tool_result", "tool":
				sawContent = true
				toolName := strings.TrimSpace(sources.Str(msg, "toolName"))
				callID := firstNonEmpty(
					sources.Str(msg, "toolCallId"),
					sources.Str(msg, "tool_call_id"),
					sources.Str(msg, "toolCallID"),
				)
				if usage := sources.Sub(msg, "usage"); usage != nil {
					counts, _ := parsePiUsage(usage)
					provider := firstNonEmpty(sources.Str(msg, "provider"), modelProvider)
					model := firstNonEmpty(sources.Str(msg, "model"), modelSlug)
					turn := contract.Turn{
						TurnID:           b.uniqueTurnID(piTurnID(entryID, len(b.turns))),
						TS:               ts,
						ModelProvider:    piProvider(provider, model),
						ModelSlug:        piModelSlug(model),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}
					b.addTurn(turn)
				}
				if callID != "" {
					kind := ""
					if meta, ok := b.calls[strings.ToLower(strings.TrimSpace(callID))]; ok {
						kind = meta.kind
					} else if toolName != "" {
						kind, _, _, _ = sources.Classify(normalizePiToolName(toolName), "")
					}
					outcome := inspectPiToolResult(msg, kind)
					b.addResult(callID, outcome.exit, outcome.duration, tm, ts)
				}

			case "bashexecution", "bash_execution":
				command := strings.TrimSpace(sources.Str(msg, "command"))
				if command == "" {
					break
				}
				sawContent = true
				callID := entryID
				if callID == "" {
					callID = fmt.Sprintf("%s:bash:%d", externalID, entryIndex)
				}
				if assigned, ok := b.addCall("bash", callID, command, tm, ts, ""); ok {
					b.addResult(assigned, piBashExecutionExit(msg), nil, tm, ts)
				}

			case "system", "developer", "custom", "hookmessage", "hook_message", "branchsummary", "compactionsummary", "branch_summary", "compaction_summary":
				// Never prompt-scanned or emitted.
			}

		case "usage":
			if usage := sources.Sub(entry, "usage"); usage != nil {
				counts, found := parsePiUsage(usage)
				if found {
					provider := firstNonEmpty(sources.Str(entry, "provider"), modelProvider)
					model := firstNonEmpty(sources.Str(entry, "model"), sources.Str(entry, "modelId"), modelSlug)
					turnID := b.uniqueTurnID(piTurnID(entryID, len(b.turns)))
					if b.addTurn(contract.Turn{
						TurnID:           turnID,
						TS:               ts,
						ModelProvider:    piProvider(provider, model),
						ModelSlug:        piModelSlug(model),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}) {
						sawContent = true
					}
				}
			}

		case "compaction", "branch_summary":
			if usage := sources.Sub(entry, "usage"); usage != nil {
				counts, found := parsePiUsage(usage)
				if found {
					provider := firstNonEmpty(sources.Str(entry, "provider"), modelProvider)
					model := firstNonEmpty(sources.Str(entry, "model"), sources.Str(entry, "modelId"), modelSlug)
					turnID := b.uniqueTurnID(piTurnID(entryID, len(b.turns)))
					if b.addTurn(contract.Turn{
						TurnID:           turnID,
						TS:               ts,
						ModelProvider:    piProvider(provider, model),
						ModelSlug:        piModelSlug(model),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}) {
						sawContent = true
					}
				}
			}

		case "custom_message", "custom", "context_edit", "label", "session_info", "thinking_level_change":
			// Metadata/context-only entries: bounds updated above; content never
			// prompt-scanned or emitted.
		}
	}

	if !sawContent {
		return nil
	}
	if startedTm.IsZero() {
		if hasHeaderTm {
			startedTm = headerTm
		} else {
			startedTm = fileTm
		}
	}
	if endedTm.IsZero() {
		endedTm = startedTm
	}
	if endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	startedAt := formatPiTS(startedTm)
	endedAt := formatPiTS(endedTm)
	turns := b.turns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: piProvider(modelProvider, modelSlug),
			ModelSlug:     piModelSlug(modelSlug),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	if parent := parentExternalID(sources.Str(header, "parentSession")); parent != "" && !strings.EqualFold(parent, externalID) {
		sess.ParentSessionID = sources.SessionID(toolSlug, parent)
	}
	return sess
}

// piActiveEntries reconstructs the active branch: version 1 files are linear
// line order; tree files walk parentId from the last entry (the active leaf)
// and reverse. Missing parentId on a tree entry is treated as sequential for
// tolerating hand-edited/older fixtures; cycles terminate via visited set.
func piActiveEntries(entries []map[string]any, version int64) []map[string]any {
	if len(entries) == 0 {
		return nil
	}
	if version <= 1 {
		return entries
	}
	idIndex := make(map[string]int, len(entries))
	for i, entry := range entries {
		id := strings.TrimSpace(sources.Str(entry, "id"))
		if id == "" {
			id = fmt.Sprintf("@entry:%d", i)
		}
		idIndex[id] = i
	}
	visited := make([]bool, len(entries))
	var path []map[string]any
	cur := len(entries) - 1
	for cur >= 0 && cur < len(entries) && !visited[cur] {
		visited[cur] = true
		entry := entries[cur]
		path = append(path, entry)
		rawParent, hasParent := entry["parentId"]
		next := -1
		if !hasParent {
			if cur > 0 {
				next = cur - 1
			}
		} else if rawParent != nil {
			pid, _ := rawParent.(string)
			pid = strings.TrimSpace(pid)
			if pid != "" {
				if idx, ok := idIndex[pid]; ok && !visited[idx] {
					next = idx
				}
			}
		}
		cur = next
	}
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

// ── assistant/user/tool content helpers ─────────────────────────────

type piCallSpec struct {
	name string
	id   string
	args any
}

func piAssistantCalls(msg map[string]any) ([]piCallSpec, bool) {
	var calls []piCallSpec
	contentPresent := false
	switch v := msg["content"].(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			contentPresent = true
		}
	case []any:
		for _, raw := range v {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					contentPresent = true
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			switch typ {
			case "toolcall", "tool_call":
				contentPresent = true
				name := strings.TrimSpace(sources.Str(block, "name"))
				if name == "" {
					continue
				}
				args := block["arguments"]
				if args == nil {
					args = block["input"]
				}
				calls = append(calls, piCallSpec{
					name: name, id: strings.TrimSpace(sources.Str(block, "id")), args: args,
				})
			case "text", "input_text", "output_text":
				if strings.TrimSpace(sources.Str(block, "text")) != "" {
					contentPresent = true
				}
			default:
				if typ != "" {
					contentPresent = true
				}
			}
		}
	case map[string]any:
		contentPresent = true
	}
	for _, key := range []string{"tool_calls", "toolCalls"} {
		arr, ok := msg[key].([]any)
		if !ok {
			continue
		}
		for _, raw := range arr {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(sources.Str(m, "name"))
			args := m["arguments"]
			if args == nil {
				args = m["input"]
			}
			if fn := sources.Sub(m, "function"); fn != nil {
				if name == "" {
					name = strings.TrimSpace(sources.Str(fn, "name"))
				}
				if args == nil {
					args = fn["arguments"]
				}
			}
			if name == "" {
				continue
			}
			contentPresent = true
			calls = append(calls, piCallSpec{
				name: name,
				id:   firstNonEmpty(sources.Str(m, "id"), sources.Str(m, "toolCallId"), sources.Str(m, "tool_call_id")),
				args: args,
			})
		}
	}
	return calls, contentPresent
}

func piUserContent(content any) ([]string, bool) {
	switch v := content.(type) {
	case string:
		if v == "" {
			return nil, false
		}
		return []string{v}, true
	case []any:
		present := false
		var texts []string
		for _, raw := range v {
			if s, ok := raw.(string); ok {
				if s != "" {
					present = true
					texts = append(texts, s)
				}
				continue
			}
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ == "" || typ == "text" || typ == "input_text" {
				if text := sources.Str(block, "text"); text != "" {
					present = true
					texts = append(texts, text)
				}
				continue
			}
			present = true // image/file/other payload: content exists, never text scanned
		}
		return texts, present
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if typ == "" || typ == "text" || typ == "input_text" {
			if text := sources.Str(v, "text"); text != "" {
				return []string{text}, true
			}
		}
		return nil, true
	}
	return nil, false
}

func stripLeadingPiReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		s = strings.TrimLeft(s, " \t\r\n")
		stripped := false
		for _, block := range piReminderBlocks {
			if !strings.HasPrefix(s, block[0]) {
				continue
			}
			end := strings.Index(s, block[1])
			if end < 0 {
				return ""
			}
			s = s[end+len(block[1]):]
			stripped = true
			break
		}
		if stripped {
			continue
		}
		if strings.HasPrefix(s, "<skill") {
			gt := strings.Index(s, ">")
			if gt < 0 {
				return ""
			}
			end := strings.Index(s[gt+1:], "</skill>")
			if end < 0 {
				return ""
			}
			s = s[gt+1+end+len("</skill>"):]
			continue
		}
		return s
	}
	return s
}

func piContentText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if typ == "" || typ == "text" || typ == "input_text" || typ == "output_text" {
			return sources.Str(v, "text")
		}
	case []any:
		var parts []string
		for _, raw := range v {
			if s := piContentText(raw); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func piToolResultText(msg map[string]any) string {
	text := piContentText(msg["content"])
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	return text
}

// ── tool name normalization and safe inputs ─────────────────────────

func normalizePiToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") ||
		strings.HasPrefix(lower, "listmcp") || strings.HasPrefix(lower, "readmcp") {
		rest := lower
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
	switch lower {
	case "bash", "shell", "terminal", "exec", "execute", "run_terminal_cmd", "run_command":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "str_replace", "strreplace", "multiedit", "multi_edit", "editnotebook", "edit_notebook", "notebookedit", "delete":
		return "edit"
	case "grep", "search", "semantic_search", "codebase_search", "web_search":
		if lower == "web_search" {
			return "web_fetch"
		}
		return "grep"
	case "find", "glob", "ls", "list", "list_dir", "list_files":
		return "glob"
	case "webfetch", "web_fetch", "fetch", "fetch_url", "fetchurl":
		return "FetchURL"
	case "websearch", "x_search", "xsearch":
		return "web_fetch"
	case "task", "agent", "subagent", "delegate", "create_agent", "spawn_agent":
		return "subagent_actor"
	}
	return trimmed
}

var piSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "search_term", "searchTerm", "pattern", "regex",
	"include", "glob", "glob_pattern", "globPattern", "filePattern",
	"description", "name", "title", "id", "target", "agent_type", "agentType",
	"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
	"toolName", "resource", "resource_uri", "skill", "mode", "operation",
	"offset", "limit", "task_id", "taskId", "session_id", "shell_id", "artifact_id",
}

var piMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "regex", "glob", "description", "name",
	"id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func piArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				if m, ok := parsed.(map[string]any); ok {
					return m, ""
				}
				if s, ok := parsed.(string); ok {
					return nil, strings.TrimSpace(s)
				}
				return nil, ""
			}
			return nil, trimmed
		}
		return nil, trimmed
	}
	return nil, ""
}

func piToolInput(rawName string, rawArgs any) string {
	norm := normalizePiToolName(rawName)
	lower := strings.ToLower(strings.TrimSpace(rawName))
	args, rawString := piArgsMap(rawArgs)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "argv"} {
				if s := piCommandValue(args[key]); s != "" {
					return s
				}
			}
			return ""
		}
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := piScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchText", "patch_text", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := piPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return piPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := piScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read", "write", "edit":
		return get("path", "file_path", "filePath", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath")
	case "grep":
		return get("pattern", "query", "regex", "path", "directory", "target_directory", "targetDirectory")
	case "glob":
		return get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory", "target_directory", "targetDirectory")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("search_term", "searchTerm", "query", "queries", "url", "uri")
		}
		return get("url", "uri", "query", "queries")
	case "subagent_actor":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	}
	if strings.HasPrefix(norm, "mcp") {
		for _, key := range piMCPSafeKeys {
			if s := piScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input"} {
			if nested, _ := piArgsMap(args[container]); nested != nil {
				for _, key := range piMCPSafeKeys {
					if s := piScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	if strings.Contains(lower, "question") || strings.Contains(lower, "ask") {
		if s := get("question", "title", "name", "description"); s != "" {
			return s
		}
	}
	for _, key := range piSafeInputKeys {
		if s := piScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func piScalarValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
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
			if s := piScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func piCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
					parts = append(parts, s)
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
		if len(parts) >= 3 {
			for i := 1; i < len(parts)-1; i++ {
				p := strings.TrimSpace(parts[i])
				if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
					return strings.Join(parts[i+1:], " ")
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func piPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type piOutcome struct {
	exit       *int
	duration   *int64
	hasError   bool
	denied     bool
	timedOut   bool
	cancelled  bool
	background bool
}

func inspectPiToolResult(msg map[string]any, kind string) piOutcome {
	var out piOutcome
	if piBoolField(msg, "isError") || piBoolField(msg, "is_error") {
		out.hasError = true
	}
	scanPiOutcome(msg, &out, 0)
	for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status"} {
		if v, exists := msg[key]; exists && v != nil {
			if n, ok := piInt64(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				out.exit = &cv
			}
		}
	}
	for _, key := range []string{"durationMs", "duration_ms"} {
		if v, exists := msg[key]; exists && v != nil {
			if n, ok := piInt64(v); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				out.duration = &dv
			}
		}
	}
	text := piToolResultText(msg)
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied",
		"request was rejected",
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
	for _, marker := range []string{"command aborted", "operation aborted", "command cancelled", "command canceled", "was cancelled", "was canceled", "cancelled", "canceled", "interrupted"} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{"running in background", "moved to background", "backgrounded"} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	out.exit = computePiExit(kind, out, text)
	return out
}

func scanPiOutcome(v any, out *piOutcome, depth int) {
	if v == nil || depth > maxOutcomeDepth {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			raw := t[key]
			lower := strings.ToLower(key)
			switch lower {
			case "content", "nestedcalls", "nested_calls", "output", "stdout", "stderr", "text",
				"diff", "patch", "oldtext", "newtext", "old_string", "new_string", "fulloutputpath":
				continue
			}
			switch lower {
			case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
				if n, ok := piInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					cv := int(n)
					out.exit = &cv
				}
			case "durationms", "duration_ms", "elapsedms", "elapsed_ms":
				if n, ok := piInt64(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.duration = &dv
				}
			case "durationseconds", "duration_seconds", "wall_time_seconds", "walltimeseconds":
				if f, ok := piFloat(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.duration = &dv
					}
				}
			case "timedout", "timed_out":
				if piFlagEnabled(raw) {
					out.timedOut = true
				}
			case "timeout":
				if mapValue(raw) != nil || piFlagEnabled(raw) {
					out.timedOut = true
				}
			case "cancelled", "canceled", "aborted":
				if piFlagEnabled(raw) || mapValue(raw) != nil {
					out.cancelled = true
				}
			case "background", "isbackground", "is_background", "backgrounded":
				if piFlagEnabled(raw) {
					out.background = true
				}
			case "denied", "rejected", "permissiondenied", "permission_denied":
				if piFlagEnabled(raw) || mapValue(raw) != nil {
					out.denied = true
				}
			case "error", "failure", "spawnerror", "spawn_error":
				if piFlagEnabled(raw) || mapValue(raw) != nil {
					out.hasError = true
				}
			case "iserror", "is_error":
				if piFlagEnabled(raw) {
					out.hasError = true
				}
			case "success":
				if b, ok := raw.(bool); ok && !b {
					out.hasError = true
				}
			case "status":
				if s, ok := raw.(string); ok {
					switch strings.ToLower(strings.TrimSpace(s)) {
					case "error", "failed", "failure":
						out.hasError = true
					case "cancelled", "canceled", "aborted":
						out.cancelled = true
					case "timed_out", "timeout":
						out.timedOut = true
					case "denied", "rejected":
						out.denied = true
					}
				}
			}
			switch raw.(type) {
			case map[string]any, []any:
				scanPiOutcome(raw, out, depth+1)
			}
		}
	case []any:
		for _, item := range t {
			scanPiOutcome(item, out, depth+1)
		}
	}
}

func computePiExit(kind string, out piOutcome, text string) *int {
	if out.exit != nil {
		v := *out.exit
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			return &v
		}
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.cancelled || out.background {
		return nil
	}
	if kind == "bash" {
		if code, ok := piLastExitCode(text); ok {
			v := code
			return &v
		}
		if piNoExitAcknowledgement(strings.ToLower(text)) {
			return nil
		}
		if out.hasError {
			v := 1
			return &v
		}
		v := 0
		return &v
	}
	if out.hasError {
		v := 1
		return &v
	}
	return nil
}

func piBashExecutionExit(msg map[string]any) *int {
	if piBoolField(msg, "cancelled") {
		return nil
	}
	for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status"} {
		if v, exists := msg[key]; exists && v != nil {
			if n, ok := piInt64(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				code := int(n)
				return &code
			}
		}
	}
	return nil
}

func piNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "process terminated by signal",
		"command was interrupted", "interrupted", "canceled", "cancelled",
		"killed", "aborted", "context canceled", "deadline exceeded",
		"terminated without an exit code", "exit code: <undefined",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func piLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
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

// ── usage and model helpers ─────────────────────────────────────────

type piUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

func parsePiUsage(usage map[string]any) (piUsage, bool) {
	read := func(keys ...string) (int64, bool) {
		for _, key := range keys {
			if v, ok := usage[key]; ok && v != nil {
				n, ok := piInt64(v)
				if !ok || n < 0 {
					return 0, true
				}
				return n, true
			}
		}
		return 0, false
	}
	var out piUsage
	var found bool
	if n, ok := read("input", "input_tokens", "inputTokens", "prompt_tokens", "promptTokens"); ok {
		out.input = n
		found = true
	}
	if n, ok := read("output", "output_tokens", "outputTokens", "completion_tokens", "completionTokens"); ok {
		out.output = n
		found = true
	}
	if n, ok := read("cacheRead", "cache_read", "cacheReadInputTokens", "cache_read_input_tokens", "cached_tokens", "cachedTokens"); ok {
		out.cacheRead = n
		found = true
	}
	if n, ok := read("cacheWrite", "cache_write", "cacheWriteInputTokens", "cache_creation_input_tokens", "cacheCreationInputTokens"); ok {
		out.cacheWrite = n
		found = true
	}
	return out, found
}

func piProvider(provider, model string) string {
	p := strings.TrimSpace(provider)
	if p == "" {
		p = inferPiProvider(model)
	}
	if p == "" {
		return ""
	}
	return redact.Cap(redact.Text(p), 200)
}

func piModelSlug(model string) string {
	return redact.Cap(redact.Text(strings.TrimSpace(model)), 200)
}

func inferPiProvider(model string) string {
	name := strings.TrimSpace(model)
	if name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	if idx := strings.Index(lower, "/"); idx > 0 {
		prefix := strings.TrimSpace(lower[:idx])
		if prefix != "" && prefix != "pi" {
			return prefix
		}
		lower = lower[idx+1:]
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"), strings.HasPrefix(lower, "o3"),
		strings.HasPrefix(lower, "o4"), strings.HasPrefix(lower, "o5"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
}

// ── timestamps and small helpers ────────────────────────────────────

func parsePiTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UTC(), true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return piUnixTime(f), true
		}
		return time.Time{}, false
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return time.Time{}, false
		}
		return piUnixTime(t), true
	case int:
		return piUnixTime(float64(t)), true
	case int64:
		return piUnixTime(float64(t)), true
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return piUnixTime(f), true
		}
	}
	return time.Time{}, false
}

func piUnixTime(v float64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	ms := int64(v)
	if math.Abs(v) < 1e12 {
		ms = int64(math.Round(v * 1000))
	}
	return time.UnixMilli(ms).UTC()
}

func formatPiTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func entryTS(m map[string]any) string {
	tm, ok := parsePiTime(m["timestamp"])
	if !ok {
		if msg := sources.Sub(m, "message"); msg != nil {
			tm, ok = parsePiTime(msg["timestamp"])
		}
	}
	if !ok {
		return ""
	}
	return formatPiTS(tm)
}

func piTurnID(entryID string, n int) string {
	if strings.TrimSpace(entryID) != "" {
		return entryID
	}
	return fmt.Sprintf("turn_%d", n)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, ".zstd")
	raw = strings.TrimSuffix(raw, ".zst")
	base := raw
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".jsonl")
	if i := strings.LastIndex(base, "_"); i >= 0 && i+1 < len(base) {
		return base[i+1:]
	}
	return base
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
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func piInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
		}
	}
	return 0, false
}

func piFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func piBoolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	return piFlagEnabled(m[key])
}

func piFlagEnabled(raw any) bool {
	switch x := raw.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case float64:
		return x != 0 && !math.IsNaN(x)
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}
