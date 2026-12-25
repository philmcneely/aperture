// Package freehand reads Freehand session history under
// ${FREEHAND_HOME:-~/.freehand}/sessions/<session-id>/.
//
// Each session directory stores session.json (identity, created bound, cwd,
// worktree branch), config.json (provider/model metadata), optional task.md
// (the initial headless task with a leading <context> block), and
// log/journal.jsonl (append-only user/assistant/model_call/tool_call/
// tool_result/tool_error/reasoning/... events). This adapter parses the
// journal plus task.md so actions and usage reflect what actually ran,
// including events later cut from the model's self-editable transcript.
//
// Prompt-secret scanning is limited to genuine human user text: journal user
// entries with context_only=true (shared shell/context content) are skipped,
// a leading <context>...</context> block is stripped from user text and
// task.md, and assistant text, reasoning, tool arguments' file contents,
// tool results/output files, summaries, and synthetic/internal events are
// never scanned or emitted. Tool calls are bash-only in current hosts (other
// future tool names are classified generically); journal entries have no tool
// call IDs, so synthesized stable call IDs pair tool_call with the next
// matching tool_result/tool_error event, preserving exit_code and duration_s
// fields. Model calls become usage turns with cache read/write split out of
// input_tokens and tool-call counts attached to the requesting response;
// sessions without usage emit a zero-token session_rollup with model and
// tool-call metadata.
//
// Symlinked/non-regular artifacts are refused and malformed metadata/JSONL
// emits content-free diagnostics.
package freehand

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
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "freehand"

const (
	maxSessions       = 2000
	maxJournalRecords = 50_000
	maxTurns          = 2000
	maxActions        = 5000
	maxMetadataBytes  = 1024 * 1024
	maxTaskBytes      = 2 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range freehandRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func freehandHomeDir() string {
	if configured := strings.TrimSpace(os.Getenv("FREEHAND_HOME")); configured != "" {
		return filepath.Clean(configured)
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".freehand")
}

func freehandRoots() []string {
	dir := freehandHomeDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "sessions")}
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range freehandRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "Freehand sessions directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Freehand sessions skipped")
				break
			}
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			extID := strings.TrimSpace(entry.Name())
			if extID == "" || strings.HasPrefix(extID, ".") {
				continue
			}
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			sessionDir := filepath.Join(root, extID)
			if !realDir(sessionDir) {
				continue
			}
			journalPath := filepath.Join(sessionDir, "log", "journal.jsonl")
			info, err := os.Lstat(journalPath)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				opts.Diagnostics.AddCount("unreadable-session", 1, "Freehand session journal could not be read")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand journal refused")
				continue
			}
			if sources.FileMTimeMS(journalPath) < opts.SinceMillis {
				continue
			}
			sess := parseSessionDir(sessionDir, extID, opts.Attribution, opts.Diagnostics)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[key] = true
			count++
			out = append(out, *sess)
		}
	}
	return out, nil
}

// ── session parsing ─────────────────────────────────────────────────

type callMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	sourcePath string
	ts         time.Time
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	actions    []contract.ActionEvent
	pending    map[string][]callMeta
	seq        int
	callSeq    int
	toolCalls  int
}

func newActionBuilder(sessionID, sourcePath string) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		pending:    map[string][]callMeta{},
	}
}

func parseSessionDir(sessionDir, extID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	infoDoc, exists, ok := readOptionalJSON(filepath.Join(sessionDir, "session.json"), maxMetadataBytes, diag, "malformed-session-json", "Freehand session.json is malformed")
	if exists && !ok {
		return nil
	}
	if infoDoc == nil {
		infoDoc = map[string]any{}
	}
	cfgDoc, cfgExists, cfgOK := readOptionalJSON(filepath.Join(sessionDir, "config.json"), maxMetadataBytes, diag, "malformed-config-json", "Freehand config.json is malformed")
	if cfgExists && !cfgOK {
		cfgDoc = nil
	}
	createdTm, _ := parseTime(infoDoc["created"])
	worktreeBranch := ""
	if wt := sources.Sub(infoDoc, "worktree"); wt != nil {
		worktreeBranch = strings.TrimSpace(sources.Str(wt, "branch"))
	}
	provider := "freehand"
	model := ""
	if cfgDoc != nil {
		if p := strings.ToLower(strings.TrimSpace(sources.Str(cfgDoc, "provider"))); p != "" {
			provider = freehandProvider(p)
		}
		model = strings.TrimSpace(sources.Str(cfgDoc, "model"))
	}

	journalPath := filepath.Join(sessionDir, "log", "journal.jsonl")
	if !regularFile(journalPath) {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand journal refused")
		return nil
	}
	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(journalPath); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	if fileTm.IsZero() {
		if ms := sources.FileMTimeMS(filepath.Join(sessionDir, "session.json")); ms > 0 {
			fileTm = time.UnixMilli(ms).UTC()
		}
	}

	sessionID := sources.SessionID(slug, extID)
	b := newActionBuilder(sessionID, journalPath)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	var turnToolCounts []int
	currentTurn := -1
	startedTm := createdTm
	endedTm := createdTm
	recordCount := 0
	sawContent := false
	lastEventTm := time.Time{}

	updateBounds := func(tm time.Time) {
		if tm.IsZero() {
			return
		}
		if startedTm.IsZero() || tm.Before(startedTm) {
			startedTm = tm
		}
		if endedTm.IsZero() || tm.After(endedTm) {
			endedTm = tm
		}
		lastEventTm = tm
	}

	journalErr := sources.EachLineWithDiagnostics(journalPath, diag, func(rec map[string]any) bool {
		if recordCount >= maxJournalRecords {
			diag.AddCount("message-limit-reached", 1, "additional Freehand journal records skipped")
			return false
		}
		if rec == nil {
			diag.AddCount("malformed-session-line", 1, "Freehand journal record is not a JSON object")
			return true
		}
		idx := recordCount
		recordCount++
		tm, hasTm := parseTime(rec["ts"])
		if !hasTm || tm.IsZero() {
			if !lastEventTm.IsZero() {
				tm = lastEventTm.Add(time.Millisecond)
			} else if !fileTm.IsZero() {
				tm = fileTm.Add(time.Duration(idx) * time.Millisecond)
			} else if !createdTm.IsZero() {
				tm = createdTm.Add(time.Duration(idx) * time.Millisecond)
			} else {
				tm = time.UnixMilli(int64(idx)).UTC()
			}
		}
		updateBounds(tm)
		ts := formatTS(tm)
		kind := strings.ToLower(strings.TrimSpace(sources.Str(rec, "kind")))
		switch kind {
		case "user":
			contextOnly, _ := rec["context_only"].(bool)
			if !contextOnly {
				text := freehandVisibleText(sources.Str(rec, "text"))
				images, _ := intValue(rec["images"])
				if strings.TrimSpace(text) != "" {
					prompts.ScanText(text)
					sawContent = true
				}
				if images > 0 {
					sawContent = true
				}
			}
		case "assistant":
			if strings.TrimSpace(sources.Str(rec, "text")) != "" {
				sawContent = true
			}
		case "tool_call":
			tool := strings.TrimSpace(sources.Str(rec, "tool"))
			if tool == "" || strings.EqualFold(tool, "finish") {
				return true
			}
			sawContent = true
			rawInput := freehandArgsInput(rec["args"], tool)
			if b.addCall(tool, rawInput, tm, ts) && currentTurn >= 0 && currentTurn < len(turnToolCounts) {
				turnToolCounts[currentTurn]++
			}
		case "tool_result":
			sawContent = true
			tool := strings.TrimSpace(sources.Str(rec, "tool"))
			var exit *int
			if code, ok := intValue(rec["exit_code"]); ok {
				v := code
				exit = &v
			}
			var duration *int64
			if dur, ok := floatValue(rec["duration_s"]); ok && dur >= 0 {
				ms := int64(math.Round(dur * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					v := ms
					duration = &v
				}
			}
			b.addResult(tool, exit, duration, tm, ts)
		case "tool_error":
			sawContent = true
			b.addResult(strings.TrimSpace(sources.Str(rec, "tool")), nil, nil, tm, ts)
		case "model_call":
			counts, ok := parseUsage(rec)
			if !ok {
				currentTurn = -1
				return true
			}
			if len(turns) >= maxTurns {
				currentTurn = -1
				diag.AddCount("turn-limit-reached", 1, "additional Freehand usage turns skipped")
				return true
			}
			msgModel := strings.TrimSpace(sources.Str(rec, "model"))
			if msgModel == "" {
				msgModel = strings.TrimSpace(sources.Str(rec, "request_model"))
			}
			if msgModel == "" {
				msgModel = model
			}
			if msgModel != "" {
				model = msgModel
			}
			turn := contract.Turn{
				TurnID:           redact.Cap(fmt.Sprintf("%s:model_call:%d", extID, idx), 200),
				TS:               ts,
				ModelProvider:    redact.Cap(redact.Text(provider), 200),
				ModelSlug:        redact.Cap(redact.Text(msgModel), 200),
				InputTokens:      counts.input,
				OutputTokens:     counts.output,
				CacheReadTokens:  counts.cacheRead,
				CacheWriteTokens: counts.cacheWrite,
			}
			turns = append(turns, turn)
			turnToolCounts = append(turnToolCounts, 0)
			currentTurn = len(turns) - 1
			sawContent = true
		}
		return true
	})
	_ = journalErr

	// Headless sessions work from task.md without journaling a user event.
	if taskText := readTaskFile(filepath.Join(sessionDir, "task.md"), diag); taskText != "" {
		if visible := freehandVisibleText(taskText); strings.TrimSpace(visible) != "" {
			prompts.ScanText(visible)
			sawContent = true
		}
	}

	if recordCount == 0 && startedTm.IsZero() && fileTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "Freehand session timestamp missing")
		return nil
	}
	if startedTm.IsZero() {
		startedTm = fileTm
	}
	if endedTm.IsZero() || endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	if startedTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "Freehand session timestamp missing")
		return nil
	}
	startedAt := formatTS(startedTm)
	endedAt := formatTS(endedTm)

	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	for i := range turns {
		if i < len(turnToolCounts) && turnToolCounts[i] > 0 {
			tc := turnToolCounts[i]
			turns[i].ToolCallCount = &tc
		}
	}
	if len(turns) == 0 {
		if !sawContent && len(actions) == 0 {
			return nil
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	} else if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}

	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		GitBranch:         redact.Cap(worktreeBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
}

func freehandProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "openai-responses", "openai-chat", "openai":
		return "openai"
	case "anthropic":
		return "anthropic"
	case "copilot":
		return "copilot"
	}
	return "freehand"
}

func (b *actionBuilder) addCall(tool, rawInput string, tm time.Time, ts string) bool {
	name := strings.TrimSpace(tool)
	if name == "" {
		return false
	}
	b.callSeq++
	callID := "freehand:call:" + strconv.Itoa(b.callSeq)
	if len(b.actions) >= maxActions {
		b.toolCalls++
		b.pending[strings.ToLower(name)] = append(b.pending[strings.ToLower(name)], callMeta{
			tool: name, callID: callID, sourcePath: b.sourcePath, ts: tm,
		})
		return true
	}
	kind, class, input, signals := sources.Classify(name, rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "journal", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          ts,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, a)
	b.seq++
	b.toolCalls++
	key := strings.ToLower(name)
	b.pending[key] = append(b.pending[key], callMeta{
		tool: name, kind: kind, class: class, callID: callID, sourcePath: b.sourcePath, ts: tm,
	})
	return true
}

func (b *actionBuilder) addResult(tool string, exit *int, duration *int64, tm time.Time, ts string) {
	key := strings.ToLower(strings.TrimSpace(tool))
	if key == "" {
		return
	}
	queue := b.pending[key]
	if len(queue) == 0 {
		return
	}
	meta := queue[0]
	b.pending[key] = queue[1:]
	if len(b.actions) >= maxActions {
		return
	}
	if duration == nil && !meta.ts.IsZero() && !tm.IsZero() {
		if ms := tm.Sub(meta.ts).Milliseconds(); ms >= 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "journal", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(meta.tool, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── args, content, and metadata helpers ─────────────────────────────

func freehandVisibleText(raw string) string {
	if strings.HasPrefix(raw, "<context>") {
		if i := strings.Index(raw, "</context>"); i >= 0 {
			raw = raw[i+len("</context>"):]
		} else {
			return ""
		}
	}
	return strings.TrimSpace(raw)
}

func freehandArgsInput(v any, tool string) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return freehandArgsInput(m, tool)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		if strings.EqualFold(tool, "bash") {
			for _, key := range []string{"command", "cmd", "shell_command", "argv"} {
				if val, ok := t[key]; ok {
					if s := freehandCommandValue(val); s != "" {
						return s
					}
				}
			}
		}
		for _, key := range []string{
			"command", "cmd", "shell_command", "argv", "file_path", "filePath", "absolute_path",
			"path", "paths", "notebook_path", "url", "uri", "query", "pattern", "question",
			"prompt", "summary", "description",
		} {
			switch val := t[key].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			case []any:
				for _, item := range val {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func freehandCommandValue(v any) string {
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
				if s := sources.Str(item, "command"); s != "" {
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

type usageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func parseUsage(rec map[string]any) (usageCounts, bool) {
	readNum := func(key string) int64 {
		n, _ := int64Value(rec[key])
		if n < 0 {
			return 0
		}
		return n
	}
	in := readNum("input_tokens")
	cached := readNum("cached_tokens")
	written := readNum("cache_write_tokens")
	out := readNum("output_tokens")
	input := in - cached - written
	if input < 0 {
		input = 0
	}
	if input == 0 && out == 0 && cached == 0 && written == 0 {
		return usageCounts{}, false
	}
	return usageCounts{input: input, output: out, cacheRead: cached, cacheWrite: written}, true
}

func readOptionalJSON(path string, maxBytes int64, diag *sources.Diagnostics, malformedKind, malformedMsg string) (map[string]any, bool, bool) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, true
	}
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Freehand session metadata could not be read")
		return nil, true, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand session metadata refused")
		return nil, true, false
	}
	data, err := sources.ReadFileBounded(path, maxBytes)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Freehand session metadata could not be read")
		return nil, true, false
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount(malformedKind, 1, malformedMsg)
		return nil, true, false
	}
	return doc, true, true
}

func readTaskFile(path string, diag *sources.Diagnostics) string {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		diag.AddCount("unreadable-task", 1, "Freehand task.md could not be read")
		return ""
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Freehand task.md refused")
		return ""
	}
	data, err := sources.ReadFileBounded(path, maxTaskBytes)
	if err != nil {
		diag.AddCount("unreadable-task", 1, "Freehand task.md could not be read")
		return ""
	}
	return string(data)
}

func int64Value(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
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
			return int64Value(f)
		}
	}
	return 0, false
}

func intValue(v any) (int, bool) {
	n, ok := int64Value(v)
	if !ok || n < -2147483648 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

func floatValue(v any) (float64, bool) {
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
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func parseTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{
			time.RFC3339Nano, time.RFC3339,
			"2006-01-02T15:04:05-0700",
			"2006-01-02T15:04:05.999999999-0700",
			"2006-01-02T15:04:05",
		} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	case float64:
		if tm := timeFromEpoch(t); !tm.IsZero() {
			return tm, true
		}
	case int64:
		if tm := timeFromEpoch(float64(t)); !tm.IsZero() {
			return tm, true
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func timeFromEpoch(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC()
	}
	sec := int64(math.Floor(v))
	ns := int64(math.Round((v - float64(sec)) * 1e9))
	if ns >= 1e9 {
		sec++
		ns -= 1e9
	}
	if ns < 0 {
		ns = 0
	}
	return time.Unix(sec, ns).UTC()
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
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
