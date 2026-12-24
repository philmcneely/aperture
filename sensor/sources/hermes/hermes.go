// Package hermes reads Hermes Agent session stores under the Hermes home
// (~/.hermes, %LOCALAPPDATA%/hermes, or HERMES_HOME), including named
// profiles under profiles/*/:
//
//   - state.db (SQLite, WAL-safe bounded snapshot): sessions, messages, and
//     session_model_usage rows. Messages are OpenAI chat-completion rows with
//     JSON content/prefix and tool_calls JSON; session_model_usage carries
//     canonical per-model token aggregates.
//   - sessions/<id>.jsonl diverts (messages a live process could not write to
//     state.db) and legacy sessions/session_*.json snapshots.
//
// Prompt-secret scanning is limited to human user rows in scan-eligible
// sessions (cron/subagent prompts, display_kind markers, synthetic reminders,
// system prompts, reasoning, assistant text, and tool output are excluded).
// Tool calls become classified actions with call IDs; tool results pair by
// call ID with exit codes/decisions and derived durations. WAL snapshots are
// read through sensor/sqlitesafe.
package hermes

import (
	"database/sql"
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
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "hermes"

const (
	maxSessions       = 2000
	maxActions        = 5000
	maxTurns          = 2000
	maxMessagesPerSes = 10_000
	maxUsageRows      = 500
	maxLegacyJSONSize = 32 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("hermes.home") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	homes := hermesHomes()
	for _, home := range homes {
		scanStateDB(home, opts, seen, &out, &count)
	}
	for _, home := range homes {
		scanLegacyJSON(home, opts, seen, &out, &count)
	}
	for _, home := range homes {
		scanDiverts(home, opts, seen, &out, &count)
	}
	return out, nil
}

func hermesHomes() []string {
	var homes []string
	seen := map[string]bool{}
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		homes = append(homes, path)
	}
	for _, root := range paths.ResolveAll("hermes.home") {
		add(root)
		profiles := filepath.Join(root, "profiles")
		if !realDir(profiles) {
			continue
		}
		entries, err := os.ReadDir(profiles)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.Type().IsDir() {
				continue
			}
			add(filepath.Join(profiles, entry.Name()))
		}
	}
	return homes
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// ── state.db ────────────────────────────────────────────────────────

func scanStateDB(home string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	dbPath := filepath.Join(home, "state.db")
	if !regularFile(dbPath) {
		return
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "hermes state.db could not be opened")
		return
	}
	defer cleanup()
	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "hermes sessions table unavailable")
		return
	}
	messageCols, err := tableColumns(db, "messages")
	if err != nil {
		messageCols = nil
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "hermes messages table unavailable")
	}
	usageCols, _ := tableColumns(db, "session_model_usage")

	order := "rowid ASC"
	if sessionCols["started_at"] {
		order = "started_at ASC"
	}
	query := fmt.Sprintf(
		`SELECT %s FROM sessions ORDER BY %s LIMIT %d`,
		strings.Join([]string{
			sqlCol(sessionCols, "id"),
			sqlCol(sessionCols, "source"),
			sqlCol(sessionCols, "model"),
			sqlCol(sessionCols, "parent_session_id"),
			sqlCol(sessionCols, "started_at"),
			sqlCol(sessionCols, "ended_at"),
			sqlCol(sessionCols, "end_reason"),
			sqlCol(sessionCols, "cwd"),
			sqlCol(sessionCols, "git_branch"),
			sqlCol(sessionCols, "git_repo_root"),
			sqlCol(sessionCols, "title"),
			sqlCol(sessionCols, "last_activity_at"),
			sqlCol(sessionCols, "input_tokens"),
			sqlCol(sessionCols, "output_tokens"),
			sqlCol(sessionCols, "cache_read_tokens"),
			sqlCol(sessionCols, "cache_write_tokens"),
			sqlCol(sessionCols, "billing_provider"),
		}, ", "),
		order,
		maxSessions,
	)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "hermes sessions query failed")
		return
	}
	defer rows.Close()

	fileTS := ""
	if ms := sources.FileMTimeMS(dbPath); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	for rows.Next() {
		var idRaw, sourceRaw, modelRaw, parentRaw, startedRaw, endedRaw, endReasonRaw, cwdRaw, branchRaw, repoRaw, titleRaw, activityRaw, inRaw, outRaw, crRaw, cwRaw, billingRaw any
		if err := rows.Scan(
			&idRaw, &sourceRaw, &modelRaw, &parentRaw, &startedRaw, &endedRaw,
			&endReasonRaw, &cwdRaw, &branchRaw, &repoRaw, &titleRaw, &activityRaw,
			&inRaw, &outRaw, &crRaw, &cwRaw, &billingRaw,
		); err != nil {
			continue
		}
		id := strings.TrimSpace(anyString(idRaw))
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional hermes sessions skipped")
			return
		}
		*count++
		source := strings.ToLower(strings.TrimSpace(anyString(sourceRaw)))
		model := strings.TrimSpace(anyString(modelRaw))
		provider := hermesProvider(anyString(billingRaw), model)
		parentID := strings.TrimSpace(anyString(parentRaw))
		branch := strings.TrimSpace(anyString(branchRaw))
		scanPrompts := !(source == "cron" || source == "subagent" || strings.HasPrefix(source, "subagent"))
		subAgentID := ""
		if source == "subagent" || strings.HasPrefix(source, "subagent") {
			subAgentID = id
		}
		b := newBuilder(opts.Attribution, opts.Diagnostics, id, model, provider, parentID, branch, subAgentID, scanPrompts, fileTS)
		if t := timeFromEpoch(anyFloat(startedRaw)); !t.IsZero() {
			b.setBoundsStart(t)
		}
		if t := timeFromEpoch(anyFloat(endedRaw)); !t.IsZero() {
			b.observeTime(t)
		}
		if t := timeFromEpoch(anyFloat(activityRaw)); !t.IsZero() {
			b.observeTime(t)
		}
		if len(messageCols) > 0 {
			loadStateMessages(db, messageCols, id, b, opts.Diagnostics)
		}
		if len(usageCols) > 0 {
			loadUsageTurns(db, usageCols, id, b, opts.Diagnostics)
		}
		if len(b.turns) == 0 {
			b.addRollup(
				nonNeg(anyInt(inRaw)), nonNeg(anyInt(outRaw)),
				nonNeg(anyInt(crRaw)), nonNeg(anyInt(cwRaw)),
			)
		}
		sess := b.finalize()
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		seen[key] = true
		*out = append(*out, *sess)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "hermes sessions scan ended early")
	}
}

type hermesMessage struct {
	ID               string
	Role             string
	Content          any
	ToolCallID       string
	ToolCalls        any
	ToolName         string
	Timestamp        float64
	HasTimestamp     bool
	FinishReason     string
	Reasoning        string
	ReasoningContent string
	DisplayKind      string
}

func loadStateMessages(db *sql.DB, cols map[string]bool, sessionID string, b *builder, diag *sources.Diagnostics) {
	tsExpr := sqlCol(cols, "timestamp")
	order := "rowid ASC"
	if cols["timestamp"] {
		order = tsExpr + " ASC"
		if cols["id"] {
			order += ", id ASC"
		}
	} else if cols["id"] {
		order = "id ASC"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM messages WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "id"), sqlCol(cols, "role"), sqlCol(cols, "content"),
		sqlCol(cols, "tool_call_id"), sqlCol(cols, "tool_calls"), sqlCol(cols, "tool_name"),
		sqlCol(cols, "timestamp"), sqlCol(cols, "finish_reason"), sqlCol(cols, "reasoning"),
		sqlCol(cols, "reasoning_content"), sqlCol(cols, "display_kind"),
		order, maxMessagesPerSes,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes messages query failed")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var idRaw, roleRaw, contentRaw, toolCallIDRaw, toolCallsRaw, toolNameRaw, tsRaw, finishRaw, reasoningRaw, reasoningContentRaw, displayKindRaw any
		if err := rows.Scan(
			&idRaw, &roleRaw, &contentRaw, &toolCallIDRaw, &toolCallsRaw, &toolNameRaw,
			&tsRaw, &finishRaw, &reasoningRaw, &reasoningContentRaw, &displayKindRaw,
		); err != nil {
			continue
		}
		ts, hasTS := anyFloatOK(tsRaw)
		b.processMessage(hermesMessage{
			ID:               anyString(idRaw),
			Role:             anyString(roleRaw),
			Content:          anyString(contentRaw),
			ToolCallID:       anyString(toolCallIDRaw),
			ToolCalls:        anyString(toolCallsRaw),
			ToolName:         anyString(toolNameRaw),
			Timestamp:        ts,
			HasTimestamp:     hasTS,
			FinishReason:     anyString(finishRaw),
			Reasoning:        anyString(reasoningRaw),
			ReasoningContent: anyString(reasoningContentRaw),
			DisplayKind:      anyString(displayKindRaw),
		})
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes messages scan ended early")
	}
}

func loadUsageTurns(db *sql.DB, cols map[string]bool, sessionID string, b *builder, diag *sources.Diagnostics) {
	if !cols["model"] {
		return
	}
	order := "rowid ASC"
	if cols["first_seen"] {
		order = "first_seen ASC"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM session_model_usage WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "model"), sqlCol(cols, "billing_provider"), sqlCol(cols, "task"),
		sqlCol(cols, "api_call_count"), sqlCol(cols, "input_tokens"), sqlCol(cols, "output_tokens"),
		sqlCol(cols, "cache_read_tokens"), sqlCol(cols, "cache_write_tokens"),
		sqlCol(cols, "reasoning_tokens"), sqlCol(cols, "first_seen"), sqlCol(cols, "last_seen"),
		order, maxUsageRows,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes model usage query failed")
		return
	}
	defer rows.Close()
	idx := 0
	for rows.Next() {
		var modelRaw, providerRaw, taskRaw, apiRaw, inRaw, outRaw, crRaw, cwRaw, reasonRaw, firstRaw, lastRaw any
		if err := rows.Scan(
			&modelRaw, &providerRaw, &taskRaw, &apiRaw, &inRaw, &outRaw,
			&crRaw, &cwRaw, &reasonRaw, &firstRaw, &lastRaw,
		); err != nil {
			continue
		}
		model := strings.TrimSpace(anyString(modelRaw))
		input := nonNeg(anyInt(inRaw))
		output := nonNeg(anyInt(outRaw))
		cacheRead := nonNeg(anyInt(crRaw))
		cacheWrite := nonNeg(anyInt(cwRaw))
		calls := nonNeg(anyInt(apiRaw))
		if input == 0 && output == 0 && cacheRead == 0 && cacheWrite == 0 && calls == 0 && model == "" {
			continue
		}
		idx++
		provider := hermesProvider(anyString(providerRaw), model)
		first := timeFromEpoch(anyFloat(firstRaw))
		last := timeFromEpoch(anyFloat(lastRaw))
		ts := last
		if ts.IsZero() {
			ts = first
		}
		b.addUsageTurn(idx, model, provider, input, output, cacheRead, cacheWrite, ts)
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes model usage scan ended early")
	}
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func sqlCol(cols map[string]bool, name string) string {
	if cols[name] {
		return name
	}
	return "NULL"
}

// ── legacy JSON and divert fallback ─────────────────────────────────

func scanLegacyJSON(home string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	dir := filepath.Join(home, "sessions")
	if !realDir(dir) {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".json") || lower == "sessions.json" || strings.HasPrefix(lower, "request_dump_") {
			continue
		}
		fp := filepath.Join(dir, name)
		if !regularFile(fp) {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional hermes sessions skipped")
			return
		}
		sess := parseLegacyJSONFile(fp, opts)
		if sess == nil {
			continue
		}
		key := strings.ToLower(sess.ExternalSessionID)
		if seen[key] || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		*count++
		seen[key] = true
		*out = append(*out, *sess)
	}
}

func parseLegacyJSONFile(fp string, opts sources.ScanOpts) *contract.Session {
	data, err := sources.ReadFileBounded(fp, maxLegacyJSONSize)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-file", 1, "hermes legacy session file skipped")
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		opts.Diagnostics.AddCount("malformed-session-json", 1, "hermes legacy session JSON skipped")
		return nil
	}
	extID := strings.TrimSpace(anyString(raw["session_id"]))
	if extID == "" {
		return nil
	}
	var messages []any
	if rawMessages, exists := raw["messages"]; exists && rawMessages != nil {
		arr, ok := rawMessages.([]any)
		if !ok {
			opts.Diagnostics.AddCount("malformed-session-json", 1, "hermes legacy messages field is not an array")
			return nil
		}
		messages = arr
	}
	model := strings.TrimSpace(anyString(raw["model"]))
	provider := hermesProvider(anyString(raw["billing_provider"]), model)
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, extID, model, provider, "", "", "", true, fileTS)
	if start := parseHermesDateValue(raw["session_start"]); !start.IsZero() {
		b.observeTime(start)
	}
	if end := parseHermesDateValue(raw["last_updated"]); !end.IsZero() {
		b.observeTime(end)
	}
	for _, item := range messages {
		msg, ok := item.(map[string]any)
		if !ok {
			opts.Diagnostics.AddCount("malformed-session-json", 1, "hermes legacy message entry is not an object")
			continue
		}
		b.processMessage(messageFromMap(msg))
	}
	b.addRollup(0, 0, 0, 0)
	return b.finalize()
}

func scanDiverts(home string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	dir := filepath.Join(home, "sessions")
	if !realDir(dir) {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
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
		key := strings.ToLower(extID)
		if seen[key] {
			continue
		}
		fp := filepath.Join(dir, name)
		if !regularFile(fp) {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional hermes sessions skipped")
			return
		}
		sess := parseDivertFile(fp, extID, opts)
		if sess == nil || seen[key] || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		*count++
		seen[key] = true
		*out = append(*out, *sess)
	}
}

func parseDivertFile(fp, extID string, opts sources.ScanOpts) *contract.Session {
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, extID, "", "", "", "", "", true, fileTS)
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(rec map[string]any) bool {
		b.processMessage(messageFromMap(rec))
		return true
	})
	b.addRollup(0, 0, 0, 0)
	return b.finalize()
}

func messageFromMap(m map[string]any) hermesMessage {
	msg := hermesMessage{
		ID:               anyString(m["id"]),
		Role:             anyString(m["role"]),
		Content:          m["content"],
		ToolCallID:       anyString(m["tool_call_id"]),
		ToolCalls:        m["tool_calls"],
		ToolName:         anyString(m["tool_name"]),
		FinishReason:     anyString(m["finish_reason"]),
		Reasoning:        anyString(m["reasoning"]),
		ReasoningContent: anyString(m["reasoning_content"]),
		DisplayKind:      anyString(m["display_kind"]),
	}
	if ts, ok := anyFloatOK(m["timestamp"]); ok {
		msg.Timestamp = ts
		msg.HasTimestamp = true
	}
	return msg
}

// ── session builder ─────────────────────────────────────────────────

type callMeta struct {
	name      string
	kind      string
	class     string
	callID    string
	startedAt time.Time
	hasStart  bool
}

type builder struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	sessionID   string
	extID       string
	subAgentID  string
	parentID    string
	gitBranch   string
	model       string
	provider    string
	scanPrompts bool
	fileTS      string
	fileTime    time.Time
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	turns       []contract.Turn
	calls       map[string]callMeta
	lastCall    callMeta
	seenCalls   map[string]bool
	seenTurnIDs map[string]bool
	startTime   time.Time
	endTime     time.Time
	hasStart    bool
	hasEnd      bool
	lastTime    time.Time
	seq         int
	toolCalls   int
	sawContent  bool
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, model, provider, parentID, branch, subAgentID string, scanPrompts bool, fileTS string) *builder {
	b := &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, extID),
		extID:       extID,
		subAgentID:  subAgentID,
		parentID:    parentID,
		gitBranch:   branch,
		model:       model,
		provider:    provider,
		scanPrompts: scanPrompts,
		fileTS:      fileTS,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		seenTurnIDs: map[string]bool{},
	}
	if t, err := time.Parse(time.RFC3339, fileTS); err == nil {
		b.fileTime = t
	}
	return b
}

func (b *builder) observeTime(t time.Time) {
	if t.IsZero() {
		return
	}
	if !b.hasStart || t.Before(b.startTime) {
		b.startTime = t
		b.hasStart = true
	}
	if !b.hasEnd || t.After(b.endTime) {
		b.endTime = t
		b.hasEnd = true
	}
}

func (b *builder) setBoundsStart(t time.Time) {
	if !t.IsZero() {
		b.observeTime(t)
	}
}

func (b *builder) endTS() string {
	if b.hasEnd {
		return b.endTime.UTC().Format(time.RFC3339)
	}
	if b.hasStart {
		return b.startTime.UTC().Format(time.RFC3339)
	}
	return b.fileTS
}

func (b *builder) processMessage(msg hermesMessage) {
	msgTime := time.Time{}
	if msg.HasTimestamp {
		msgTime = timeFromEpoch(msg.Timestamp)
	}
	explicitTime := !msgTime.IsZero()
	if msgTime.IsZero() {
		if !b.lastTime.IsZero() {
			msgTime = b.lastTime
		} else if !b.endTime.IsZero() {
			msgTime = b.endTime
		} else if !b.startTime.IsZero() {
			msgTime = b.startTime
		} else if !b.fileTime.IsZero() {
			msgTime = b.fileTime
		}
	}
	if !msgTime.IsZero() {
		b.observeTime(msgTime)
		b.lastTime = msgTime
	}
	eventTS := firstNonEmpty(msgTime.Format(time.RFC3339), b.fileTS)
	callTime := time.Time{}
	if explicitTime {
		callTime = msgTime
	}
	role := strings.ToLower(strings.TrimSpace(msg.Role))
	content := hermesContentText(msg.Content)

	switch role {
	case "user":
		text := strings.TrimSpace(content)
		if text == "" {
			return
		}
		b.sawContent = true
		if b.scanPrompts && strings.TrimSpace(msg.DisplayKind) == "" && !isSystemText(text) {
			b.prompts.ScanText(text)
		}
	case "assistant":
		if strings.TrimSpace(content) != "" {
			b.sawContent = true
		}
		if msg.ToolCalls != nil {
			b.consumeToolCalls(msg.ToolCalls, callTime, eventTS)
		}
	case "tool":
		exitCode, decision := hermesToolOutcome(content)
		b.addResult(msg.ToolCallID, msg.ToolName, callTime, eventTS, exitCode, decision)
	}
}

func (b *builder) consumeToolCalls(raw any, msgTime time.Time, eventTS string) {
	var arr []any
	switch v := raw.(type) {
	case []any:
		arr = v
	case string:
		rawText := strings.TrimSpace(v)
		if rawText == "" {
			return
		}
		if err := json.Unmarshal([]byte(rawText), &arr); err != nil {
			b.diag.AddCount("malformed-tool-calls", 1, "hermes tool_calls JSON is malformed")
			return
		}
	default:
		b.diag.AddCount("malformed-tool-calls", 1, "hermes tool_calls field is not an array")
		return
	}
	for _, item := range arr {
		call, ok := item.(map[string]any)
		if !ok {
			b.diag.AddCount("malformed-tool-calls", 1, "hermes tool call entry is not an object")
			continue
		}
		fn := sources.Sub(call, "function")
		name := firstNonEmpty(
			strings.TrimSpace(anyString(fn["name"])),
			strings.TrimSpace(anyString(call["name"])),
		)
		if name == "" {
			b.diag.AddCount("malformed-tool-calls", 1, "hermes tool call missing name")
			continue
		}
		args := firstPresent(fn, "arguments")
		if args == nil {
			args = firstPresent(call, "arguments", "args", "input")
		}
		callID := firstNonEmpty(
			strings.TrimSpace(anyString(call["call_id"])),
			strings.TrimSpace(anyString(call["id"])),
		)
		b.addCall(name, callID, hermesArgsInput(args, name), msgTime, eventTS)
	}
}

func (b *builder) addCall(name, callID, rawInput string, msgTime time.Time, eventTS string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmt.Sprintf("hermes:call:%d", b.seq)
	}
	pairKey := callKey(callID)
	if b.seenCalls[pairKey] {
		return
	}
	b.seenCalls[pairKey] = true
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID,
		startedAt: msgTime, hasStart: !msgTime.IsZero(),
	}
	b.calls[pairKey] = meta
	b.calls[callID] = meta
	b.lastCall = meta
	b.toolCalls++
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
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

func (b *builder) addResult(callID, toolName string, msgTime time.Time, eventTS string, exitCode *int, decision string) {
	callID = strings.TrimSpace(callID)
	meta, ok := b.calls[callID]
	if !ok && callID != "" {
		meta, ok = b.calls[callKey(callID)]
	}
	if !ok {
		if callID == "" && b.lastCall.name != "" {
			meta = b.lastCall
		} else {
			name := strings.TrimSpace(toolName)
			if name == "" {
				name = "tool"
			}
			kind, class, _, _ := sources.Classify(classifyToolName(name), "")
			meta = callMeta{name: name, kind: kind, class: class, callID: callID}
		}
	}
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID: b.sessionID,
		Seq:       b.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	if meta.callID != "" {
		a.ToolCallID = redact.Cap(meta.callID, 200)
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if meta.hasStart && !msgTime.IsZero() && !msgTime.Before(meta.startedAt) {
		ms := int64(math.Round(float64(msgTime.Sub(meta.startedAt)) / float64(time.Millisecond)))
		if ms >= 0 && ms <= maxDurationMS {
			v := ms
			a.DurationMS = &v
		}
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if decision != "" && validDecision(decision) {
		a.Decision = decision
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *builder) addUsageTurn(idx int, model, provider string, input, output, cacheRead, cacheWrite int64, ts time.Time) {
	if !ts.IsZero() {
		b.observeTime(ts)
	}
	if ts.IsZero() {
		ts = b.endTime
	}
	if ts.IsZero() {
		ts = b.startTime
	}
	tsText := ts.UTC().Format(time.RFC3339)
	if ts.IsZero() {
		tsText = b.endTS()
	}
	if tsText == "" {
		return
	}
	turnID := fmt.Sprintf("usage_%d", idx)
	if b.seenTurnIDs[turnID] {
		turnID = fmt.Sprintf("usage_%d_%d", idx, len(b.turns)+1)
	}
	b.seenTurnIDs[turnID] = true
	if len(b.turns) >= maxTurns {
		last := &b.turns[len(b.turns)-1]
		last.InputTokens += input
		last.OutputTokens += output
		last.CacheReadTokens += cacheRead
		last.CacheWriteTokens += cacheWrite
		return
	}
	b.turns = append(b.turns, contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               tsText,
		ModelProvider:    cleanProvider(provider, model),
		ModelSlug:        cleanModel(model),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	})
}

func (b *builder) addRollup(input, output, cacheRead, cacheWrite int64) {
	if len(b.turns) > 0 {
		return
	}
	if !b.sawContent && input == 0 && output == 0 && cacheRead == 0 && cacheWrite == 0 {
		return
	}
	ts := b.endTS()
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               ts,
		ModelProvider:    cleanProvider(b.provider, b.model),
		ModelSlug:        cleanModel(b.model),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	b.turns = append(b.turns, rollup)
}

func (b *builder) finalize() *contract.Session {
	if !b.sawContent && len(b.turns) == 0 {
		return nil
	}
	started, ended := "", ""
	if b.hasStart {
		started = b.startTime.UTC().Format(time.RFC3339)
	}
	if b.hasEnd {
		ended = b.endTime.UTC().Format(time.RFC3339)
	}
	if started == "" && ended == "" {
		started, ended = b.fileTS, b.fileTS
	}
	if started == "" {
		started = ended
	}
	if ended == "" {
		ended = started
	}
	if started == "" || ended == "" {
		b.diag.AddCount("malformed-session-header", 1, "hermes session timestamp missing")
		return nil
	}
	if ended < started {
		ended = started
	}
	if len(b.turns) == 0 {
		b.addRollup(0, 0, 0, 0)
	}
	if len(b.turns) == 0 {
		return nil
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.gitBranch, 250),
		Turns:             b.turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	if b.subAgentID != "" {
		sess.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	return sess
}

// ── content, args, and outcome helpers ──────────────────────────────

func hermesContentText(v any) string {
	switch t := v.(type) {
	case string:
		if strings.HasPrefix(t, "\x00json:") {
			payload := t[len("\x00json:"):]
			var decoded any
			if json.Unmarshal([]byte(payload), &decoded) == nil {
				return hermesContentValueText(decoded)
			}
			return strings.TrimSpace(payload)
		}
		return t
	default:
		return hermesContentValueText(v)
	}
}

func hermesContentValueText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			switch part := item.(type) {
			case string:
				if part != "" {
					parts = append(parts, part)
				}
			case map[string]any:
				kind := strings.ToLower(strings.TrimSpace(anyString(part["type"])))
				if kind == "image_url" || kind == "image" || kind == "input_image" {
					continue
				}
				if s := anyString(part["text"]); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := anyString(t["text"]); s != "" {
			return s
		}
		if s := anyString(t["content"]); s != "" {
			return s
		}
	}
	return ""
}

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
		"you just executed tool calls but returned an empty response",
		"name: hermes-agent", "resolve any relative paths in this skill", "[skill directory:",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func hermesToolOutcome(text string) (*int, string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil, ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || m == nil {
		return nil, ""
	}
	var exit *int
	for _, key := range []string{"exit_code", "exitCode"} {
		if v, ok := m[key]; ok {
			if code, ok := signedInt(v); ok {
				exit = &code
				break
			}
		}
	}
	decision := ""
	if approval := strings.ToLower(anyString(m["approval"])); strings.Contains(approval, "approved") {
		decision = "allow"
	}
	status := strings.ToLower(strings.TrimSpace(anyString(m["status"])))
	switch status {
	case "blocked", "denied", "rejected":
		decision = "deny"
	case "pending_approval", "pending":
		decision = "ask"
	case "approved", "allowed":
		decision = "allow"
	}
	if pending, ok := m["approval_pending"].(bool); ok && pending {
		decision = "ask"
	}
	return exit, decision
}

func validDecision(d string) bool {
	switch d {
	case "allow", "deny", "ask", "hold", "block":
		return true
	default:
		return false
	}
}

func hermesArgsInput(v any, toolName string) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			return hermesArgsInput(m, toolName)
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
		if s := extractHermesArgs(t, toolName); s != "" {
			return s
		}
		if s := hermesPatchPath(t); s != "" {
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

var (
	hermesCommandKeys = []string{"command", "cmd", "commandline", "script", "shellcommand"}
	hermesPathKeys    = []string{"path", "filepath", "targetpath", "target", "filename", "file", "absolutepath", "directory", "dir"}
	hermesURLKeys     = []string{"url", "uri", "endpoint", "link"}
	hermesQueryKeys   = []string{"query", "pattern", "regex", "prompt", "description", "question", "task", "goal"}
)

func extractHermesArgs(args map[string]any, toolName string) string {
	normalized := make(map[string]any, len(args))
	for k, v := range args {
		normalized[normalizeKey(k)] = v
	}
	lower := strings.ToLower(strings.TrimSpace(toolName))
	var order []string
	add := func(keys []string) { order = append(order, keys...) }
	switch {
	case strings.Contains(lower, "terminal") || strings.Contains(lower, "bash") || strings.Contains(lower, "shell") || strings.Contains(lower, "command"):
		add(hermesCommandKeys)
		add(hermesPathKeys)
		add(hermesQueryKeys)
		add(hermesURLKeys)
	case strings.Contains(lower, "web") || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "browser"):
		add(hermesURLKeys)
		add(hermesQueryKeys)
		add(hermesPathKeys)
		add(hermesCommandKeys)
	case strings.Contains(lower, "search") || strings.Contains(lower, "grep") || strings.Contains(lower, "find") || strings.Contains(lower, "list"):
		add(hermesQueryKeys)
		add(hermesPathKeys)
		add(hermesURLKeys)
		add(hermesCommandKeys)
	default:
		add(hermesPathKeys)
		add(hermesCommandKeys)
		add(hermesQueryKeys)
		add(hermesURLKeys)
	}
	for _, key := range order {
		if v, ok := normalized[key]; ok {
			if s := scalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
			var decoded string
			if json.Unmarshal([]byte(s), &decoded) == nil {
				return strings.TrimSpace(decoded)
			}
		}
		return s
	case []any:
		var parts []string
		for _, item := range t {
			if s := scalarString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func hermesPatchPath(args map[string]any) string {
	normalized := make(map[string]any, len(args))
	for k, v := range args {
		normalized[normalizeKey(k)] = v
	}
	for _, key := range []string{"patch", "input", "diff"} {
		text, ok := normalized[key].(string)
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

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "mcp__") || l == "mcp" {
		return name
	}
	switch {
	case l == "terminal" || l == "bash" || l == "shell" || l == "run_command" || l == "execute" || l == "exec" ||
		l == "command" || strings.Contains(l, "terminal") || strings.Contains(l, "shell") || strings.Contains(l, "command"):
		return "Bash"
	case l == "web_search" || l == "web_fetch" || l == "fetch_url" || l == "read_url_content" || l == "browse" || l == "browser":
		return "FetchURL"
	case l == "read_file" || l == "read" || l == "view_file" || l == "cat" || strings.Contains(l, "read_file"):
		return "Read"
	case l == "write_file" || l == "write" || l == "create_file" || l == "save_file" || strings.Contains(l, "write_file"):
		return "Write"
	case l == "patch" || l == "edit_file" || l == "edit" || l == "replace" || l == "apply_patch" || l == "str_replace" || strings.Contains(l, "edit_file"):
		return "Edit"
	case l == "search_files" || l == "grep" || l == "search" || l == "find_files" || l == "find" || strings.Contains(l, "grep"):
		return "Grep"
	case l == "list_directory" || l == "list_dir" || l == "glob":
		return "Glob"
	default:
		return name
	}
}

func callKey(callID string) string {
	callID = strings.TrimSpace(callID)
	if i := strings.Index(callID, "|"); i > 0 {
		return callID[:i]
	}
	return callID
}

func hermesProvider(provider, model string) string {
	provider = strings.TrimSpace(provider)
	if provider != "" {
		return provider
	}
	model = strings.TrimSpace(model)
	if i := strings.Index(model, "/"); i > 0 {
		return strings.TrimSpace(model[:i])
	}
	l := strings.ToLower(model)
	switch {
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai"
	case strings.HasPrefix(l, "gemini"):
		return "google"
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

func cleanProvider(provider, model string) string {
	provider = hermesProvider(provider, model)
	if provider == "" {
		return ""
	}
	return redact.Cap(redact.Text(provider), 200)
}

// ── scalar conversion helpers ───────────────────────────────────────

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return ""
	}
}

func anyFloat(v any) float64 {
	f, _ := anyFloatOK(v)
	return f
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
	case []byte:
		return parseFloatString(string(n))
	case string:
		return parseFloatString(n)
	}
	return 0, false
}

func parseFloatString(s string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func anyInt(v any) int64 {
	f, ok := anyFloatOK(v)
	if !ok {
		return 0
	}
	return int64(f)
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func timeFromEpoch(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	sec, frac := math.Modf(v)
	nsec := int64(math.Round(frac * 1e9))
	return time.Unix(int64(sec), nsec).UTC()
}

func parseHermesDateValue(v any) time.Time {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC()
			}
		}
		if f, ok := parseFloatString(s); ok {
			return timeFromEpoch(f)
		}
	case float64, int64, int, json.Number:
		if f, ok := anyFloatOK(v); ok {
			return timeFromEpoch(f)
		}
	}
	return time.Time{}
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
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
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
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
