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
	"regexp"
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
	maxDivertBytes    = 64 * 1024 * 1024
	maxResultText     = 256 * 1024
	maxSessionFiles   = 4000
	maxDurationMS     = 31_536_000_000
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Command exited with code|Exit code|Exit status|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_context", "environment_details", "environment-details", "user_info",
		"rules", "git_status", "attached_files", "memory", "memories", "context",
		"summary", "conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "timestamp", "user_rules", "workspace_layout", "active_file",
		"current_file", "additional_data", "ide_state", "open_files", "workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("hermes.home") {
		if realDir(root) {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	homes := hermesHomes(opts.Diagnostics)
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

func hermesHomes(diag *sources.Diagnostics) []string {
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
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "hermes home directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes home refused")
			continue
		}
		add(root)
		profiles := filepath.Join(root, "profiles")
		pinfo, perr := os.Lstat(profiles)
		if perr != nil {
			if !os.IsNotExist(perr) {
				diag.AddCount("unreadable-directory", 1, "hermes profiles directory could not be inspected")
			}
			continue
		}
		if pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() {
			diag.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes profiles directory refused")
			continue
		}
		entries, err := os.ReadDir(profiles)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "hermes profiles directory could not be read")
			continue
		}
		for _, entry := range entries {
			child := filepath.Join(profiles, entry.Name())
			ci, err := os.Lstat(child)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "hermes profile could not be inspected")
				}
				continue
			}
			if ci.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-hermes-artifact", 1, "symlinked hermes profile refused")
				continue
			}
			if !ci.IsDir() {
				continue
			}
			add(child)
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
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "hermes state.db could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes state.db refused")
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
		maxSessions+1,
	)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "hermes sessions query failed")
		return
	}
	defer rows.Close()

	fileTS := ""
	if ms := sources.FileMTimeMS(dbPath); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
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
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes sessions skipped")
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
		b := newBuilder(opts.Attribution, opts.Diagnostics, id, model, provider, parentID, branch, subAgentID, scanPrompts, fileTS, dbPath)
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
	Visibility       string
	Source           string
	Hidden           bool
	Synthetic        bool
	Auto             bool
	Sender           bool
	Hook             bool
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
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM messages WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "id"), sqlCol(cols, "role"), sqlCol(cols, "content"),
		sqlCol(cols, "tool_call_id"), sqlCol(cols, "tool_calls"), sqlCol(cols, "tool_name"),
		sqlCol(cols, "timestamp"), sqlCol(cols, "finish_reason"), sqlCol(cols, "reasoning"),
		sqlCol(cols, "reasoning_content"), sqlCol(cols, "display_kind"),
		sqlCol(cols, "visibility"), sqlCol(cols, "hidden"), sqlCol(cols, "synthetic"),
		sqlCol(cols, "auto_generated"), sqlCol(cols, "sender"), sqlCol(cols, "hook_event_name"),
		sqlCol(cols, "source"),
		order, maxMessagesPerSes+1,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes messages query failed")
		return
	}
	defer rows.Close()
	msgCount := 0
	limitReported := false
	for rows.Next() {
		if msgCount >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional hermes messages skipped")
			}
			break
		}
		msgCount++
		var idRaw, roleRaw, contentRaw, toolCallIDRaw, toolCallsRaw, toolNameRaw, tsRaw, finishRaw, reasoningRaw, reasoningContentRaw, displayKindRaw any
		var visibilityRaw, hiddenRaw, syntheticRaw, autoRaw, senderRaw, hookRaw, sourceRaw any
		if err := rows.Scan(
			&idRaw, &roleRaw, &contentRaw, &toolCallIDRaw, &toolCallsRaw, &toolNameRaw,
			&tsRaw, &finishRaw, &reasoningRaw, &reasoningContentRaw, &displayKindRaw,
			&visibilityRaw, &hiddenRaw, &syntheticRaw, &autoRaw, &senderRaw, &hookRaw, &sourceRaw,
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
			Visibility:       anyString(visibilityRaw),
			Source:           anyString(sourceRaw),
			Hidden:           truthyAny(hiddenRaw),
			Synthetic:        truthyAny(syntheticRaw),
			Auto:             truthyAny(autoRaw),
			Sender:           senderRaw != nil && anyString(senderRaw) != "" || mapAny(senderRaw) != nil,
			Hook:             anyString(hookRaw) != "",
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
		order, maxUsageRows+1,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "hermes model usage query failed")
		return
	}
	defer rows.Close()
	idx := 0
	rowsSeen := 0
	limitReported := false
	for rows.Next() {
		if rowsSeen >= maxUsageRows {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional hermes model usage rows skipped")
			}
			break
		}
		rowsSeen++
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

func hermesSessionsDir(home string, diag *sources.Diagnostics) (string, bool) {
	dir := filepath.Join(home, "sessions")
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "hermes sessions directory could not be inspected")
		}
		return "", false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes sessions directory refused")
		return "", false
	}
	return dir, true
}

func scanLegacyJSON(home string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	dir, ok := hermesSessionsDir(home, opts.Diagnostics)
	if !ok {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-directory", 1, "hermes sessions directory could not be read")
		return
	}
	filesSeen := 0
	limitReported := false
	for _, entry := range entries {
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".json") || lower == "sessions.json" || strings.HasPrefix(lower, "request_dump_") {
			continue
		}
		fp := filepath.Join(dir, name)
		info, err := os.Lstat(fp)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "hermes legacy session artifact could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "symlinked hermes legacy session artifact refused")
			continue
		}
		if !info.Mode().IsRegular() {
			opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "non-regular hermes legacy session artifact refused")
			continue
		}
		if filesSeen >= maxSessionFiles {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes session files skipped")
			}
			return
		}
		filesSeen++
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional hermes sessions skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes sessions skipped")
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
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "hermes legacy session file could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes legacy session file refused")
		return nil
	}
	if info.Size() > maxLegacyJSONSize {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "hermes legacy session file exceeds size limit")
		return nil
	}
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
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, extID, model, provider, "", "", "", true, fileTS, fp)
	if start := parseHermesDateValue(raw["session_start"]); !start.IsZero() {
		b.observeTime(start)
	}
	if end := parseHermesDateValue(raw["last_updated"]); !end.IsZero() {
		b.observeTime(end)
	}
	msgCount := 0
	limitReported := false
	for _, item := range messages {
		if msgCount >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes legacy messages skipped")
			}
			break
		}
		msg, ok := item.(map[string]any)
		if !ok {
			opts.Diagnostics.AddCount("malformed-session-json", 1, "hermes legacy message entry is not an object")
			continue
		}
		msgCount++
		b.processMessage(messageFromMap(msg))
	}
	b.addRollup(0, 0, 0, 0)
	return b.finalize()
}

func scanDiverts(home string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	dir, ok := hermesSessionsDir(home, opts.Diagnostics)
	if !ok {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-directory", 1, "hermes sessions directory could not be read")
		return
	}
	filesSeen := 0
	limitReported := false
	for _, entry := range entries {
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
		info, err := os.Lstat(fp)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "hermes divert artifact could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "symlinked hermes divert artifact refused")
			continue
		}
		if !info.Mode().IsRegular() {
			opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "non-regular hermes divert artifact refused")
			continue
		}
		if filesSeen >= maxSessionFiles {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes session files skipped")
			}
			return
		}
		filesSeen++
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional hermes sessions skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes sessions skipped")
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
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "hermes divert file could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-hermes-artifact", 1, "symlinked or non-regular hermes divert file refused")
		return nil
	}
	if info.Size() > maxDivertBytes {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "hermes divert file exceeds size limit")
		return nil
	}
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, extID, "", "", "", "", "", true, fileTS, fp)
	msgCount := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(rec map[string]any) bool {
		if msgCount >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional hermes divert messages skipped")
			}
			return false
		}
		msgCount++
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
		Visibility:       anyString(m["visibility"]),
		Source: firstNonEmpty(
			anyString(m["source"]), anyString(m["userMessageSource"]), anyString(m["user_message_source"]),
		),
		Hidden: truthyAny(m["hidden"]) || truthyAny(m["is_hidden"]) || truthyAny(m["isHidden"]) ||
			truthyAny(m["hiddenFromUserViews"]) || truthyAny(m["hidden_from_user_views"]),
		Synthetic: truthyAny(m["synthetic"]) || truthyAny(m["is_synthetic"]) || truthyAny(m["isSynthetic"]) ||
			truthyAny(m["auto_generated"]) || truthyAny(m["autoGenerated"]) || truthyAny(m["is_auto"]) ||
			truthyAny(m["isAuto"]) || truthyAny(m["is_automated"]) || truthyAny(m["isAutomated"]),
		Sender: m["sender"] != nil,
		Hook:   anyString(m["hookEventName"]) != "" || anyString(m["hookStatus"]) != "",
	}
	if v, exists := m["isUserVisible"]; exists && v != nil && !truthyAny(v) {
		msg.Hidden = true
	}
	if v, exists := m["is_user_visible"]; exists && v != nil && !truthyAny(v) {
		msg.Hidden = true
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
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type hermesPendingResult struct {
	content    string
	recordTime time.Time
	eventTS    string
	msgID      string
}

type builder struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	sessionID   string
	extID       string
	sourcePath  string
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
	pending     map[string]hermesPendingResult
	lastCall    callMeta
	seenCalls   map[string]bool
	seenResults map[string]bool
	seenTurnIDs map[string]bool
	startTime   time.Time
	endTime     time.Time
	hasStart    bool
	hasEnd      bool
	lastTime    time.Time
	seq         int
	callSeq     int
	toolCalls   int
	actionLimit bool
	sawContent  bool
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, model, provider, parentID, branch, subAgentID string, scanPrompts bool, fileTS, sourcePath string) *builder {
	b := &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, extID),
		extID:       extID,
		sourcePath:  sourcePath,
		subAgentID:  subAgentID,
		parentID:    parentID,
		gitBranch:   branch,
		model:       model,
		provider:    provider,
		scanPrompts: scanPrompts,
		fileTS:      fileTS,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		pending:     map[string]hermesPendingResult{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
		seenTurnIDs: map[string]bool{},
	}
	if t, err := time.Parse(time.RFC3339Nano, fileTS); err == nil {
		b.fileTime = t
	}
	return b
}

func (b *builder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *builder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.diag.AddCount("parse-limit-reached", 1, "additional hermes actions skipped")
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
		return b.endTime.UTC().Format(time.RFC3339Nano)
	}
	if b.hasStart {
		return b.startTime.UTC().Format(time.RFC3339Nano)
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
	eventTS := firstNonEmpty(msgTime.Format(time.RFC3339Nano), b.fileTS)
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
		if b.scanPrompts && hermesPromptEligible(msg) {
			cleaned := strings.TrimSpace(stripReminderBlocks(text))
			if cleaned != "" && !strings.HasPrefix(cleaned, "<") && !isSystemText(cleaned) && !looksLikeRawJSON(cleaned) {
				b.prompts.ScanText(cleaned)
			}
		}
	case "assistant":
		if strings.TrimSpace(content) != "" {
			b.sawContent = true
		}
		if msg.ToolCalls != nil {
			b.consumeToolCalls(msg.ToolCalls, callTime, eventTS, msg.ID)
		}
	case "tool":
		b.addResult(msg.ToolCallID, msg.ToolName, content, callTime, eventTS, msg.ID)
	}
}

func (b *builder) consumeToolCalls(raw any, msgTime time.Time, eventTS, turnID string) {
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
		b.addCall(name, callID, hermesArgsInput(args, name), msgTime, eventTS, turnID)
	}
}

func (b *builder) addCall(name, callID, rawInput string, msgTime time.Time, eventTS, turnID string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.callSeq++
			callID = fmt.Sprintf("hermes:call:%d", b.callSeq)
			if !b.seenCalls[strings.ToLower(callKey(callID))] && !b.seenCalls[callID] {
				break
			}
		}
	}
	pairKey := strings.ToLower(callKey(callID))
	if b.seenCalls[pairKey] {
		return
	}
	b.seenCalls[pairKey] = true
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: msgTime, hasStart: !msgTime.IsZero(),
	}
	b.calls[pairKey] = meta
	b.calls[callID] = meta
	if lower := strings.ToLower(callID); lower != callID {
		b.calls[lower] = meta
	}
	b.lastCall = meta
	b.toolCalls++
	b.sawContent = true
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID:   b.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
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
	if pending, ok := b.pending[pairKey]; ok {
		delete(b.pending, pairKey)
		b.emitResult(meta, pairKey, pending)
	}
}

func (b *builder) addResult(callID, toolName, content string, msgTime time.Time, eventTS, msgID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callKey(callID))
	if b.seenResults[key] {
		return
	}
	meta, ok := b.calls[key]
	if !ok {
		meta, ok = b.calls[callID]
	}
	if !ok {
		meta, ok = b.calls[strings.ToLower(callID)]
	}
	if !ok {
		if _, exists := b.pending[key]; !exists {
			b.pending[key] = hermesPendingResult{content: content, recordTime: msgTime, eventTS: eventTS, msgID: msgID}
		}
		return
	}
	b.emitResult(meta, key, hermesPendingResult{content: content, recordTime: msgTime, eventTS: eventTS, msgID: msgID})
}

func (b *builder) emitResult(meta callMeta, key string, result hermesPendingResult) {
	if b.seenResults[key] {
		return
	}
	b.seenResults[key] = true
	b.sawContent = true
	exitCode, explicitDuration, decision := inspectHermesToolOutcome(meta.kind, result.content)
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	turnID := firstNonEmpty(meta.turnID, result.msgID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        b.seq,
		TS:         result.eventTS,
		ToolName:   redact.Cap(meta.name, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		a.DurationMS = &v
	} else if meta.hasStart && !result.recordTime.IsZero() && result.recordTime.After(meta.startedAt) {
		ms := int64(math.Round(float64(result.recordTime.Sub(meta.startedAt)) / float64(time.Millisecond)))
		if ms > 0 && ms <= maxDurationMS {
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
	tsText := ts.UTC().Format(time.RFC3339Nano)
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
		started = b.startTime.UTC().Format(time.RFC3339Nano)
	}
	if b.hasEnd {
		ended = b.endTime.UTC().Format(time.RFC3339Nano)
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
				if truthyAny(part["hidden"]) || truthyAny(part["synthetic"]) ||
					strings.TrimSpace(anyString(part["visibility"])) != "" {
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
		"<environment_context", "<environment_details", "<user_info", "<rules>",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func hermesPromptEligible(msg hermesMessage) bool {
	if strings.TrimSpace(msg.DisplayKind) != "" {
		return false
	}
	if strings.TrimSpace(msg.Visibility) != "" {
		return false
	}
	if msg.Hidden || msg.Synthetic || msg.Auto || msg.Sender || msg.Hook {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(msg.Source)) {
	case "system", "automation", "automated", "scheduled", "cron", "hook", "tool", "subagent",
		"agent", "synthetic", "background", "injected", "context", "memory", "wiki", "readiness":
		return false
	}
	return true
}

func stripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range reminderBlocks {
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

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(trimmed))
}

type hermesOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	decision         string
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledgement  bool
	hasError         bool
	completed        bool
	markerText       string
}

func hermesSetDecision(out *hermesOutcome, d string) {
	rank := func(v string) int {
		switch v {
		case "deny":
			return 3
		case "ask", "hold", "block":
			return 2
		case "allow":
			return 1
		default:
			return 0
		}
	}
	if rank(d) >= rank(out.decision) {
		out.decision = d
	}
}

func hermesToolOutcome(text string) (*int, string) {
	exit, _, decision := inspectHermesToolOutcome("", text)
	return exit, decision
}

func inspectHermesToolOutcome(kind, content string) (*int, *int64, string) {
	out := hermesOutcome{}
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil, ""
	}
	if len(trimmed) > maxResultText {
		trimmed = trimmed[:maxResultText]
	}
	var m map[string]any
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			m = nil
		}
	}
	if m != nil {
		inspectHermesOutcomeMap(m, &out, 0)
	} else {
		out.markerText = trimmed
	}
	text := out.markerText
	if m == nil {
		text = trimmed
	}
	lower := strings.ToLower(text)
	if hermesContainsAny(lower, []string{
		"the user has declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied",
		"request was rejected", "user denied permission",
	}) {
		out.denied = true
	}
	if hermesContainsAny(lower, []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"}) {
		out.timedOut = true
	}
	if hermesContainsAny(lower, []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	}) {
		out.cancelled = true
	}
	if hermesContainsAny(lower, []string{"background shell started", "moved to background", "running in background", "backgrounded", "command running in background"}) {
		out.background = true
	}
	if out.denied {
		hermesSetDecision(&out, "deny")
	}
	exit := computeHermesExit(kind, out, text)
	return exit, out.explicitDuration, out.decision
}

func inspectHermesOutcomeMap(m map[string]any, out *hermesOutcome, depth int) {
	if m == nil || depth > 5 {
		return
	}
	for key, raw := range m {
		lk := strings.ToLower(strings.TrimSpace(key))
		switch lk {
		case "content", "body", "diff", "patch", "old_string", "new_string", "oldtext", "newtext",
			"code", "code_content", "new_content", "original_content", "prompt", "arguments", "args",
			"command", "cmd", "raw":
			continue
		case "output", "stdout", "stderr", "message", "text", "details", "summary":
			if s, ok := raw.(string); ok && s != "" {
				if out.markerText == "" {
					if len(s) > maxResultText {
						s = s[:maxResultText]
					}
					out.markerText = s
				} else if len(out.markerText) < maxResultText {
					merged := out.markerText + "\n" + s
					if len(merged) > maxResultText {
						merged = merged[:maxResultText]
					}
					out.markerText = merged
				}
			}
			continue
		}
		switch lk {
		case "exit_code", "exitcode", "exitstatus", "exit_status", "returncode", "return_code", "exit":
			if n, ok := signedInt(raw); ok && n >= -2147483648 && n <= 2147483647 {
				cv := n
				out.explicitExit = &cv
			}
		case "duration_ms", "durationms", "elapsed_ms", "elapsedms", "elapsed_time_ms", "elapsedtimems",
			"elapsed", "total_duration_ms", "totaldurationms", "duration":
			if f, ok := hermesFloat(raw); ok && f >= 0 && f <= float64(maxDurationMS) {
				dv := int64(math.Round(f))
				out.explicitDuration = &dv
			}
		case "duration_seconds", "durationseconds", "elapsed_seconds", "elapsedseconds", "wall_time_seconds", "walltimeseconds":
			if f, ok := hermesFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					out.explicitDuration = &ms
				}
			}
		case "status", "outcome", "state", "terminal_status", "terminalstatus":
			if s, ok := raw.(string); ok {
				applyHermesOutcomeStatus(out, strings.ToLower(strings.TrimSpace(s)))
			} else if sm := mapAny(raw); sm != nil {
				if s, ok := sm["status"].(string); ok {
					applyHermesOutcomeStatus(out, strings.ToLower(strings.TrimSpace(s)))
				}
			}
		case "approval":
			if s := strings.ToLower(strings.TrimSpace(anyString(raw))); s != "" {
				if strings.Contains(s, "pending") {
					hermesSetDecision(out, "ask")
				} else if strings.Contains(s, "approved") || strings.Contains(s, "allowed") {
					hermesSetDecision(out, "allow")
				} else if strings.Contains(s, "rejected") || strings.Contains(s, "denied") || strings.Contains(s, "blocked") {
					hermesSetDecision(out, "deny")
				}
			} else if am := mapAny(raw); am != nil {
				if s := strings.ToLower(strings.TrimSpace(anyString(am["status"]))); s != "" {
					switch s {
					case "pending", "pending_approval":
						hermesSetDecision(out, "ask")
					case "approved", "allowed":
						hermesSetDecision(out, "allow")
					case "rejected", "denied", "blocked":
						hermesSetDecision(out, "deny")
					}
				}
			}
		case "approval_pending":
			if b, ok := raw.(bool); ok && b {
				hermesSetDecision(out, "ask")
				out.inProgress = true
			}
		case "is_error", "iserror", "error", "failure":
			if truthyAny(raw) || mapAny(raw) != nil {
				out.hasError = true
			}
			if s, ok := raw.(string); ok && s != "" {
				if out.markerText == "" {
					if len(s) > maxResultText {
						s = s[:maxResultText]
					}
					out.markerText = s
				} else if len(out.markerText) < maxResultText {
					merged := out.markerText + "\n" + s
					if len(merged) > maxResultText {
						merged = merged[:maxResultText]
					}
					out.markerText = merged
				}
			}
		case "success":
			if b, ok := raw.(bool); ok && !b {
				out.hasError = true
			}
		case "user_rejected", "userrejected", "user_denied", "userdenied", "denied", "rejected", "permission_denied", "permissiondenied":
			if truthyAny(raw) || mapAny(raw) != nil {
				out.denied = true
				out.decision = "deny"
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if truthyAny(raw) || mapAny(raw) != nil {
				out.cancelled = true
			}
		case "timed_out", "timedout", "timeout":
			if truthyAny(raw) || mapAny(raw) != nil {
				out.timedOut = true
			}
		case "background", "is_background", "isbackground", "backgrounded", "runinbackground", "run_in_background":
			if truthyAny(raw) {
				out.background = true
			}
		case "acknowledgement_type", "acknowledgment_type", "acknowledgementtype", "acknowledgmenttype":
			if strings.TrimSpace(anyString(raw)) != "" {
				out.acknowledgement = true
			}
		case "acknowledgement", "acknowledgment":
			if truthyAny(raw) || mapAny(raw) != nil {
				out.acknowledgement = true
			}
		case "in_progress", "inprogress", "pending":
			if truthyAny(raw) {
				out.inProgress = true
			}
		case "metadata", "tool_user_result", "tooluseresult", "tool_result", "toolresult", "result":
			inspectHermesOutcomeContainer(raw, out, depth+1)
		default:
			if nested := mapAny(raw); nested != nil {
				inspectHermesOutcomeMap(nested, out, depth+1)
			}
		}
	}
}

func inspectHermesOutcomeContainer(v any, out *hermesOutcome, depth int) {
	if v == nil || depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		inspectHermesOutcomeMap(t, out, depth)
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" || len(raw) > maxResultText || !strings.HasPrefix(raw, "{") {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			inspectHermesOutcomeMap(m, out, depth)
		}
	}
}

func applyHermesOutcomeStatus(out *hermesOutcome, status string) {
	switch status {
	case "blocked", "denied", "rejected", "declined", "permission_denied":
		out.denied = true
		hermesSetDecision(out, "deny")
	case "pending_approval", "pending":
		out.inProgress = true
		hermesSetDecision(out, "ask")
	case "approved", "allowed":
		hermesSetDecision(out, "allow")
	case "cancelled", "canceled", "interrupted", "aborted":
		out.cancelled = true
	case "timeout", "timed_out", "timedout":
		out.timedOut = true
	case "background", "backgrounded":
		out.background = true
	case "in_progress", "in-progress", "running", "queued", "started", "waiting", "awaiting_approval", "acknowledged":
		out.inProgress = true
	case "error", "failed", "failure":
		out.hasError = true
	case "completed", "succeeded", "success", "done":
		out.completed = true
	}
}

func computeHermesExit(kind string, out hermesOutcome, text string) *int {
	if out.explicitExit != nil {
		v := *out.explicitExit
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			return &v
		}
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledgement {
		return nil
	}
	if kind == "bash" {
		if code, ok := hermesExitCodeFromText(text); ok {
			v := code
			return &v
		}
		if hermesNoExitAcknowledgement(strings.ToLower(text)) {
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

func hermesExitCodeFromText(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && len(trimmed) <= maxResultText {
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
				if raw, ok := m[key]; ok && raw != nil {
					if code, ok := signedInt(raw); ok {
						return code, true
					}
				}
			}
		}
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

func hermesNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"unknown exit code", "pending approval", "waiting for approval", "exit code: <undefined",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func hermesContainsAny(lower string, markers []string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func hermesFloat(v any) (float64, bool) {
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
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func validDecision(d string) bool {
	switch d {
	case "allow", "deny", "ask", "hold", "block":
		return true
	default:
		return false
	}
}

var (
	hermesCommandKeys = []string{"command", "cmd", "commandline", "command_line", "script", "shellcommand", "shell_command", "argv"}
	hermesPathKeys    = []string{
		"path", "paths", "file_path", "filePath", "filepath", "target_path", "targetPath",
		"targetpath", "target", "filename", "file", "absolute_path", "absolutePath",
		"absolutepath", "directory", "dir", "directory_path_uri", "uri",
	}
	hermesURLKeys   = []string{"url", "Url", "uri", "URI", "endpoint", "link"}
	hermesQueryKeys = []string{
		"query", "queries", "q", "pattern", "patterns", "regex", "include", "glob",
		"glob_pattern", "globPattern", "search_term", "searchTerm", "description",
		"question", "questionnaire", "title", "name",
	}
	hermesSafeInputKeys = []string{
		"command", "cmd", "script", "argv", "command_line", "commandLine", "shell_command",
		"working_directory", "workingDirectory", "cwd", "workdir", "directory",
		"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
		"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
		"query", "queries", "q", "search_term", "searchTerm", "pattern", "patterns",
		"regex", "include", "glob", "glob_pattern", "globPattern", "filePattern",
		"description", "name", "title", "id", "target", "agent_type", "agentType",
		"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
		"toolName", "resource", "resource_uri", "skill", "skill_name", "mode",
		"operation", "question", "questionnaire", "questions", "task_id", "taskId",
		"session_id", "shell_id", "artifact_id", "document_id", "documentId",
	}
	hermesMCPSafeKeys = []string{
		"query", "queries", "q", "search_term", "searchTerm", "path", "paths",
		"file_path", "filePath", "url", "uri", "pattern", "patterns", "regex",
		"glob", "description", "name", "id", "title", "target", "command", "cmd",
		"cwd", "workdir", "directory", "mode", "resource", "resource_uri",
		"operation", "skill", "server", "serverName", "tool", "tool_name", "toolName",
		"document_id", "documentId", "domain",
	}
)

func hermesArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) != nil {
				return nil, ""
			}
			switch p := parsed.(type) {
			case map[string]any:
				return p, ""
			case string:
				return nil, strings.TrimSpace(p)
			default:
				return nil, ""
			}
		}
		return nil, raw
	}
	return nil, ""
}

func hermesScalar(v any) string {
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
			if s := hermesScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func hermesFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := hermesScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func hermesCommandValue(v any) string {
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
				if s := firstNonEmpty(anyString(item["value"]), anyString(item["text"]), anyString(item["command"])); s != "" {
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
			base := strings.ToLower(filepath.Base(strings.TrimSpace(parts[0])))
			switch base {
			case "bash", "sh", "zsh", "fish", "dash", "ksh":
				for i := 1; i < len(parts)-1; i++ {
					p := strings.TrimSpace(parts[i])
					if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
						return strings.Join(parts[i+1:], " ")
					}
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func hermesPatchPathText(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func hermesPatchPath(args map[string]any) string {
	if args == nil {
		return ""
	}
	if p := hermesFirstScalar(args, hermesPathKeys...); p != "" {
		return p
	}
	for _, key := range []string{"patch", "patchText", "patch_text", "patchContent", "patch_content", "input", "diff"} {
		text, ok := args[key].(string)
		if !ok {
			continue
		}
		if p := hermesPatchPathText(text); p != "" {
			return p
		}
	}
	return ""
}

func hermesIsPatchTool(lower string) bool {
	return lower == "patch" || lower == "apply_patch" || lower == "applypatch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch")
}

func hermesIsCommandTool(lower string) bool {
	return strings.Contains(lower, "terminal") || strings.Contains(lower, "bash") ||
		strings.Contains(lower, "shell") || strings.Contains(lower, "command") || lower == "exec" || lower == "execute"
}

func hermesIsMCPTool(lower string) bool {
	return strings.HasPrefix(lower, "mcp__") || lower == "mcp" || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "mcp_tool")
}

func hermesRawScalarAllowed(lower string) bool {
	return hermesIsCommandTool(lower) || hermesIsPatchTool(lower) || hermesIsMCPTool(lower) ||
		strings.Contains(lower, "read") || lower == "cat" || lower == "view" ||
		strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "list") ||
		strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "url") || strings.Contains(lower, "browse") ||
		lower == "find" || strings.Contains(lower, "find")
}

func hermesArgsInput(v any, toolName string) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	args, rawString := hermesArgsMap(v)
	if hermesIsPatchTool(lower) {
		if args != nil {
			return hermesPatchPath(args)
		}
		return hermesPatchPathText(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if hermesRawScalarAllowed(lower) {
			return rawString
		}
		return ""
	}
	if hermesIsMCPTool(lower) {
		return hermesMCPInput(args)
	}
	if hermesIsCommandTool(lower) {
		for _, key := range []string{"command", "cmd", "commandline", "command_line", "script", "shellcommand", "shell_command", "argv"} {
			if val, ok := args[key]; ok {
				if s := hermesCommandValue(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	get := func(keys ...string) string { return hermesFirstScalar(args, keys...) }
	switch {
	case strings.Contains(lower, "web") || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "browser"):
		if strings.Contains(lower, "search") {
			if s := get("query", "queries", "q", "search_term", "searchTerm", "url", "uri"); s != "" {
				return s
			}
		}
		if s := get("url", "Url", "uri", "URI", "query", "queries", "q", "search_term", "searchTerm"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "read") || lower == "cat" || lower == "view" || lower == "view_file":
		if s := get(hermesPathKeys...); s != "" {
			return s
		}
		return get("uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case strings.Contains(lower, "write") || strings.Contains(lower, "create_file") || strings.Contains(lower, "save_file"):
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile")
	case strings.Contains(lower, "edit") || strings.Contains(lower, "replace") || strings.Contains(lower, "str_replace") || strings.Contains(lower, "patch"):
		if p := hermesPatchPath(args); p != "" {
			return p
		}
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile")
	case strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "find"):
		if s := get("pattern", "patterns", "query", "queries", "regex", "search_term", "searchTerm", "include", "glob", "path", "directory"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "list") || lower == "ls" || strings.Contains(lower, "glob"):
		if s := get("path", "paths", "directory", "dir", "pattern", "glob"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "question") || strings.Contains(lower, "ask"):
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(anyString(q["question"]), anyString(q["title"]), anyString(q["name"])); s != "" {
						return s
					}
				}
			}
		}
		if s := get("questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		if s := get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId"); s != "" {
			return s
		}
		return ""
	}
	if s := get(hermesSafeInputKeys...); s != "" {
		return s
	}
	return ""
}

func hermesMCPInput(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range hermesMCPSafeKeys {
		if s := hermesScalar(m[key]); s != "" {
			return s
		}
	}
	for _, container := range []string{"arguments", "args", "params", "input", "parameters"} {
		if nested, _ := hermesArgsMap(m[container]); nested != nil {
			for _, key := range hermesMCPSafeKeys {
				if s := hermesScalar(nested[key]); s != "" {
					return s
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
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t != math.Trunc(t) {
			return ""
		}
		return strconv.FormatInt(int64(t), 10)
	case json.Number:
		return t.String()
	default:
		return ""
	}
}

func truthyAny(v any) bool {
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
	case []byte:
		s := strings.TrimSpace(string(x))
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

func mapAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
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
	// Snap sub-microsecond float64 noise while preserving fractional seconds.
	nsec = int64(math.Round(float64(nsec)/1000)) * 1000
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
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
