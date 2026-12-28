// Package zcode reads ZCode's SQLite session store
// (~/.zcode/cli/db/db.sqlite or ZCODE_SESSION_DB_PATH/ZCODE_SESSION_DB).
//
// The store is opened through sensor/sqlitesafe bounded WAL-safe snapshots.
// Schema columns are discovered dynamically because ZCode treats its database
// layout as an implementation detail. Sessions, messages (JSON role/tokens),
// parts (text/reasoning/tool), optional tool_usage outcome rows, and
// model_usage/turn_usage counters are normalized into sessions, classified tool
// call/result actions, and usage turns. Prompt-secret scanning is limited to
// genuine visible human root-session prompt text; synthetic/hidden/auto/
// reminder/subagent prompts, reasoning, assistant text, and tool output are
// never scanned or emitted. Tool calls become classified actions with safe
// scalar inputs only (commands/argv reduced for shell -lc, paths/URIs,
// patterns/queries/URLs, descriptions, AskUser questions, patch header path,
// safe MCP scalars; never file contents, code_content/new_content/
// original_content, edit old/new strings, prompts, metadata bodies, summaries,
// or outputs), deduped call IDs, artifact provenance, message TurnID, and
// structured outcomes (structured exit/duration/status/error/denial/
// acknowledgement metadata plus bash exit-code text/JSON fallback, foreground
// success 0, errors/denials 1, cancelled/timeout/background/in-progress/
// acknowledgement results without invented exits, Decision deny, explicit
// durations over timestamp deltas). Symlinked/non-regular artifacts are refused
// and failures emit bounded content-free diagnostics.
package zcode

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

const slug = "zcode"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxPartsPerSes    = 20_000
	maxActions        = 5000
	maxTurns          = 2000
	maxUsageRows      = 2000
	maxToolUsageRows  = 5000
	maxConfigBytes    = 1 << 20
	maxDurationMS     = 31_536_000_000
	maxResultText     = 256 * 1024
	maxOutcomeDepth   = 8
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "task-notification", "local-command",
		"local-command-stdout", "local-command-stderr", "command-name", "command-message",
		"command-args", "environment_details", "environment-details", "user_info",
		"rules", "git_status", "attached_files", "memory", "memories",
		"memories_applied", "relevant_memories", "context", "summary",
		"conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "timestamp", "user_rules", "workspace_layout",
		"active_file", "current_file", "additional_data", "ide_state", "open_files",
		"workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, p := range zcodeDBPaths(nil) {
		if regularFile(p) {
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
	for _, dbPath := range zcodeDBPaths(opts.Diagnostics) {
		scanDB(dbPath, opts, seen, &out, &count)
	}
	return out, nil
}

func zcodeDBPaths(diag *sources.Diagnostics) []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	addUnsafe := func(msg string) {
		if diag != nil {
			diag.AddCount("unsafe-zcode-artifact", 1, msg)
		}
	}
	addLimit := func(msg string) {
		if diag != nil {
			diag.AddCount("parse-limit-reached", 1, msg)
		}
	}
	// Environment overrides win over user config and the default path.
	if strings.TrimSpace(os.Getenv("ZCODE_SESSION_DB_PATH")) != "" || strings.TrimSpace(os.Getenv("ZCODE_SESSION_DB")) != "" {
		add(paths.Resolve("zcode.db"))
		return out
	}
	// Documented config override: ~/.zcode/cli/config.json storage.sessionDbPath.
	// Only absolute or ~-relative paths are resolved; relative values depend on
	// the launch working directory and are intentionally ignored.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cfgPath := filepath.Join(home, ".zcode", "cli", "config.json")
		if info, err := os.Lstat(cfgPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				addUnsafe("symlinked or non-regular zcode config refused")
				return out
			}
			if info.Size() > maxConfigBytes {
				addLimit("zcode config exceeds size limit")
				return out
			}
			data, rerr := sources.ReadFileBounded(cfgPath, maxConfigBytes)
			if rerr != nil {
				if diag != nil {
					diag.AddCount("sqlite-open-failed", 1, "zcode config could not be read")
				}
				return out
			}
			var doc map[string]any
			if json.Unmarshal(data, &doc) == nil {
				if storage, ok := doc["storage"].(map[string]any); ok {
					if raw, ok := storage["sessionDbPath"].(string); ok {
						raw = strings.TrimSpace(raw)
						if strings.HasPrefix(raw, "~/") {
							raw = filepath.Join(home, raw[2:])
						}
						if raw != "" && filepath.IsAbs(raw) {
							if dbInfo, derr := os.Lstat(raw); derr == nil {
								if dbInfo.Mode()&os.ModeSymlink != 0 || !dbInfo.Mode().IsRegular() {
									addUnsafe("symlinked or non-regular zcode configured database refused")
									return out
								}
								add(raw)
								return out
							}
						}
					}
				}
			}
		}
	}
	for _, root := range paths.ResolveAll("zcode.db") {
		add(root)
	}
	return out
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

// ── SQLite schema and row helpers ───────────────────────────────────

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
	if cols[strings.ToLower(name)] {
		return name
	}
	return "NULL"
}

func scanDB(dbPath string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	info, err := os.Lstat(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "zcode session database could not be opened")
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-zcode-artifact", 1, "symlinked or non-regular zcode database refused")
		return
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		side, serr := os.Lstat(dbPath + suffix)
		if serr != nil {
			if !os.IsNotExist(serr) {
				opts.Diagnostics.AddCount("sqlite-open-failed", 1, "zcode session database sidecar could not be inspected")
				return
			}
			continue
		}
		if side.Mode()&os.ModeSymlink != 0 || !side.Mode().IsRegular() {
			opts.Diagnostics.AddCount("unsafe-zcode-artifact", 1, "symlinked or non-regular zcode database sidecar refused")
			return
		}
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "zcode session database could not be opened")
		return
	}
	defer cleanup()

	sessionCols, err := tableColumns(db, "session")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "zcode session table unavailable")
		return
	}
	messageCols, _ := tableColumns(db, "message")
	partCols, _ := tableColumns(db, "part")
	toolUsageCols, _ := tableColumns(db, "tool_usage")
	modelUsageCols, _ := tableColumns(db, "model_usage")
	turnUsageCols, _ := tableColumns(db, "turn_usage")

	query := fmt.Sprintf(
		`SELECT %s FROM session%s ORDER BY %s LIMIT %d`,
		strings.Join([]string{
			sqlCol(sessionCols, "id"),
			sqlCol(sessionCols, "parent_id"),
			sqlCol(sessionCols, "task_type"),
			sqlCol(sessionCols, "directory"),
			sqlCol(sessionCols, "time_created"),
			sqlCol(sessionCols, "time_updated"),
			sqlCol(sessionCols, "last_outcome"),
		}, ", "),
		func() string {
			if sessionCols["time_deleted"] {
				return " WHERE time_deleted IS NULL"
			}
			return ""
		}(),
		func() string {
			if sessionCols["time_updated"] {
				return "time_updated DESC"
			}
			return "rowid DESC"
		}(),
		maxSessions+1,
	)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "zcode sessions query failed")
		return
	}
	defer rows.Close()

	fileTS := ""
	if ms := info.ModTime().UnixMilli(); ms > 0 {
		fileTS = msToRFC3339(ms)
	}
	for rows.Next() {
		var idRaw, parentRaw, taskRaw, dirRaw, createdRaw, updatedRaw, outcomeRaw any
		if err := rows.Scan(&idRaw, &parentRaw, &taskRaw, &dirRaw, &createdRaw, &updatedRaw, &outcomeRaw); err != nil {
			opts.Diagnostics.AddCount("malformed-session-row", 1, "zcode session row skipped")
			continue
		}
		extID := strings.TrimSpace(anyString(idRaw))
		if extID == "" {
			opts.Diagnostics.AddCount("malformed-session-row", 1, "zcode session row missing id")
			continue
		}
		key := strings.ToLower(extID)
		if seen[key] {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional zcode sessions skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional zcode sessions skipped")
			return
		}
		*count++
		parentID := strings.TrimSpace(anyString(parentRaw))
		taskType := strings.ToLower(strings.TrimSpace(anyString(taskRaw)))
		if taskType == "" {
			taskType = "interactive"
		}
		subAgentID := ""
		if parentID != "" && isChildTask(taskType) {
			subAgentID = extID
		}
		scanPrompts := !isChildTask(taskType) && (parentID == "" || strings.EqualFold(parentID, extID))
		b := newBuilder(opts.Attribution, opts.Diagnostics, extID, parentID, taskType, subAgentID, scanPrompts, fileTS, dbPath)
		if t := timeFromMS(anyFloat(createdRaw)); !t.IsZero() {
			b.observeTime(t)
		}
		if t := timeFromMS(anyFloat(updatedRaw)); !t.IsZero() {
			b.observeTime(t)
		}
		// Track the directory only for branch-free session context; it is not emitted.
		_ = anyString(dirRaw)
		_ = anyString(outcomeRaw)

		toolRows := loadToolUsage(db, toolUsageCols, extID, opts.Diagnostics)
		b.toolUsage = toolRows.byCall
		b.toolUsageConsumed = toolRows.consumed
		messageSeen := false
		if len(messageCols) > 0 && messageCols["id"] && messageCols["session_id"] {
			messageSeen = loadMessages(db, messageCols, partCols, extID, b, toolRows, opts.Diagnostics)
		}
		if len(partCols) > 0 && partCols["id"] && partCols["session_id"] && !messageSeen {
			// Message rows may be absent in an older or partially recovered store;
			// still emit actions from parts without scanning prompts.
			loadOrphanParts(db, partCols, extID, b, toolRows, opts.Diagnostics)
		}
		// Emit any tool_usage rows whose part was not found.
		b.emitUnmatchedToolUsage(toolRows.ordered)

		usedModelOrTurn := false
		if len(modelUsageCols) > 0 && modelUsageCols["session_id"] {
			usedModelOrTurn = loadModelUsage(db, modelUsageCols, extID, b, opts.Diagnostics)
		}
		if !usedModelOrTurn && len(turnUsageCols) > 0 && turnUsageCols["session_id"] {
			usedModelOrTurn = loadTurnUsage(db, turnUsageCols, extID, b, opts.Diagnostics)
		}
		if !usedModelOrTurn && len(b.fallbackTurns) > 0 {
			for _, t := range b.fallbackTurns {
				b.addUsageTurn(t.ModelProvider, t.ModelSlug, t.InputTokens, t.OutputTokens, t.CacheReadTokens, t.CacheWriteTokens, t.ToolCallCount, t.parsedTS())
			}
		}
		if len(b.turns) == 0 {
			b.addRollup()
		}
		sess := b.finalize()
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		seen[key] = true
		*out = append(*out, *sess)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "zcode sessions scan ended early")
	}
}

func isChildTask(taskType string) bool {
	switch taskType {
	case "subagent_child", "workflow_child", "nested_workflow_child", "selection_side_chat":
		return true
	default:
		return false
	}
}

// ── Messages and parts ──────────────────────────────────────────────

type msgMeta struct {
	ID         string
	Role       string
	Data       map[string]any
	Time       time.Time
	CreatedRaw float64
}

func loadMessages(db *sql.DB, messageCols, partCols map[string]bool, extID string, b *builder, usage toolUsageSet, diag *sources.Diagnostics) bool {
	order := "rowid ASC"
	if messageCols["sequence"] {
		order = "sequence IS NULL, sequence, " + sqlCol(messageCols, "time_created") + ", rowid"
	} else if messageCols["time_created"] {
		order = "time_created, rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s FROM message WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(messageCols, "id"), sqlCol(messageCols, "time_created"), sqlCol(messageCols, "data"),
		order, maxMessagesPerSes+1,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode messages query failed")
		return false
	}
	defer rows.Close()

	partsByMessage := map[string][]partRow{}
	partsLoaded := false
	if len(partCols) > 0 && partCols["id"] && partCols["session_id"] && partCols["message_id"] {
		partsByMessage, _, partsLoaded = loadParts(db, partCols, extID, diag)
	}
	seenMessages := 0
	limitReported := false
	for rows.Next() {
		if seenMessages >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional zcode messages skipped")
			}
			break
		}
		var idRaw, createdRaw, dataRaw any
		if err := rows.Scan(&idRaw, &createdRaw, &dataRaw); err != nil {
			diag.AddCount("malformed-message-row", 1, "zcode message row skipped")
			continue
		}
		seenMessages++
		msgID := strings.TrimSpace(anyString(idRaw))
		data := map[string]any{}
		if err := json.Unmarshal([]byte(anyString(dataRaw)), &data); err != nil || data == nil {
			diag.AddCount("malformed-message-json", 1, "zcode message JSON skipped")
			continue
		}
		msgTime := timeFromMS(anyFloat(createdRaw))
		if created := nestedTime(data, "time", "created"); !created.IsZero() {
			msgTime = created
		}
		if !msgTime.IsZero() {
			b.observeTime(msgTime)
		}
		role := strings.ToLower(strings.TrimSpace(anyString(data["role"])))
		meta := msgMeta{ID: msgID, Role: role, Data: data, Time: msgTime, CreatedRaw: anyFloat(createdRaw)}
		if role == "assistant" {
			if p := strings.TrimSpace(anyString(data["providerId"])); p != "" {
				b.lastProvider = p
			}
			if m := strings.TrimSpace(anyString(data["modelId"])); m != "" {
				b.lastModel = m
			}
		}
		if role == "assistant" {
			if t, ok := assistantFallbackTurn(msgID, msgTime, data); ok {
				b.fallbackTurns = append(b.fallbackTurns, t)
			}
		}
		parts := partsByMessage[msgID]
		// A message with no parts still contributes content presence when it
		// carries visible text in data (older stores may flatten text).
		if role == "assistant" {
			if s := strings.TrimSpace(anyString(data["text"])); s != "" {
				b.sawContent = true
			}
		}
		if len(parts) == 0 && role == "user" && b.scanPrompts && eligiblePromptMessage(meta) {
			if text := strings.TrimSpace(anyString(data["text"])); text != "" {
				b.sawContent = true
				cleaned := strings.TrimSpace(stripReminderBlocks(text))
				if cleaned != "" && !strings.HasPrefix(cleaned, "<") && !isSystemText(cleaned) && !looksLikeRawJSON(cleaned) {
					b.prompts.ScanText(cleaned)
				}
			}
		}
		for _, part := range parts {
			processPart(part, meta, b, usage, diag)
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode messages scan ended early")
	}
	if !partsLoaded && seenMessages > 0 {
		diag.AddCount("sqlite-query-failed", 1, "zcode parts table unavailable")
	}
	return seenMessages > 0
}

type partRow struct {
	ID        string
	MessageID string
	Created   time.Time
	Updated   time.Time
	Data      map[string]any
}

func loadParts(db *sql.DB, partCols map[string]bool, extID string, diag *sources.Diagnostics) (map[string][]partRow, []string, bool) {
	order := "message_id, rowid"
	if partCols["sequence"] {
		order = "message_id, sequence IS NULL, sequence, " + sqlCol(partCols, "time_created") + ", id"
	} else if partCols["time_created"] {
		order = "message_id, time_created, id"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s FROM part WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(partCols, "id"), sqlCol(partCols, "message_id"), sqlCol(partCols, "time_created"),
		sqlCol(partCols, "time_updated"), sqlCol(partCols, "data"),
		order, maxPartsPerSes+1,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode parts query failed")
		return nil, nil, false
	}
	defer rows.Close()
	byMessage := map[string][]partRow{}
	var orderedIDs []string
	limitReported := false
	for rows.Next() {
		if len(orderedIDs) >= maxPartsPerSes {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional zcode parts skipped")
			}
			break
		}
		var idRaw, msgIDRaw, createdRaw, updatedRaw, dataRaw any
		if err := rows.Scan(&idRaw, &msgIDRaw, &createdRaw, &updatedRaw, &dataRaw); err != nil {
			diag.AddCount("malformed-part-row", 1, "zcode part row skipped")
			continue
		}
		partData := map[string]any{}
		if err := json.Unmarshal([]byte(anyString(dataRaw)), &partData); err != nil || partData == nil {
			diag.AddCount("malformed-part-json", 1, "zcode part JSON skipped")
			continue
		}
		row := partRow{
			ID:        strings.TrimSpace(anyString(idRaw)),
			MessageID: strings.TrimSpace(anyString(msgIDRaw)),
			Created:   timeFromMS(anyFloat(createdRaw)),
			Updated:   timeFromMS(anyFloat(updatedRaw)),
			Data:      partData,
		}
		if row.ID == "" {
			row.ID = fmt.Sprintf("part_%d", len(orderedIDs))
		}
		byMessage[row.MessageID] = append(byMessage[row.MessageID], row)
		orderedIDs = append(orderedIDs, row.ID)
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode parts scan ended early")
	}
	return byMessage, orderedIDs, true
}

func loadOrphanParts(db *sql.DB, partCols map[string]bool, extID string, b *builder, usage toolUsageSet, diag *sources.Diagnostics) {
	byMessage, _, ok := loadParts(db, partCols, extID, diag)
	if !ok {
		return
	}
	for msgID, parts := range byMessage {
		for _, part := range parts {
			processPart(part, msgMeta{ID: msgID, Role: "assistant"}, b, usage, diag)
		}
	}
}

func eligiblePromptMessage(meta msgMeta) bool {
	if meta.Role != "user" {
		return false
	}
	data := meta.Data
	if !zcodePromptFlags(data) {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(anyString(data["source"]))); source != "" {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(anyString(data["userMessageSource"]))); source != "" {
		switch source {
		case "web", "desktop", "cli", "cli_tui", "cli_exec", "cli_acp", "slack", "jira",
			"linear", "microsoft-teams", "google-chat", "sessions_api", "api", "sdk",
			"ios", "imessage":
		default:
			return false
		}
	}
	if semantics, ok := data["semantics"].(map[string]any); ok && len(semantics) > 0 {
		if origin := strings.ToLower(strings.TrimSpace(anyString(semantics["origin"]))); origin != "" &&
			origin != "real_user" && origin != "user" && origin != "human" {
			return false
		}
		if kind := strings.ToLower(strings.TrimSpace(anyString(semantics["kind"]))); kind != "" &&
			kind != "user_prompt" && kind != "slash_command" {
			return false
		}
		for _, key := range []string{"transcriptVisibility", "transcript_visibility", "uiVisibility", "ui_visibility"} {
			vis := strings.ToLower(strings.TrimSpace(anyString(semantics[key])))
			if vis == "hidden" || vis == "model-only" || vis == "model_only" {
				return false
			}
		}
	}
	if prov, ok := data["provenance"].(map[string]any); ok && prov != nil {
		switch strings.ToLower(strings.TrimSpace(anyString(prov["kind"]))) {
		case "", "external_user", "user", "human":
		default:
			return false
		}
	}
	return true
}

func zcodePromptFlags(data map[string]any) bool {
	if data == nil {
		return true
	}
	if strings.TrimSpace(anyString(data["visibility"])) != "" {
		return false
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "ignored", "auto_generated",
		"autoGenerated", "is_auto", "isAuto", "is_automated", "isAutomated", "automated",
		"auto", "automatic",
	} {
		if zcodeTruthy(data[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := data[key]; exists && v != nil && !zcodeTruthy(v) {
			return false
		}
	}
	if v, exists := data["sender"]; exists && v != nil {
		return false
	}
	if v, exists := data["operatorMessage"]; exists && v != nil {
		return false
	}
	if v, exists := data["runtimeContext"]; exists && v != nil {
		return false
	}
	if zcodeTruthy(data["runtimeContextCarrier"]) {
		return false
	}
	for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status", "customType", "custom_type"} {
		if strings.TrimSpace(anyString(data[key])) != "" {
			return false
		}
	}
	return true
}

func processPart(part partRow, meta msgMeta, b *builder, usage toolUsageSet, diag *sources.Diagnostics) {
	data := part.Data
	typ := strings.ToLower(strings.TrimSpace(anyString(data["type"])))
	partTime := firstTime(part.Created, meta.Time)
	if ts := nestedTime(data, "time", "start"); !ts.IsZero() {
		partTime = ts
	}
	if !partTime.IsZero() {
		b.observeTime(partTime)
	}
	switch typ {
	case "text":
		text := anyString(data["text"])
		if strings.TrimSpace(text) != "" {
			b.sawContent = true
		}
		if meta.Role == "user" && b.scanPrompts && eligiblePromptMessage(meta) {
			if strings.TrimSpace(text) == "" || !zcodePromptFlags(data) {
				return
			}
			cleaned := strings.TrimSpace(stripReminderBlocks(text))
			if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) || looksLikeRawJSON(cleaned) {
				return
			}
			b.prompts.ScanText(cleaned)
		}
	case "reasoning":
		if strings.TrimSpace(anyString(data["text"])) != "" {
			b.sawContent = true
		}
		// Reasoning text is never scanned or emitted.
	case "tool":
		b.processToolPart(part, meta, usage, diag)
	default:
		// step-start/step-finish/compaction/subtask/patch/file/agent/timeline
		// are bookkeeping or non-actionable metadata. Step-finish usage is
		// covered by model_usage/turn_usage or assistant message tokens.
	}
}

func (b *builder) processToolPart(part partRow, meta msgMeta, usage toolUsageSet, diag *sources.Diagnostics) {
	data := part.Data
	tool := strings.TrimSpace(anyString(data["tool"]))
	callID := firstNonEmpty(
		strings.TrimSpace(anyString(data["callID"])),
		strings.TrimSpace(anyString(data["callId"])),
		strings.TrimSpace(anyString(data["toolCallId"])),
		part.ID,
	)
	state, _ := data["state"].(map[string]any)
	status := strings.ToLower(strings.TrimSpace(anyString(state["status"])))
	usageRow, hasUsage := usage.byCall[callID]
	if tool == "" && hasUsage {
		tool = usageRow.ToolName
	}
	if tool == "" {
		return
	}
	if strings.TrimSpace(anyString(data["tool"])) == "" && !hasUsage {
		return
	}
	b.sawContent = true
	rawInput := state["input"]
	if rawInput == nil {
		rawInput = state["arguments"]
	}
	safeInput := zcodeToolInput(tool, rawInput)
	startTime := firstTime(timedStart(state), part.Created, meta.Time)
	if !startTime.IsZero() {
		b.observeTime(startTime)
	}
	b.addCallAction(tool, callID, safeInput, startTime, part, meta.ID)

	endTime := timedEnd(state)
	usageDone := hasUsage && (zcodeTerminalStatus(usageRow.Status) || usageRow.CompletedAt > 0)
	partDone := zcodeTerminalStatus(status)
	if !usageDone && !partDone {
		if hasUsage {
			b.toolUsageConsumed[callID] = true
		}
		return
	}
	if hasUsage {
		b.toolUsageConsumed[callID] = true
	}
	if endTime.IsZero() && hasUsage {
		endTime = timeFromMS(usageRow.CompletedAt)
	}
	if endTime.IsZero() && partDone {
		endTime = firstTime(part.Updated, part.Created, meta.Time)
	}
	if !endTime.IsZero() {
		b.observeTime(endTime)
	}
	kind := ""
	if cm, ok := b.calls[callKey(callID)]; ok {
		kind = cm.kind
	}
	if kind == "" {
		kind, _, _, _ = sources.Classify(normalizeZcodeToolName(tool), "")
	}
	outcome := inspectZcodeOutcome(kind, state, usageRow, hasUsage, startTime, endTime)
	b.addResultAction(tool, callID, endTime, part, outcome)
}

func timedStart(state map[string]any) time.Time {
	if state == nil {
		return time.Time{}
	}
	if t, ok := state["time"].(map[string]any); ok {
		if v, ok := anyFloatOK(t["start"]); ok {
			return timeFromMS(v)
		}
	}
	return time.Time{}
}

func timedEnd(state map[string]any) time.Time {
	if state == nil {
		return time.Time{}
	}
	if t, ok := state["time"].(map[string]any); ok {
		if v, ok := anyFloatOK(t["end"]); ok {
			return timeFromMS(v)
		}
	}
	return time.Time{}
}

func (b *builder) addCallAction(tool, callID, safeInput string, ts time.Time, part partRow, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.synthSeq++
			candidate := fmt.Sprintf("zcode:call:%d", b.synthSeq)
			if !b.seenCalls[callKey(candidate)] {
				callID = candidate
				break
			}
		}
		if callID == "" {
			return
		}
	}
	key := callKey(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	normName := normalizeZcodeToolName(tool)
	kind, class, input, signals := sources.Classify(normName, safeInput)
	meta := callMeta{tool: tool, kind: kind, class: class, callID: callID, turnID: turnID}
	b.calls[key] = meta
	eventTS := timeString(firstTime(ts, part.Created, b.startTime), b.fileTS)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "parts", b.seq),
		SessionID:   b.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(redact.Text(tool), 200),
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
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.appendAction(a)
}

func (b *builder) addResultAction(tool, callID string, ts time.Time, part partRow, outcome zcodeOutcome) {
	callID = strings.TrimSpace(callID)
	key := callKey(callID)
	meta, ok := b.calls[key]
	if !ok || meta.tool == "" {
		return
	}
	if b.seenResults[key] {
		return
	}
	b.seenResults[key] = true
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	eventTS := timeString(firstTime(ts, part.Updated, part.Created, b.endTime, b.startTime), b.fileTS)
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "parts", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
		Seq:        b.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(meta.tool), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if outcome.exitCode != nil {
		v := *outcome.exitCode
		a.ExitCode = &v
	}
	if outcome.duration != nil {
		v := *outcome.duration
		a.DurationMS = &v
	}
	if outcome.decision != "" && validDecision(outcome.decision) {
		a.Decision = outcome.decision
	}
	b.appendAction(a)
}

// ── tool_usage outcome rows ─────────────────────────────────────────

type toolUsageRow struct {
	CallID         string
	ToolName       string
	ApprovalStatus string
	Status         string
	StartedAt      float64
	CompletedAt    float64
	DurationMS     int64
	HasDuration    bool
	ExitCode       int
	HasExit        bool
}

type toolUsageSet struct {
	byCall   map[string]toolUsageRow
	ordered  []toolUsageRow
	consumed map[string]bool
}

func loadToolUsage(db *sql.DB, cols map[string]bool, extID string, diag *sources.Diagnostics) toolUsageSet {
	set := toolUsageSet{byCall: map[string]toolUsageRow{}, consumed: map[string]bool{}}
	if len(cols) == 0 || !cols["session_id"] || !cols["tool_call_id"] {
		return set
	}
	order := "rowid ASC"
	if cols["started_at"] {
		order = "started_at, rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s FROM tool_usage WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "tool_call_id"), sqlCol(cols, "tool_name"), sqlCol(cols, "approval_status"),
		sqlCol(cols, "status"), sqlCol(cols, "started_at"), sqlCol(cols, "completed_at"),
		sqlCol(cols, "duration_ms"), sqlCol(cols, "exit_code"),
		order, maxToolUsageRows+1,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode tool usage query failed")
		return set
	}
	defer rows.Close()
	rowCount := 0
	limitReported := false
	for rows.Next() {
		if rowCount >= maxToolUsageRows {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional zcode tool usage rows skipped")
			}
			break
		}
		var callRaw, nameRaw, approvalRaw, statusRaw, startRaw, endRaw, durationRaw, exitRaw any
		if err := rows.Scan(&callRaw, &nameRaw, &approvalRaw, &statusRaw, &startRaw, &endRaw, &durationRaw, &exitRaw); err != nil {
			diag.AddCount("malformed-tool-usage", 1, "zcode tool usage row skipped")
			continue
		}
		rowCount++
		callID := strings.TrimSpace(anyString(callRaw))
		if callID == "" {
			diag.AddCount("malformed-tool-usage", 1, "zcode tool usage row missing call id")
			continue
		}
		row := toolUsageRow{
			CallID:         callID,
			ToolName:       strings.TrimSpace(anyString(nameRaw)),
			ApprovalStatus: strings.ToLower(strings.TrimSpace(anyString(approvalRaw))),
			Status:         strings.ToLower(strings.TrimSpace(anyString(statusRaw))),
			StartedAt:      anyFloat(startRaw),
			CompletedAt:    anyFloat(endRaw),
		}
		if v, ok := anyFloatOK(durationRaw); ok {
			row.DurationMS = int64(v)
			row.HasDuration = true
		}
		if v, ok := signedInt(exitRaw); ok {
			row.ExitCode = v
			row.HasExit = true
		}
		set.ordered = append(set.ordered, row)
		if _, exists := set.byCall[callID]; !exists {
			set.byCall[callID] = row
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode tool usage scan ended early")
	}
	return set
}

func (b *builder) emitUnmatchedToolUsage(rows []toolUsageRow) {
	for _, row := range rows {
		if b.consumed(row.CallID) || row.ToolName == "" {
			continue
		}
		b.processUsageOnlyRow(row)
	}
}

func (b *builder) consumed(callID string) bool {
	if b.toolUsageConsumed == nil {
		return false
	}
	return b.toolUsageConsumed[callID]
}

func (b *builder) processUsageOnlyRow(row toolUsageRow) {
	if row.ToolName == "" {
		return
	}
	callID := strings.TrimSpace(row.CallID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.synthSeq++
			candidate := fmt.Sprintf("zcode:call:%d", b.synthSeq)
			if !b.seenCalls[callKey(candidate)] {
				callID = candidate
				break
			}
		}
		if callID == "" {
			return
		}
	}
	if b.seenCalls[callKey(callID)] {
		return
	}
	b.sawContent = true
	start := timeFromMS(row.StartedAt)
	end := timeFromMS(row.CompletedAt)
	if !start.IsZero() {
		b.observeTime(start)
	}
	if !end.IsZero() {
		b.observeTime(end)
	}
	callTS := timeString(firstTime(start, b.startTime, b.endTime), b.fileTS)
	b.addCallAction(row.ToolName, callID, "", callTSTime(start, callTS), partRow{}, "")
	if zcodeTerminalStatus(row.Status) || row.CompletedAt > 0 {
		kind := ""
		if cm, ok := b.calls[callKey(callID)]; ok {
			kind = cm.kind
		}
		if kind == "" {
			kind, _, _, _ = sources.Classify(normalizeZcodeToolName(row.ToolName), "")
		}
		outcome := inspectZcodeOutcome(kind, nil, row, true, start, end)
		b.addResultAction(row.ToolName, callID, end, partRow{}, outcome)
	}
}

func zcodeTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "complete", "done", "success", "succeeded",
		"error", "failed", "failure", "cancelled", "canceled", "interrupted", "aborted",
		"timeout", "timed_out", "timedout", "denied", "rejected", "blocked",
		"background", "backgrounded", "acknowledged", "acknowledgement", "acknowledgment":
		return true
	default:
		return false
	}
}

func callTSTime(t time.Time, ts string) time.Time {
	if !t.IsZero() {
		return t
	}
	if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return parsed.UTC()
	}
	return time.Time{}
}

func zcodeDecision(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "allowed", "allow", "approved":
		return "allow"
	case "denied", "deny":
		return "deny"
	case "requested", "pending":
		return "ask"
	default:
		return ""
	}
}

// ── Usage rows ──────────────────────────────────────────────────────

type usageRow struct {
	TurnID      string
	Provider    string
	Model       string
	Input       int64
	Output      int64
	CacheRead   int64
	CacheWrite  int64
	ToolCalls   int64
	StartedAt   float64
	CompletedAt float64
}

func loadModelUsage(db *sql.DB, cols map[string]bool, extID string, b *builder, diag *sources.Diagnostics) bool {
	if len(cols) == 0 || !cols["session_id"] {
		return false
	}
	order := "rowid ASC"
	if cols["started_at"] {
		order = "started_at, rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM model_usage WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "provider_id"), sqlCol(cols, "model_id"), sqlCol(cols, "started_at"),
		sqlCol(cols, "completed_at"), sqlCol(cols, "input_tokens"), sqlCol(cols, "output_tokens"),
		sqlCol(cols, "reasoning_tokens"), sqlCol(cols, "cache_creation_input_tokens"),
		sqlCol(cols, "cache_read_input_tokens"), sqlCol(cols, "tool_call_count"),
		order, maxUsageRows+1,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode model usage query failed")
		return false
	}
	defer rows.Close()
	added := 0
	rowCount := 0
	limitReported := false
	for rows.Next() {
		if rowCount >= maxUsageRows {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional zcode model usage rows skipped")
			}
			break
		}
		var providerRaw, modelRaw, startRaw, endRaw, inputRaw, outputRaw, reasonRaw, cwRaw, crRaw, toolRaw any
		if err := rows.Scan(&providerRaw, &modelRaw, &startRaw, &endRaw, &inputRaw, &outputRaw, &reasonRaw, &cwRaw, &crRaw, &toolRaw); err != nil {
			diag.AddCount("malformed-usage-row", 1, "zcode model usage row skipped")
			continue
		}
		rowCount++
		input := nonNeg(anyInt(inputRaw))
		output := nonNeg(anyInt(outputRaw))
		cacheRead := nonNeg(anyInt(crRaw))
		cacheWrite := nonNeg(anyInt(cwRaw))
		toolCalls := nonNeg(anyInt(toolRaw))
		if input == 0 && output == 0 && cacheRead == 0 && cacheWrite == 0 && toolCalls == 0 {
			continue
		}
		provider := strings.TrimSpace(anyString(providerRaw))
		model := strings.TrimSpace(anyString(modelRaw))
		ts := timeFromMS(anyFloat(endRaw))
		if ts.IsZero() {
			ts = timeFromMS(anyFloat(startRaw))
		}
		if ts.IsZero() {
			ts = b.fallbackTime()
		}
		var tc *int
		if toolCalls > 0 {
			v := int(toolCalls)
			tc = &v
		}
		b.addUsageTurn(provider, model, input, output, cacheRead, cacheWrite, tc, ts)
		added++
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode model usage scan ended early")
	}
	return added > 0
}

func loadTurnUsage(db *sql.DB, cols map[string]bool, extID string, b *builder, diag *sources.Diagnostics) bool {
	if len(cols) == 0 || !cols["session_id"] {
		return false
	}
	order := "rowid ASC"
	if cols["started_at"] {
		order = "started_at, rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s FROM turn_usage WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		sqlCol(cols, "turn_id"), sqlCol(cols, "started_at"), sqlCol(cols, "completed_at"),
		sqlCol(cols, "input_tokens"), sqlCol(cols, "output_tokens"), sqlCol(cols, "reasoning_tokens"),
		sqlCol(cols, "cache_creation_input_tokens"), sqlCol(cols, "cache_read_input_tokens"),
		sqlCol(cols, "tool_call_count"),
		order, maxUsageRows+1,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode turn usage query failed")
		return false
	}
	defer rows.Close()
	added := 0
	rowCount := 0
	limitReported := false
	for rows.Next() {
		if rowCount >= maxUsageRows {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional zcode turn usage rows skipped")
			}
			break
		}
		var turnRaw, startRaw, endRaw, inputRaw, outputRaw, reasonRaw, cwRaw, crRaw, toolRaw any
		if err := rows.Scan(&turnRaw, &startRaw, &endRaw, &inputRaw, &outputRaw, &reasonRaw, &cwRaw, &crRaw, &toolRaw); err != nil {
			diag.AddCount("malformed-usage-row", 1, "zcode turn usage row skipped")
			continue
		}
		rowCount++
		input := nonNeg(anyInt(inputRaw))
		output := nonNeg(anyInt(outputRaw))
		cacheRead := nonNeg(anyInt(crRaw))
		cacheWrite := nonNeg(anyInt(cwRaw))
		toolCalls := nonNeg(anyInt(toolRaw))
		if input == 0 && output == 0 && cacheRead == 0 && cacheWrite == 0 && toolCalls == 0 {
			continue
		}
		ts := timeFromMS(anyFloat(endRaw))
		if ts.IsZero() {
			ts = timeFromMS(anyFloat(startRaw))
		}
		if ts.IsZero() {
			ts = b.fallbackTime()
		}
		var tc *int
		if toolCalls > 0 {
			v := int(toolCalls)
			tc = &v
		}
		_ = anyString(turnRaw)
		b.addUsageTurn(b.lastProvider, b.lastModel, input, output, cacheRead, cacheWrite, tc, ts)
		added++
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode turn usage scan ended early")
	}
	return added > 0
}

type fallbackTurn struct {
	ModelProvider    string
	ModelSlug        string
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	ToolCallCount    *int
	TS               string
}

func (f fallbackTurn) parsedTS() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, f.TS)
	return t
}

func assistantFallbackTurn(msgID string, msgTime time.Time, data map[string]any) (fallbackTurn, bool) {
	tokens, _ := data["tokens"].(map[string]any)
	if tokens == nil {
		return fallbackTurn{}, false
	}
	input := nonNeg(anyInt(tokens["input"]))
	output := nonNeg(anyInt(tokens["output"]))
	cache, _ := tokens["cache"].(map[string]any)
	cr := nonNeg(anyInt(cache["read"]))
	cw := nonNeg(anyInt(cache["write"]))
	if input == 0 && output == 0 && cr == 0 && cw == 0 {
		return fallbackTurn{}, false
	}
	provider := strings.TrimSpace(anyString(data["providerId"]))
	model := strings.TrimSpace(anyString(data["modelId"]))
	ts := msgTime
	if completed := nestedTime(data, "time", "completed"); !completed.IsZero() {
		ts = completed
	}
	if ts.IsZero() {
		return fallbackTurn{}, false
	}
	_ = msgID
	return fallbackTurn{
		ModelProvider: provider, ModelSlug: model,
		InputTokens: input, OutputTokens: output,
		CacheReadTokens: cr, CacheWriteTokens: cw,
		TS: ts.UTC().Format(time.RFC3339Nano),
	}, true
}

// ── Builder and finalization ────────────────────────────────────────

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
	turnID string
}

type builder struct {
	attr              contract.Attribution
	diag              *sources.Diagnostics
	sessionID         string
	extID             string
	sourcePath        string
	parentID          string
	taskType          string
	subAgentID        string
	scanPrompts       bool
	fileTS            string
	prompts           *sources.PromptScanner
	actions           []contract.ActionEvent
	turns             []contract.Turn
	fallbackTurns     []fallbackTurn
	calls             map[string]callMeta
	seenCalls         map[string]bool
	seenResults       map[string]bool
	seenTurnIDs       map[string]bool
	toolUsage         map[string]toolUsageRow
	toolUsageConsumed map[string]bool
	lastProvider      string
	lastModel         string
	startTime         time.Time
	endTime           time.Time
	hasStart          bool
	hasEnd            bool
	sawContent        bool
	seq               int
	toolCalls         int
	synthSeq          int
	limitReported     bool
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, parentID, taskType, subAgentID string, scanPrompts bool, fileTS, sourcePath string) *builder {
	b := &builder{
		attr:              attr,
		diag:              diag,
		sessionID:         sources.SessionID(slug, extID),
		extID:             extID,
		sourcePath:        sourcePath,
		parentID:          parentID,
		taskType:          taskType,
		subAgentID:        subAgentID,
		scanPrompts:       scanPrompts,
		fileTS:            fileTS,
		prompts:           sources.NewPromptScanner(),
		calls:             map[string]callMeta{},
		seenCalls:         map[string]bool{},
		seenResults:       map[string]bool{},
		seenTurnIDs:       map[string]bool{},
		toolUsage:         map[string]toolUsageRow{},
		toolUsageConsumed: map[string]bool{},
	}
	return b
}

func callKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func (b *builder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *builder) reportLimit() {
	if b.limitReported {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional zcode parse entries skipped")
}

func (b *builder) appendAction(a contract.ActionEvent) {
	if len(b.actions) >= maxActions {
		b.reportLimit()
		return
	}
	b.actions = append(b.actions, a)
	b.seq++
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

func (b *builder) fallbackTime() time.Time {
	if !b.endTime.IsZero() {
		return b.endTime
	}
	if !b.startTime.IsZero() {
		return b.startTime
	}
	t, _ := time.Parse(time.RFC3339Nano, b.fileTS)
	return t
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

func (b *builder) addUsageTurn(provider, model string, input, output, cacheRead, cacheWrite int64, toolCalls *int, ts time.Time) {
	if ts.IsZero() {
		ts = b.fallbackTime()
	}
	if ts.IsZero() {
		return
	}
	b.observeTime(ts)
	idx := len(b.turns) + 1
	turnID := fmt.Sprintf("usage_%d", idx)
	for b.seenTurnIDs[turnID] {
		idx++
		turnID = fmt.Sprintf("usage_%d", idx)
	}
	b.seenTurnIDs[turnID] = true
	if len(b.turns) >= maxTurns {
		b.reportLimit()
		last := &b.turns[len(b.turns)-1]
		last.InputTokens += input
		last.OutputTokens += output
		last.CacheReadTokens += cacheRead
		last.CacheWriteTokens += cacheWrite
		return
	}
	if strings.TrimSpace(provider) == "" {
		provider = b.lastProvider
	}
	if strings.TrimSpace(model) == "" {
		model = b.lastModel
	}
	t := contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               ts.UTC().Format(time.RFC3339Nano),
		ModelProvider:    redact.Cap(redact.Text(provider), 200),
		ModelSlug:        redact.Cap(redact.Text(model), 200),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	}
	if toolCalls != nil {
		v := *toolCalls
		t.ToolCallCount = &v
	}
	b.turns = append(b.turns, t)
}

func (b *builder) addRollup() {
	if !b.sawContent {
		return
	}
	ts := b.endTS()
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            ts,
		ModelProvider: redact.Cap(redact.Text(b.lastProvider), 200),
		ModelSlug:     redact.Cap(redact.Text(b.lastModel), 200),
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
		b.diag.AddCount("malformed-session-row", 1, "zcode session timestamp missing")
		return nil
	}
	if ended < started {
		if endT, err1 := time.Parse(time.RFC3339Nano, ended); err1 != nil {
			ended = started
		} else if startT, err2 := time.Parse(time.RFC3339Nano, started); err2 != nil || endT.Before(startT) {
			ended = started
		}
	}
	if len(b.turns) == 0 {
		b.addRollup()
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

// ── prompt text helpers ─────────────────────────────────────────────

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

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func looksLikeRawJSON(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var v any
	return json.Unmarshal([]byte(t), &v) == nil
}

func zcodeTruthy(v any) bool {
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

func zcodeMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// ── safe scalar inputs ──────────────────────────────────────────────

func normalizeZcodeToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(lower, "listmcp") ||
		strings.HasPrefix(lower, "readmcp") {
		if lower == "mcp" {
			return "mcp"
		}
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
	case "bash", "shell", "terminal", "exec", "execute", "run", "run_command",
		"run_terminal_cmd", "shell_command":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace",
		"replace", "replace_file", "delete":
		return "edit"
	case "grep", "search", "sourcegraph", "semantic_search", "semantic_index":
		return "grep"
	case "glob", "ls", "list", "list_dir", "list_files", "find":
		return "glob"
	case "web_search", "websearch", "x_search", "xsearch":
		return "web_fetch"
	case "fetch", "webfetch", "web_fetch", "fetch_url", "fetchurl", "read_url_content":
		return "FetchURL"
	case "task", "agent", "subagent", "delegate", "create_agent", "spawn_agent":
		return "Task"
	case "askuser", "ask_user", "question":
		return "AskUser"
	case "skill":
		return "Skill"
	}
	return trimmed
}

var zcodeSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath",
	"url", "uri", "query", "queries", "search_term", "searchTerm", "search_query",
	"searchQuery", "pattern", "patterns", "regex", "include", "glob", "glob_pattern",
	"globPattern", "filePattern", "description", "name", "title", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "server", "serverName",
	"tool", "tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"skillName", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "question", "questionnaire", "questions", "document_id", "documentId",
	"symbol", "offset", "limit",
}

var zcodeMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "document_id", "documentId",
}

func zcodeArgsMap(v any) (map[string]any, string) {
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
			return nil, ""
		}
		return nil, trimmed
	}
	return nil, ""
}

func zcodeScalarValue(v any) string {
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
			if s := zcodeScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func zcodeCommandValue(v any) string {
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
				if s := firstNonEmpty(anyString(item["value"]), anyString(item["text"]), anyString(item["command"])); strings.TrimSpace(s) != "" {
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
		if reduced := reduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func reduceShellInvocation(parts []string) string {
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

func zcodePatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func zcodePatchPath(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
		if s, ok := m[key].(string); ok {
			if p := zcodePatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	return ""
}

func zcodeToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := normalizeZcodeToolName(name)
	args, rawString := zcodeArgsMap(raw)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command"} {
				base := zcodeCommandValue(args[key])
				if base == "" {
					continue
				}
				if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
					tokens := []string{base}
					allScalars := true
					for _, raw := range arr {
						s := zcodeScalarValue(raw)
						if s == "" {
							allScalars = false
							break
						}
						tokens = append(tokens, s)
					}
					if allScalars {
						if reduced := reduceShellInvocation(tokens); reduced != "" {
							return reduced
						}
						return strings.Join(tokens, " ")
					}
				}
				return base
			}
			return ""
		}
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") ||
		strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := zcodeScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := zcodePatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return zcodePatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch", "Task", "AskUser":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := zcodeScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case "write", "edit":
		if p := zcodePatchPath(args); p != "" {
			return p
		}
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"target_file", "targetFile")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "include", "path", "directory")
	case "glob":
		return get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path",
			"paths", "directory", "include")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("query", "queries", "search_term", "searchTerm", "search_query", "searchQuery", "url", "uri")
		}
		return get("url", "uri", "file_path", "filePath", "path", "query", "queries")
	case "Task":
		return get("description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	case "AskUser":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(anyString(q["question"]), anyString(q["title"])); strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		return get("question", "questionnaire", "title", "name", "description")
	case "Skill":
		return get("skill", "skill_name", "skillName", "name", "title")
	}
	if strings.HasPrefix(norm, "mcp") {
		for _, key := range zcodeMCPSafeKeys {
			if s := zcodeScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "parameters", "input"} {
			if nested, _ := zcodeArgsMap(args[container]); len(nested) > 0 {
				for _, key := range zcodeMCPSafeKeys {
					if s := zcodeScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range zcodeSafeInputKeys {
		if s := zcodeScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type zcodeOutcome struct {
	exitCode     *int
	duration     *int64
	decision     string
	hasError     bool
	denied       bool
	blocked      bool
	timedOut     bool
	cancelled    bool
	background   bool
	inProgress   bool
	acknowledged bool
	success      bool
	text         string
}

func inspectZcodeOutcome(kind string, state map[string]any, row toolUsageRow, hasUsage bool, startTime, endTime time.Time) zcodeOutcome {
	var out zcodeOutcome
	var explicitExit *int
	var explicitDuration *int64
	if hasUsage {
		if row.HasExit {
			v := row.ExitCode
			explicitExit = &v
		}
		if row.HasDuration && row.DurationMS >= 0 && row.DurationMS <= maxDurationMS {
			v := row.DurationMS
			explicitDuration = &v
		}
		out.applyStatusString(row.Status)
		switch strings.ToLower(strings.TrimSpace(row.ApprovalStatus)) {
		case "denied", "deny", "rejected":
			out.denied = true
		case "blocked":
			out.blocked = true
		}
	}
	var applyMap func(map[string]any, int)
	applyMap = func(m map[string]any, depth int) {
		if m == nil || depth > maxOutcomeDepth {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					cv := v
					explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt64(raw); ok && n <= maxDurationMS {
					dv := n
					explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "wall_time_seconds", "wallTimeSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := floatValueOK(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"isError", "is_error", "error", "hasError", "has_error"} {
			if zcodeTruthy(m[key]) || zcodeMapValue(m[key]) != nil {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok {
			if !v {
				out.hasError = true
			} else {
				out.success = true
			}
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "denied", "permissionDenied", "permission_denied"} {
			if zcodeTruthy(m[key]) || zcodeMapValue(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if zcodeTruthy(m[key]) || zcodeMapValue(m[key]) != nil {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timedOut", "timed_out", "timeout"} {
			if zcodeTruthy(m[key]) || zcodeMapValue(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if zcodeTruthy(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := zcodeStatusString(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := zcodeStatusString(m, key); s != "" {
				out.applyAckString(s)
			}
		}
		for k, v := range m {
			lk := strings.ToLower(k)
			switch lk {
			case "input", "time", "stdout", "stderr", "text", "body",
				"diff", "patch", "oldtext", "newtext", "old_string", "new_string", "old_str",
				"new_str", "code_content", "new_content", "original_content", "message", "prompt",
				"summary", "todos", "thinking", "reasoning", "title", "directory":
				continue
			}
			if nested := zcodeMapValue(v); nested != nil {
				applyMap(nested, depth+1)
			}
		}
	}
	applyMap(state, 0)

	text := zcodeResultText(state)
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

	var exit *int
	if explicitExit != nil {
		exit = clampInt32(*explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledged {
		exit = nil
	} else if kind == "bash" {
		if code, ok := lastExitCodeFromText(text); ok {
			exit = clampInt32(code)
		} else if noExitAcknowledgement(lower) {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		duration = &v
	} else if !startTime.IsZero() && !endTime.IsZero() && endTime.After(startTime) {
		if ms := endTime.Sub(startTime).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	} else if out.blocked {
		decision = "block"
	} else if hasUsage {
		decision = zcodeDecision(row.ApprovalStatus)
	}
	out.exitCode = exit
	out.duration = duration
	out.decision = decision
	return out
}

func (o *zcodeOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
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
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "acknowledg"):
		o.inProgress = true
		o.acknowledged = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func (o *zcodeOutcome) applyAckString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"):
		o.success = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "start"), strings.Contains(l, "acknowledg"),
		strings.Contains(l, "received"), strings.Contains(l, "submitted"),
		strings.Contains(l, "accept"), strings.Contains(l, "approve"),
		l == "ack", l == "ok":
		o.inProgress = true
		o.acknowledged = true
	}
}

func zcodeStatusString(m map[string]any, key string) string {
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
		return firstNonEmpty(anyString(x["status"]), anyString(x["state"]), anyString(x["value"]), anyString(x["name"]), anyString(x["type"]))
	}
	return ""
}

func zcodeResultText(state map[string]any) string {
	if state == nil {
		return ""
	}
	var b strings.Builder
	for _, key := range []string{"output", "error", "message", "stderr", "stdout", "content", "result", "text"} {
		if b.Len() >= maxResultText {
			break
		}
		if v, ok := state[key]; ok && v != nil {
			appendZcodeResultValue(&b, v)
		}
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func appendZcodeResultValue(b *strings.Builder, v any) {
	if b.Len() >= maxResultText {
		return
	}
	switch x := v.(type) {
	case string:
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		remaining := maxResultText - b.Len()
		if remaining <= 0 {
			return
		}
		if len(x) > remaining {
			x = x[:remaining]
		}
		b.WriteString(x)
	case []any:
		for _, item := range x {
			appendZcodeResultValue(b, item)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "output"} {
			if s, ok := x[key].(string); ok && s != "" {
				appendZcodeResultValue(b, s)
			}
		}
	}
}

func lastExitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus"} {
				if v, ok := signedInt(m[key]); ok {
					return v, true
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

func nonNegInt64(v any) (int64, bool) {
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

func floatValueOK(v any) (float64, bool) {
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

// ── Small shared helpers ────────────────────────────────────────────

func validDecision(d string) bool {
	switch d {
	case "allow", "deny", "ask", "hold", "block":
		return true
	default:
		return false
	}
}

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

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func nestedTime(m map[string]any, key, sub string) time.Time {
	if m == nil {
		return time.Time{}
	}
	nested, _ := m[key].(map[string]any)
	if nested == nil {
		return time.Time{}
	}
	if v, ok := anyFloatOK(nested[sub]); ok {
		return timeFromMS(v)
	}
	return time.Time{}
}

func timeFromMS(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	// ZCode stores Unix milliseconds. Accept second-precision values defensively
	// for imported historical rows without affecting current millisecond data.
	if v < 1e11 {
		sec := int64(v)
		nsec := int64(math.Round((v - float64(sec)) * 1e9))
		if nsec >= 1e9 {
			sec++
			nsec -= 1e9
		}
		return time.Unix(sec, nsec).UTC()
	}
	whole := math.Floor(v)
	ms := int64(whole)
	fracNS := int64(math.Round((v - whole) * 1e6))
	return time.Unix(ms/1000, (ms%1000)*1e6+fracNS).UTC()
}

func msToRFC3339(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func timeString(t time.Time, fallback string) string {
	if !t.IsZero() {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return fallback
}

func firstTime(ts ...time.Time) time.Time {
	for _, t := range ts {
		if !t.IsZero() {
			return t
		}
	}
	return time.Time{}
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
