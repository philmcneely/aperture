// Package zcode reads ZCode's SQLite session store
// (~/.zcode/cli/db/db.sqlite or ZCODE_SESSION_DB_PATH/ZCODE_SESSION_DB).
//
// The store is opened through sensor/sqlitesafe bounded WAL-safe snapshots.
// Schema columns are discovered dynamically because ZCode treats its database
// layout as an implementation detail. Sessions, messages (JSON role/tokens),
// parts (text/reasoning/tool), optional tool_usage outcome rows, and
// model_usage/turn_usage counters are normalized into sessions, classified tool
// call/result actions, and usage turns. Prompt-secret scanning is limited to
// human-authored visible user text parts; synthetic/hidden/reminder/subagent
// prompts, reasoning, assistant text, and tool output are never scanned or
// emitted.
package zcode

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
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, p := range zcodeDBPaths() {
		if regularFile(p) {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, dbPath := range zcodeDBPaths() {
		scanDB(dbPath, opts, seen, &out, &count)
	}
	return out, nil
}

func zcodeDBPaths() []string {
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
		if data, err := sources.ReadFileBounded(cfgPath, maxConfigBytes); err == nil {
			var doc map[string]any
			if json.Unmarshal(data, &doc) == nil {
				if storage, ok := doc["storage"].(map[string]any); ok {
					if raw, ok := storage["sessionDbPath"].(string); ok {
						raw = strings.TrimSpace(raw)
						if strings.HasPrefix(raw, "~/") {
							raw = filepath.Join(home, raw[2:])
						}
						if raw != "" && filepath.IsAbs(raw) && regularFile(raw) {
							add(raw)
							return out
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
	if !regularFile(dbPath) {
		return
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
		maxSessions,
	)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "zcode sessions query failed")
		return
	}
	defer rows.Close()

	fileTS := ""
	if ms := sources.FileMTimeMS(dbPath); ms > 0 {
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
		scanPrompts := !isChildTask(taskType)
		b := newBuilder(opts.Attribution, opts.Diagnostics, extID, parentID, taskType, subAgentID, scanPrompts, fileTS)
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
		order, maxMessagesPerSes,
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
	for rows.Next() {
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
		meta := msgMeta{Role: role, Data: data, Time: msgTime, CreatedRaw: anyFloat(createdRaw)}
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
			if text := strings.TrimSpace(anyString(data["text"])); text != "" && !isSystemText(text) {
				b.prompts.ScanText(text)
				b.sawContent = true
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
		order, maxPartsPerSes,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode parts query failed")
		return nil, nil, false
	}
	defer rows.Close()
	byMessage := map[string][]partRow{}
	var orderedIDs []string
	for rows.Next() {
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
	for _, parts := range byMessage {
		for _, part := range parts {
			processPart(part, msgMeta{Role: "assistant"}, b, usage, diag)
		}
	}
}

func eligiblePromptMessage(meta msgMeta) bool {
	if meta.Role != "user" {
		return false
	}
	data := meta.Data
	if asBool(data["synthetic"]) {
		return false
	}
	if vis := strings.ToLower(strings.TrimSpace(anyString(data["visibility"]))); vis == "model-only" {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(anyString(data["source"]))); source != "" {
		return false
	}
	if semantics, ok := data["semantics"].(map[string]any); ok && len(semantics) > 0 {
		if origin := strings.ToLower(strings.TrimSpace(anyString(semantics["origin"]))); origin != "" && origin != "real_user" {
			return false
		}
		if kind := strings.ToLower(strings.TrimSpace(anyString(semantics["kind"]))); kind != "" && kind != "user_prompt" && kind != "slash_command" {
			return false
		}
		if vis := strings.ToLower(strings.TrimSpace(anyString(semantics["transcriptVisibility"]))); vis == "hidden" {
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
			if strings.TrimSpace(text) == "" || asBool(data["synthetic"]) || asBool(data["ignored"]) || isSystemText(text) {
				return
			}
			b.prompts.ScanText(text)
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
	inputMap, _ := state["input"].(map[string]any)
	rawInput := sources.PrimaryInput(inputMap)
	if rawInput == "" && len(inputMap) > 0 {
		if encoded, err := json.Marshal(inputMap); err == nil {
			rawInput = string(encoded)
		}
	}
	startTime := firstTime(timedStart(state), part.Created, meta.Time)
	if !startTime.IsZero() {
		b.observeTime(startTime)
	}
	b.addCallAction(tool, callID, rawInput, startTime, part)

	endTime := timedEnd(state)
	usageDone := hasUsage && (usageRow.Status == "completed" || usageRow.Status == "error" || usageRow.Status == "cancelled" || usageRow.CompletedAt > 0)
	partDone := status == "completed" || status == "error" || status == "cancelled"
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
	var exitCode *int
	if hasUsage && usageRow.HasExit {
		v := usageRow.ExitCode
		exitCode = &v
	} else if metadata, ok := state["metadata"].(map[string]any); ok {
		if v, ok := signedInt(metadata["exitCode"]); ok {
			exitCode = &v
		} else if v, ok := signedInt(metadata["exit_code"]); ok {
			exitCode = &v
		}
	}
	var durationMS *int64
	if hasUsage && usageRow.HasDuration && usageRow.DurationMS >= 0 && usageRow.DurationMS <= maxDurationMS {
		v := usageRow.DurationMS
		durationMS = &v
	} else if !startTime.IsZero() && !endTime.IsZero() && !endTime.Before(startTime) {
		if ms := endTime.Sub(startTime).Milliseconds(); ms >= 0 && ms <= maxDurationMS {
			durationMS = &ms
		}
	}
	decision := ""
	if hasUsage {
		decision = zcodeDecision(usageRow.ApprovalStatus)
	}
	b.addResultAction(tool, callID, endTime, part, exitCode, durationMS, decision)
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

func (b *builder) addCallAction(tool, callID, rawInput string, ts time.Time, part partRow) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmt.Sprintf("zcode:call:%d", b.seq)
	}
	if b.seenCalls[callID] {
		return
	}
	b.seenCalls[callID] = true
	b.toolCalls++
	if len(b.actions) >= maxActions {
		return
	}
	kind, class, input, signals := sources.Classify(tool, rawInput)
	eventTS := timeString(firstTime(ts, part.Created, b.startTime), b.fileTS)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "parts", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(tool, 200),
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
	meta := callMeta{tool: tool, kind: kind, class: class, callID: callID}
	b.calls[callID] = meta
	b.lastCall = meta
}

func (b *builder) addResultAction(tool, callID string, ts time.Time, part partRow, exitCode *int, durationMS *int64, decision string) {
	callID = strings.TrimSpace(callID)
	meta, ok := b.calls[callID]
	if !ok {
		meta, _ = b.lastCall, true
		if meta.tool == "" {
			meta.tool = tool
			meta.callID = callID
			kind, class, _, _ := sources.Classify(tool, "")
			meta.kind, meta.class = kind, class
		}
	}
	if meta.tool == "" || len(b.actions) >= maxActions {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	eventTS := timeString(firstTime(ts, part.Updated, part.Created, b.endTime, b.startTime), b.fileTS)
	a := contract.ActionEvent{
		EventID:   sources.EventID(b.sessionID, "parts", b.seq),
		SessionID: b.sessionID,
		Seq:       b.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.tool, 200),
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
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if durationMS != nil {
		v := *durationMS
		a.DurationMS = &v
	}
	if decision != "" && validDecision(decision) {
		a.Decision = decision
	}
	b.actions = append(b.actions, a)
	b.seq++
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
		order, maxToolUsageRows,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode tool usage query failed")
		return set
	}
	defer rows.Close()
	for rows.Next() {
		var callRaw, nameRaw, approvalRaw, statusRaw, startRaw, endRaw, durationRaw, exitRaw any
		if err := rows.Scan(&callRaw, &nameRaw, &approvalRaw, &statusRaw, &startRaw, &endRaw, &durationRaw, &exitRaw); err != nil {
			diag.AddCount("malformed-tool-usage", 1, "zcode tool usage row skipped")
			continue
		}
		callID := strings.TrimSpace(anyString(callRaw))
		if callID == "" {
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
	if row.ToolName == "" || len(b.actions) >= maxActions {
		return
	}
	callID := row.CallID
	if callID == "" {
		callID = fmt.Sprintf("zcode:call:%d", b.seq)
	}
	if b.seenCalls[callID] {
		return
	}
	b.seenCalls[callID] = true
	b.toolCalls++
	b.sawContent = true
	kind, class, input, signals := sources.Classify(row.ToolName, "")
	start := timeFromMS(row.StartedAt)
	end := timeFromMS(row.CompletedAt)
	if !start.IsZero() {
		b.observeTime(start)
	}
	if !end.IsZero() {
		b.observeTime(end)
	}
	callTS := timeString(firstTime(start, b.startTime, b.endTime), b.fileTS)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "tool_usage", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          callTS,
		ToolName:    redact.Cap(row.ToolName, 200),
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
	b.actions = append(b.actions, a)
	b.seq++
	meta := callMeta{tool: row.ToolName, kind: kind, class: class, callID: callID}
	b.calls[callID] = meta
	b.lastCall = meta
	if row.Status == "completed" || row.Status == "error" || row.Status == "cancelled" || row.CompletedAt > 0 {
		var exitCode *int
		if row.HasExit {
			v := row.ExitCode
			exitCode = &v
		}
		var duration *int64
		if row.HasDuration && row.DurationMS >= 0 && row.DurationMS <= maxDurationMS {
			v := row.DurationMS
			duration = &v
		} else if !start.IsZero() && !end.IsZero() && !end.Before(start) {
			if ms := end.Sub(start).Milliseconds(); ms >= 0 && ms <= maxDurationMS {
				duration = &ms
			}
		}
		b.addResultAction(row.ToolName, callID, end, partRow{}, exitCode, duration, zcodeDecision(row.ApprovalStatus))
	}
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
		order, maxUsageRows,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode model usage query failed")
		return false
	}
	defer rows.Close()
	added := 0
	for rows.Next() {
		var providerRaw, modelRaw, startRaw, endRaw, inputRaw, outputRaw, reasonRaw, cwRaw, crRaw, toolRaw any
		if err := rows.Scan(&providerRaw, &modelRaw, &startRaw, &endRaw, &inputRaw, &outputRaw, &reasonRaw, &cwRaw, &crRaw, &toolRaw); err != nil {
			diag.AddCount("malformed-usage-row", 1, "zcode model usage row skipped")
			continue
		}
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
		order, maxUsageRows,
	)
	rows, err := db.Query(query, extID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "zcode turn usage query failed")
		return false
	}
	defer rows.Close()
	added := 0
	for rows.Next() {
		var turnRaw, startRaw, endRaw, inputRaw, outputRaw, reasonRaw, cwRaw, crRaw, toolRaw any
		if err := rows.Scan(&turnRaw, &startRaw, &endRaw, &inputRaw, &outputRaw, &reasonRaw, &cwRaw, &crRaw, &toolRaw); err != nil {
			diag.AddCount("malformed-usage-row", 1, "zcode turn usage row skipped")
			continue
		}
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
	t, _ := time.Parse(time.RFC3339, f.TS)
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
		TS: ts.UTC().Format(time.RFC3339),
	}, true
}

// ── Builder and finalization ────────────────────────────────────────

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
}

type builder struct {
	attr              contract.Attribution
	diag              *sources.Diagnostics
	sessionID         string
	extID             string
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
	lastCall          callMeta
	seenCalls         map[string]bool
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
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, parentID, taskType, subAgentID string, scanPrompts bool, fileTS string) *builder {
	b := &builder{
		attr:              attr,
		diag:              diag,
		sessionID:         sources.SessionID(slug, extID),
		extID:             extID,
		parentID:          parentID,
		taskType:          taskType,
		subAgentID:        subAgentID,
		scanPrompts:       scanPrompts,
		fileTS:            fileTS,
		prompts:           sources.NewPromptScanner(),
		calls:             map[string]callMeta{},
		seenCalls:         map[string]bool{},
		seenTurnIDs:       map[string]bool{},
		toolUsage:         map[string]toolUsageRow{},
		toolUsageConsumed: map[string]bool{},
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

func (b *builder) fallbackTime() time.Time {
	if !b.endTime.IsZero() {
		return b.endTime
	}
	if !b.startTime.IsZero() {
		return b.startTime
	}
	t, _ := time.Parse(time.RFC3339, b.fileTS)
	return t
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
		TS:               ts.UTC().Format(time.RFC3339),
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
		b.diag.AddCount("malformed-session-row", 1, "zcode session timestamp missing")
		return nil
	}
	if ended < started {
		ended = started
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

// ── Small shared helpers ────────────────────────────────────────────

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
		return time.Unix(int64(v), 0).UTC()
	}
	return time.UnixMilli(int64(math.Round(v))).UTC()
}

func msToRFC3339(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func timeString(t time.Time, fallback string) string {
	if !t.IsZero() {
		return t.UTC().Format(time.RFC3339)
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
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
