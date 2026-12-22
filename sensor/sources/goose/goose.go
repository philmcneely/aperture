// Package goose reads Goose (Block) session history from the SQLite
// sessions.db store (current schema v18; older schemas are read through
// dynamic column discovery) and from legacy per-session JSONL files under
// ~/.local/share/goose/sessions (Windows:
// %APPDATA%/Block/goose/data/sessions). The SQLite store is authoritative
// when present; legacy JSONL files whose session id is in the database are
// skipped to avoid double counting.
package goose

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "goose"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("goose.sessions") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("goose.sessions")
	if dir == "" {
		return nil, nil
	}
	out, seen := scanDatabase(dir, opts)
	for _, fp := range sources.WalkJSONL(dir, false, 1000) {
		externalID := strings.TrimSuffix(filepath.Base(fp), ".jsonl")
		if seen[externalID] || sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		if sess := parseFile(fp, opts.Attribution, opts.Diagnostics); sess != nil {
			out = append(out, *sess)
			seen[externalID] = true
		}
	}
	return out, nil
}

// ── SQLite sessions.db (Goose >= 1.10) ──────────────────────────────

func scanDatabase(dir string, opts sources.ScanOpts) ([]contract.Session, map[string]bool) {
	seen := map[string]bool{}
	dbPath := filepath.Join(dir, "sessions.db")
	info, err := os.Lstat(dbPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, seen
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "goose sessions.db could not be opened")
		return nil, seen
	}
	defer cleanup()

	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "goose sessions table unavailable")
		return nil, seen
	}
	messageCols, err := tableColumns(db, "messages")
	if err != nil || len(messageCols) == 0 {
		messageCols = nil
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "goose messages table unavailable")
	}

	rows, err := db.Query(buildSessionsQuery(sessionCols))
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "goose sessions query failed")
		return nil, seen
	}
	defer rows.Close()

	var out []contract.Session
	malformedSessions, malformedMessages := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-row", malformedSessions, "goose session rows skipped")
		opts.Diagnostics.AddCount("malformed-message-json", malformedMessages, "goose message rows skipped")
	}()
	for rows.Next() {
		var id string
		var createdRaw, updatedRaw any
		var provider, modelCfg, parentID, sessionType sql.NullString
		var inputTokens, outputTokens, cacheRead, cacheWrite int64
		if err := rows.Scan(
			&id, &createdRaw, &updatedRaw,
			&provider, &modelCfg, &parentID, &sessionType,
			&inputTokens, &outputTokens, &cacheRead, &cacheWrite,
		); err != nil || strings.TrimSpace(id) == "" {
			malformedSessions++
			continue
		}
		startedTS := sqlTime(createdRaw)
		updatedTS := sqlTime(updatedRaw)
		if startedTS == "" {
			startedTS = updatedTS
		}
		if updatedTS == "" {
			updatedTS = startedTS
		}
		if updatedTS != "" && opts.SinceMillis > 0 {
			if t, err := time.Parse(time.RFC3339, updatedTS); err == nil && t.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		sessionID := sources.SessionID(slug, id)
		actions, firstMsgTS, lastMsgTS, prompts, badMessages := scanMessages(
			db, messageCols, id, sessionID, updatedTS, opts.Diagnostics,
		)
		malformedMessages += badMessages
		if startedTS == "" {
			startedTS = firstMsgTS
		}
		if updatedTS == "" {
			updatedTS = lastMsgTS
		}
		if ended := lastMsgTS; ended > updatedTS {
			updatedTS = ended
		}
		if startedTS == "" {
			startedTS = updatedTS
		}
		if updatedTS == "" {
			updatedTS = startedTS
		}
		if startedTS == "" {
			continue
		}
		if inputTokens == 0 && outputTokens == 0 && cacheRead == 0 && cacheWrite == 0 &&
			len(actions) == 0 && len(prompts) == 0 {
			continue
		}
		providerName := redact.Cap(strings.TrimSpace(provider.String), 200)
		modelSlug := modelNameFromConfig(modelCfg.String)
		toolCount := len(actions)
		sess := contract.Session{
			SessionID:         sessionID,
			ExternalSessionID: redact.Cap(id, 200),
			Attribution:       opts.Attribution,
			StartedAt:         startedTS,
			EndedAt:           updatedTS,
			Turns: []contract.Turn{{
				TurnID:           "session_rollup",
				TS:               updatedTS,
				ModelProvider:    providerName,
				ModelSlug:        modelSlug,
				InputTokens:      inputTokens,
				OutputTokens:     outputTokens,
				CacheReadTokens:  cacheRead,
				CacheWriteTokens: cacheWrite,
				ToolCallCount:    &toolCount,
			}},
			Actions:       actions,
			PromptSecrets: prompts,
		}
		if parent := strings.TrimSpace(parentID.String); parent != "" {
			sess.ParentSessionID = sources.SessionID(slug, parent)
		}
		if strings.EqualFold(strings.TrimSpace(sessionType.String), "sub_agent") {
			sess.SubAgentID = redact.Cap(id, 200)
		}
		out = append(out, sess)
		seen[id] = true
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "goose sessions scan ended early")
	}
	return out, seen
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

func buildSessionsQuery(cols map[string]bool) string {
	pick := func(names ...string) string {
		for _, n := range names {
			if cols[n] {
				return n
			}
		}
		return ""
	}
	textExpr := func(names ...string) string {
		if c := pick(names...); c != "" {
			return "COALESCE(" + c + ",'')"
		}
		return "''"
	}
	numExpr := func(names ...string) string {
		var parts []string
		for _, n := range names {
			if cols[n] {
				parts = append(parts, n)
			}
		}
		if len(parts) == 0 {
			return "0"
		}
		parts = append(parts, "0")
		return "COALESCE(" + strings.Join(parts, ",") + ")"
	}
	nullCol := func(names ...string) string {
		if c := pick(names...); c != "" {
			return c
		}
		return "NULL"
	}
	orderCol := nullCol("updated_at", "created_at")
	if orderCol == "NULL" {
		orderCol = "rowid"
	}
	return fmt.Sprintf(
		`SELECT CAST(id AS TEXT), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
		 FROM sessions ORDER BY %s ASC LIMIT 2000`,
		nullCol("created_at", "updated_at"),
		nullCol("updated_at", "created_at"),
		textExpr("provider_name"),
		textExpr("model_config_json", "model_config"),
		textExpr("parent_session_id"),
		textExpr("session_type"),
		numExpr("accumulated_input_tokens", "input_tokens"),
		numExpr("accumulated_output_tokens", "output_tokens"),
		numExpr("accumulated_cache_read_tokens", "cache_read_tokens"),
		numExpr("accumulated_cache_write_tokens", "cache_write_tokens"),
		orderCol,
	)
}

func scanMessages(
	db *sql.DB,
	cols map[string]bool,
	externalSessionID, sessionID, fallbackTS string,
	diag *sources.Diagnostics,
) ([]contract.ActionEvent, string, string, []contract.PromptSecretHit, int) {
	if len(cols) == 0 {
		return nil, "", "", nil, 0
	}
	pick := func(names ...string) string {
		for _, n := range names {
			if cols[n] {
				return n
			}
		}
		return ""
	}
	contentCol := pick("content_json", "content")
	if contentCol == "" {
		return nil, "", "", nil, 0
	}
	roleExpr := "''"
	if cols["role"] {
		roleExpr = "COALESCE(role,'')"
	}
	tsCol := pick("created_timestamp", "timestamp")
	tsExpr := "NULL"
	if tsCol != "" {
		tsExpr = tsCol
	}
	metaExpr := "''"
	if cols["metadata_json"] {
		metaExpr = "COALESCE(metadata_json,'')"
	}
	orderCol := pick("created_timestamp", "id")
	tieCol := "id"
	if orderCol == "" {
		orderCol = "rowid"
	}
	if !cols["id"] {
		tieCol = "rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, COALESCE(%s,''), %s, %s FROM messages
		 WHERE session_id = ? ORDER BY %s ASC, %s ASC LIMIT 5000`,
		roleExpr, contentCol, tsExpr, metaExpr, orderCol, tieCol,
	)
	rows, err := db.Query(query, externalSessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose messages query failed")
		return nil, "", "", nil, 0
	}
	defer rows.Close()

	promptScanner := sources.NewPromptScanner()
	var actions []contract.ActionEvent
	firstTS, lastTS := "", ""
	seq := 0
	malformed := 0
	for rows.Next() {
		var role, content, meta string
		var tsRaw any
		if err := rows.Scan(&role, &content, &tsRaw, &meta); err != nil {
			malformed++
			continue
		}
		ts := sqlTime(tsRaw)
		if ts == "" {
			ts = fallbackTS
		}
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		blocks, ok := parseBlocks(content)
		if !ok {
			malformed++
			continue
		}
		userVisible := metadataUserVisible(meta)
		for _, block := range blocks {
			typ := sources.Str(block, "type")
			if typ == "text" {
				if role == "user" && userVisible {
					promptScanner.ScanText(sources.Str(block, "text"))
				}
				continue
			}
			if typ != "toolRequest" || seq >= 5000 {
				continue
			}
			name, args := extractToolRequest(block)
			if name == "" {
				continue
			}
			rawInput := sources.PrimaryInput(args)
			kind, class, input, signals := sources.Classify(name, rawInput)
			a := contract.ActionEvent{
				EventID:     sources.EventID(sessionID, "messages", seq),
				SessionID:   sessionID,
				Seq:         seq,
				TS:          ts,
				ToolName:    redact.Cap(name, 200),
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
			}
			if id := sources.Str(block, "id"); id != "" {
				a.ToolCallID = redact.Cap(id, 200)
			}
			if kind == "fetch" {
				a.TargetHost = sources.TargetHost(input)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				a.TargetPath = sources.TargetPath(input)
			}
			actions = append(actions, a)
			seq++
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose messages scan ended early")
	}
	return actions, firstTS, lastTS, promptScanner.Hits(), malformed
}

func parseBlocks(content string) ([]map[string]any, bool) {
	raw := strings.TrimSpace(content)
	if raw == "" {
		return nil, true
	}
	var arr []any
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		// Very old stores may carry a bare text string rather than blocks.
		var text string
		if json.Unmarshal([]byte(raw), &text) == nil {
			return []map[string]any{{"type": "text", "text": text}}, true
		}
		return nil, false
	}
	blocks := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			blocks = append(blocks, m)
		}
	}
	return blocks, true
}

func metadataUserVisible(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	var meta map[string]any
	if json.Unmarshal([]byte(raw), &meta) != nil {
		return true
	}
	if v, ok := meta["userVisible"].(bool); ok {
		return v
	}
	return true
}

func extractToolRequest(block map[string]any) (string, any) {
	tc := sources.Sub(block, "toolCall")
	if tc != nil {
		if value := sources.Sub(tc, "value"); value != nil {
			return sources.Str(value, "name"), value["arguments"]
		}
		if name := sources.Str(tc, "name"); name != "" {
			return name, tc["arguments"]
		}
	}
	if name := sources.Str(block, "name"); name != "" {
		return name, block["arguments"]
	}
	return "", nil
}

func modelNameFromConfig(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	if name := sources.Str(m, "model_name"); name != "" {
		return redact.Cap(name, 200)
	}
	if name := sources.Str(m, "model"); name != "" {
		return redact.Cap(name, 200)
	}
	return ""
}

func sqlTime(v any) string {
	switch t := v.(type) {
	case string:
		return parseSQLTimeString(t)
	case []byte:
		return parseSQLTimeString(string(t))
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			return time.UnixMilli(t).UTC().Format(time.RFC3339)
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339)
	case float64:
		return sqlTime(int64(t))
	case time.Time:
		return t.UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

func parseSQLTimeString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

// ── legacy per-session JSONL store ──────────────────────────────────

func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	externalID := strings.TrimSuffix(filepath.Base(fp), ".jsonl")
	var firstTS, lastTS, model, provider string
	var inputTotal, outputTotal int64
	var actions []contract.ActionEvent
	seq := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		tsRaw := m["created"]
		if tsRaw == nil {
			tsRaw = m["created_at"]
		}
		if tsRaw == nil {
			tsRaw = m["timestamp"]
		}
		ts := sources.NormalizeTS(tsRaw)
		if ts != "" {
			if firstTS == "" {
				firstTS = ts
			}
			lastTS = ts
		}
		if model == "" {
			model = sources.Str(m, "model")
		}
		if provider == "" {
			provider = sources.Str(m, "provider_name")
			if provider == "" {
				provider = sources.Str(m, "provider")
			}
		}
		if usage := sources.Sub(m, "usage"); usage != nil {
			inputTotal += sources.Num(usage, "input_tokens") + sources.Num(usage, "input")
			outputTotal += sources.Num(usage, "output_tokens") + sources.Num(usage, "output")
		}
		// Assistant content blocks carry toolCall parts.
		if sources.Str(m, "role") != "assistant" {
			return true
		}
		content, _ := m["content"].([]any)
		for _, item := range content {
			block, ok := item.(map[string]any)
			if !ok || seq >= 5000 {
				continue
			}
			tc := sources.Sub(block, "toolCall")
			if tc == nil {
				tc = sources.Sub(block, "tool_call")
			}
			if tc == nil {
				continue
			}
			name := sources.Str(tc, "name")
			if name == "" {
				continue
			}
			kind, class, input, signals := sources.Classify(name, sources.PrimaryInput(tc["arguments"]))
			a := contract.ActionEvent{
				EventID:     sources.EventID(sources.SessionID(slug, externalID), "tools", seq),
				SessionID:   sources.SessionID(slug, externalID),
				Seq:         seq,
				TS:          ts,
				ToolName:    redact.Cap(name, 200),
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
			}
			if a.TS == "" {
				a.TS = firstTS
			}
			actions = append(actions, a)
			seq++
		}
		return true
	})

	if firstTS == "" || (inputTotal == 0 && outputTotal == 0 && len(actions) == 0) {
		return nil
	}
	sessionID := sources.SessionID(slug, externalID)
	if provider == "" {
		provider = "unknown"
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         firstTS,
		EndedAt:           lastTS,
		Turns: []contract.Turn{{
			TurnID:        "rollup",
			TS:            lastTS,
			ModelProvider: provider,
			ModelSlug:     model,
			InputTokens:   inputTotal,
			OutputTokens:  outputTotal,
		}},
		Actions: actions,
	}
}
