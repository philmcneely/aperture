// Package goose reads Goose (Block/AAIF) session history from the SQLite
// sessions.db store (current schema v18; older schemas are read through
// dynamic column discovery) and from legacy per-session JSONL files under
// the data directory. The SQLite store is authoritative when present; legacy
// JSONL files whose session id is in the database are skipped to avoid double
// counting.
//
// Storage locations honor an absolute GOOSE_PATH_ROOT (<root>/data/sessions),
// otherwise XDG_DATA_HOME on Unix (~/.local/share/goose/sessions fallback) and
// %APPDATA%/Block/goose/data/sessions on Windows.
//
// SQLite sessions carry message content blocks (text, toolRequest,
// toolResponse, toolCall/actionRequired compatibility, thinking/redacted
// thinking, image/document, systemNotification/error) and optional per-message
// metadata (visibility, inference model, token usage, compaction/turn-context
// flags). Tool requests/responses pair by native id, structured
// structuredContent exit codes and in-memory shell exit-code text fallback
// yield result outcomes, and explicit start/response message timestamps derive
// durations. Token usage prefers usage_ledger per-provider-call rows, then
// per-message metadata usage, then session aggregate columns; Goose input
// token counters are cache-inclusive, so fresh input subtracts explicit cache
// read/write buckets (clamped) while preserving output and cache counters.
//
// Prompt-secret scanning is limited to visible human user text in root
// sessions: user-role text blocks with userVisible/agentVisible not false and
// without turnContext/compactionSummary flags. Child/subagent sessions,
// hidden/agent-only text, compaction summaries, turn context events, assistant
// text, thinking/redacted thinking, images/documents, tool arguments,
// toolConfirmationRequest/actionRequired payloads, tool outputs, and raw
// JSON/SQLite payloads are never prompt-scanned or emitted.
package goose

import (
	"database/sql"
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
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "goose"

const (
	maxSessions           = 2000
	maxMessagesPerSession = 20_000
	maxActions            = 5000
	maxTurns              = 2000
	maxLegacyFiles        = 4000
	maxLegacyFileBytes    = 50 * 1024 * 1024
	maxDurationMS         = 31_536_000_000
	maxResultText         = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, dir := range gooseSessionDirs() {
		if isRealDir(dir) {
			return true
		}
	}
	return false
}

func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func gooseSessionDirs() []string {
	if root := strings.TrimSpace(os.Getenv("GOOSE_PATH_ROOT")); root != "" && filepath.IsAbs(root) {
		return []string{filepath.Join(filepath.Clean(root), "data", "sessions")}
	}
	switch paths.CurrentOS() {
	case paths.Win32:
		return []string{paths.ExpandFor("{appdata}/Block/goose/data/sessions", paths.Win32)}
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" && filepath.IsAbs(xdg) {
			return []string{filepath.Join(filepath.Clean(xdg), "goose", "sessions")}
		}
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return nil
		}
		return []string{filepath.Join(home, ".local", "share", "goose", "sessions")}
	}
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, dir := range gooseSessionDirs() {
		info, err := os.Lstat(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "goose sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-goose-artifact", 1, "symlinked or non-regular goose sessions directory refused")
			continue
		}
		dbSessions, dbSeen := scanDatabase(dir, opts, diag)
		for _, sess := range dbSessions {
			if len(out) >= maxSessions {
				reportLimit("additional goose sessions skipped")
				return out, nil
			}
			key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(&sess, opts.SinceMillis) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, sess)
		}
		for _, fp := range listLegacyFiles(dir, diag) {
			if len(out) >= maxSessions {
				reportLimit("additional goose sessions skipped")
				break
			}
			base := legacyBaseName(fp)
			key := strings.ToLower(base)
			if dbSeen[key] || seen[key] {
				continue
			}
			sess := parseLegacyFile(fp, base, opts.Attribution, diag)
			if sess == nil {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[key] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func isCompressedName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func stripCompression(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".zstd", ".zst"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

func isLegacyName(name string) bool {
	stripped := stripCompression(name)
	return strings.HasSuffix(strings.ToLower(stripped), ".jsonl")
}

func legacyBaseName(name string) string {
	stripped := stripCompression(filepath.Base(name))
	if i := len(stripped) - len(".jsonl"); i > 0 && strings.EqualFold(stripped[i:], ".jsonl") {
		return stripped[:i]
	}
	return stripped
}

func listLegacyFiles(dir string, diag *sources.Diagnostics) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "goose sessions directory could not be read")
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "goose session artifact could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if isLegacyName(name) {
				diag.AddCount("unsafe-goose-artifact", 1, "symlinked goose session artifact refused")
			}
			continue
		}
		if info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() {
			if isLegacyName(name) {
				diag.AddCount("unsafe-goose-artifact", 1, "non-regular goose session artifact refused")
			}
			continue
		}
		if !isLegacyName(name) {
			continue
		}
		if len(out) >= maxLegacyFiles {
			diag.AddCount("parse-limit-reached", 1, "additional goose legacy session files skipped")
			return out
		}
		if !isCompressedName(name) && info.Size() > maxLegacyFileBytes {
			diag.AddCount("parse-limit-reached", 1, "goose legacy session file exceeds size limit")
			continue
		}
		out = append(out, full)
	}
	return out
}

// ── SQLite sessions.db ──────────────────────────────────────────────

func scanDatabase(dir string, opts sources.ScanOpts, diag *sources.Diagnostics) ([]contract.Session, map[string]bool) {
	seen := map[string]bool{}
	dbPath := filepath.Join(dir, "sessions.db")
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "goose sessions database could not be inspected")
		}
		return nil, seen
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-goose-artifact", 1, "symlinked or non-regular goose sessions database refused")
		return nil, seen
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("sqlite-open-failed", 1, "goose sessions.db could not be opened")
		return nil, seen
	}
	defer cleanup()

	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 {
		diag.AddCount("sqlite-query-failed", 1, "goose sessions table unavailable")
		return nil, seen
	}
	messageCols, err := tableColumns(db, "messages")
	if err != nil || len(messageCols) == 0 {
		messageCols = nil
		diag.AddCount("sqlite-query-failed", 1, "goose messages table unavailable")
	}
	ledgerCols, err := tableColumns(db, "usage_ledger")
	if err != nil || len(ledgerCols) == 0 {
		ledgerCols = nil
	}

	rows, err := db.Query(buildSessionsQuery(sessionCols))
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose sessions query failed")
		return nil, seen
	}
	defer rows.Close()

	fileTS := ""
	if ms := sources.FileMTimeMS(dbPath); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	var out []contract.Session
	sessionLimitHit := false
	for rows.Next() {
		if len(out) >= maxSessions {
			sessionLimitHit = true
			break
		}
		var id string
		var createdRaw, updatedRaw any
		var provider, modelCfg, parentID, sessionType sql.NullString
		var inputTokens, outputTokens, cacheRead, cacheWrite int64
		if err := rows.Scan(
			&id, &createdRaw, &updatedRaw,
			&provider, &modelCfg, &parentID, &sessionType,
			&inputTokens, &outputTokens, &cacheRead, &cacheWrite,
		); err != nil || strings.TrimSpace(id) == "" {
			diag.AddCount("malformed-session-row", 1, "goose session rows skipped")
			continue
		}
		id = strings.TrimSpace(id)
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		createdTS := sqlTime(createdRaw)
		updatedTS := sqlTime(updatedRaw)
		fallbackTS := firstNonEmpty(updatedTS, createdTS, fileTS)
		if fallbackTS == "" {
			fallbackTS = time.Now().UTC().Format(time.RFC3339)
		}
		sessionID := sources.SessionID(slug, id)
		providerName := strings.TrimSpace(provider.String)
		modelSlug := modelNameFromConfig(modelCfg.String)
		isSubAgent := strings.EqualFold(strings.TrimSpace(sessionType.String), "sub_agent")
		isChild := strings.TrimSpace(parentID.String) != "" || isSubAgent
		isRoot := !isChild
		subAgentID := ""
		if isChild {
			subAgentID = id
		}
		b := newGooseBuilder(sessionID, id, dbPath, "messages", diag, isRoot, providerName, modelSlug, fallbackTS)
		b.subAgentID = subAgentID
		if len(messageCols) > 0 {
			loadSQLiteMessages(db, messageCols, id, fallbackTS, b)
		}
		ledgerTurns, ledgerMinTS, ledgerMaxTS := loadLedgerTurns(db, ledgerCols, id, providerName, modelSlug, fallbackTS, diag)
		actions := b.finalizeActions()
		prompts := b.promptSecrets()

		startedTS := firstNonEmpty(createdTS, b.firstTS, updatedTS, fileTS)
		endedTS := firstNonEmpty(updatedTS, b.lastTS, createdTS, fileTS, startedTS)
		if startedTS == "" {
			startedTS = endedTS
		}
		if endedTS == "" {
			endedTS = startedTS
		}
		if b.lastTS != "" && endedTS != "" {
			if tmLast, err1 := time.Parse(time.RFC3339Nano, b.lastTS); err1 == nil {
				if tmEnd, err2 := time.Parse(time.RFC3339Nano, endedTS); err2 == nil && tmLast.After(tmEnd) {
					endedTS = b.lastTS
				}
			}
		}
		if ledgerMaxTS != "" {
			if tmLedger, err1 := time.Parse(time.RFC3339Nano, ledgerMaxTS); err1 == nil {
				if tmEnd, err2 := time.Parse(time.RFC3339Nano, endedTS); err2 == nil && tmLedger.After(tmEnd) {
					endedTS = ledgerMaxTS
				}
			}
		}
		if ledgerMinTS != "" {
			if tmLedger, err1 := time.Parse(time.RFC3339Nano, ledgerMinTS); err1 == nil {
				if tmStart, err2 := time.Parse(time.RFC3339Nano, startedTS); err2 == nil && tmLedger.Before(tmStart) {
					startedTS = ledgerMinTS
				}
			}
		}
		if endedTS != "" && startedTS != "" {
			tmStart, err1 := time.Parse(time.RFC3339Nano, startedTS)
			tmEnd, err2 := time.Parse(time.RFC3339Nano, endedTS)
			if err1 == nil && err2 == nil && tmEnd.Before(tmStart) {
				endedTS = startedTS
			}
		}
		if startedTS == "" {
			continue
		}

		turns := ledgerTurns
		if len(turns) == 0 {
			turns = b.usageTurns()
		}
		var aggregateTokens gooseUsage
		hasAggregateTokens := false
		if len(turns) == 0 {
			aggregateTokens = gooseUsage{
				input: inputTokens, output: outputTokens,
				cacheRead: cacheRead, cacheWrite: cacheWrite,
			}
			hasAggregateTokens = aggregateTokens.any()
			toolCount := b.toolCalls
			turn := contract.Turn{
				TurnID:        "session_rollup",
				TS:            endedTS,
				ModelProvider: redact.Cap(redact.Text(providerName), 200),
				ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
				ToolCallCount: &toolCount,
			}
			applyUsageToTurn(&turn, aggregateTokens)
			turns = []contract.Turn{turn}
		}
		if !b.sawMessage && !hasAggregateTokens && len(actions) == 0 && len(prompts) == 0 && len(ledgerTurns) == 0 {
			continue
		}

		sess := contract.Session{
			SessionID:         sessionID,
			ExternalSessionID: redact.Cap(id, 200),
			Attribution:       opts.Attribution,
			StartedAt:         startedTS,
			EndedAt:           endedTS,
			Turns:             turns,
			Actions:           actions,
			PromptSecrets:     prompts,
		}
		if parent := strings.TrimSpace(parentID.String); parent != "" {
			sess.ParentSessionID = sources.SessionID(slug, parent)
		}
		if isChild {
			sess.SubAgentID = redact.Cap(id, 200)
		}
		out = append(out, sess)
		seen[key] = true
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose sessions scan ended early")
	}
	if sessionLimitHit {
		diag.AddCount("parse-limit-reached", 1, "additional goose sessions skipped")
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
		 FROM sessions ORDER BY %s DESC LIMIT %d`,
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
		maxSessions+1,
	)
}

func loadSQLiteMessages(db *sql.DB, cols map[string]bool, externalSessionID, fallbackTS string, b *gooseBuilder) {
	if len(cols) == 0 {
		return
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
		return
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
	msgIDExpr := "''"
	if cols["message_id"] {
		msgIDExpr = "COALESCE(message_id,'')"
	}
	orderCol := pick("created_timestamp", "timestamp", "id")
	tieCol := "id"
	if orderCol == "" {
		orderCol = "rowid"
	}
	if !cols["id"] {
		tieCol = "rowid"
	}
	query := fmt.Sprintf(
		`SELECT %s, COALESCE(%s,''), %s, %s, %s FROM messages
		 WHERE session_id = ? ORDER BY %s ASC, %s ASC LIMIT %d`,
		roleExpr, contentCol, tsExpr, metaExpr, msgIDExpr, orderCol, tieCol, maxMessagesPerSession+1,
	)
	rows, err := db.Query(query, externalSessionID)
	if err != nil {
		b.diag.AddCount("sqlite-query-failed", 1, "goose messages query failed")
		return
	}
	defer rows.Close()
	msgIndex := 0
	for rows.Next() {
		if msgIndex >= maxMessagesPerSession {
			b.diag.AddCount("parse-limit-reached", 1, "additional goose messages skipped")
			break
		}
		var role, content, meta, msgID string
		var tsRaw any
		if err := rows.Scan(&role, &content, &tsRaw, &meta, &msgID); err != nil {
			b.diag.AddCount("malformed-message-json", 1, "goose message rows skipped")
			continue
		}
		blocks, ok := parseSQLiteContent(content)
		if !ok {
			b.diag.AddCount("malformed-message-json", 1, "goose message content skipped")
			continue
		}
		metadata, ok := parseMetadataJSON(meta)
		if !ok {
			b.diag.AddCount("malformed-metadata-json", 1, "goose message metadata skipped")
			metadata = map[string]any{}
		}
		ts := sqlTime(tsRaw)
		if ts == "" {
			ts = fallbackTS
		}
		b.processMessage(role, ts, metadata, blocks, msgID, msgIndex, nil)
		msgIndex++
	}
	if err := rows.Err(); err != nil {
		b.diag.AddCount("sqlite-query-failed", 1, "goose messages scan ended early")
	}
}

func loadLedgerTurns(
	db *sql.DB,
	cols map[string]bool,
	externalSessionID, sessionProvider, sessionModel, fallbackTS string,
	diag *sources.Diagnostics,
) ([]contract.Turn, string, string) {
	if len(cols) == 0 {
		return nil, "", ""
	}
	colExpr := func(name, fallback string) string {
		if cols[strings.ToLower(name)] {
			return name
		}
		return fallback
	}
	idExpr := "''"
	if cols["id"] {
		idExpr = "COALESCE(CAST(id AS TEXT), '')"
	}
	tsExpr := "NULL"
	if cols["created_timestamp"] {
		tsExpr = "created_timestamp"
	} else if cols["timestamp"] {
		tsExpr = "timestamp"
	}
	modelExpr := "''"
	if cols["model"] {
		modelExpr = "COALESCE(model,'')"
	}
	orderCol := "rowid"
	if cols["created_timestamp"] {
		orderCol = "created_timestamp"
	} else if cols["id"] {
		orderCol = "id"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s FROM usage_ledger
		 WHERE session_id = ? ORDER BY %s ASC, rowid ASC LIMIT %d`,
		idExpr, tsExpr, modelExpr,
		colExpr("input_tokens", "0"),
		colExpr("output_tokens", "0"),
		colExpr("cache_read_tokens", "0"),
		colExpr("cache_write_tokens", "0"),
		orderCol, maxTurns+1,
	)
	rows, err := db.Query(query, externalSessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose usage ledger query failed")
		return nil, "", ""
	}
	defer rows.Close()
	var turns []contract.Turn
	minTS, maxTS := "", ""
	limitHit := false
	for rows.Next() {
		if len(turns) >= maxTurns {
			limitHit = true
			break
		}
		var id, model string
		var tsRaw any
		var input, output, cacheRead, cacheWrite int64
		if err := rows.Scan(&id, &tsRaw, &model, &input, &output, &cacheRead, &cacheWrite); err != nil {
			diag.AddCount("malformed-usage-row", 1, "goose usage ledger rows skipped")
			continue
		}
		ts := sqlTime(tsRaw)
		if ts == "" {
			ts = fallbackTS
		}
		if ts != "" {
			if minTS == "" || ts < minTS {
				minTS = ts
			}
			if maxTS == "" || ts > maxTS {
				maxTS = ts
			}
		}
		id = strings.TrimSpace(id)
		modelName := firstNonEmpty(strings.TrimSpace(model), sessionModel)
		if strings.TrimSpace(model) != "" {
			sessionModel = strings.TrimSpace(model)
		}
		turnID := "usage:" + strconv.Itoa(len(turns))
		if id != "" {
			turnID = "usage:" + id
		}
		turn := contract.Turn{
			TurnID:        redact.Cap(turnID, 200),
			TS:            ts,
			ModelProvider: redact.Cap(redact.Text(sessionProvider), 200),
			ModelSlug:     redact.Cap(redact.Text(modelName), 200),
		}
		applyUsageToTurn(&turn, gooseUsage{input: input, output: output, cacheRead: cacheRead, cacheWrite: cacheWrite})
		turns = append(turns, turn)
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "goose usage ledger scan ended early")
	}
	if limitHit {
		diag.AddCount("parse-limit-reached", 1, "additional goose usage turns skipped")
	}
	return turns, minTS, maxTS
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

// ── message/session builder ─────────────────────────────────────────

type gooseUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

func (u gooseUsage) any() bool {
	return u.input != 0 || u.output != 0 || u.cacheRead != 0 || u.cacheWrite != 0
}

type gooseCall struct {
	id       string
	rawName  string
	kind     string
	class    string
	callTSMS int64
}

type gooseBuilder struct {
	sessionID    string
	externalID   string
	sourcePath   string
	actionSource string
	diag         *sources.Diagnostics
	root         bool
	scanner      *sources.PromptScanner
	fallbackTS   string
	fallbackProv string
	fallbackMod  string
	subAgentID   string

	actions             []contract.ActionEvent
	calls               map[string]*gooseCall
	seenCalls           map[string]bool
	seenResults         map[string]bool
	toolCalls           int
	turns               []contract.Turn
	firstTS             string
	lastTS              string
	sawMessage          bool
	actionLimitReported bool
	turnLimitReported   bool
}

func newGooseBuilder(sessionID, externalID, sourcePath, actionSource string, diag *sources.Diagnostics, root bool, provider, model, fallbackTS string) *gooseBuilder {
	return &gooseBuilder{
		sessionID: sessionID, externalID: externalID, sourcePath: sourcePath,
		actionSource: actionSource, diag: diag, root: root,
		scanner: sources.NewPromptScanner(), fallbackTS: fallbackTS,
		fallbackProv: provider, fallbackMod: model,
		calls: map[string]*gooseCall{}, seenCalls: map[string]bool{}, seenResults: map[string]bool{},
	}
}

func (b *gooseBuilder) observeTS(ts string) {
	if strings.TrimSpace(ts) == "" {
		return
	}
	if b.firstTS == "" {
		b.firstTS = ts
	}
	b.lastTS = ts
}

func (b *gooseBuilder) processMessage(role, ts string, metadata map[string]any, blocks []map[string]any, messageID string, msgIndex int, legacyUsage map[string]any) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "user" && role != "assistant" {
		return
	}
	if strings.TrimSpace(ts) == "" {
		ts = b.fallbackTS
	}
	b.observeTS(ts)
	b.sawMessage = true
	humanUser := b.root && role == "user" && humanVisibleMessage(metadata)
	messageToolCalls := 0
	for blockIdx, block := range blocks {
		if block == nil {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
		switch typ {
		case "text":
			if humanUser && blockAudienceAllowsUser(block) {
				if text := sources.Str(block, "text"); strings.TrimSpace(text) != "" {
					b.scanner.ScanText(text)
				}
			}
		case "toolrequest", "toolcall", "tool_call":
			if b.handleToolRequest(block, ts, msgIndex, blockIdx) {
				messageToolCalls++
			}
		case "toolresponse", "toolresult", "tool_result":
			b.handleToolResponse(block, ts)
		case "toolconfirmationrequest", "actionrequired", "thinking", "redactedthinking", "reasoning",
			"image", "document", "systemnotification", "error", "conversationcompacted":
			// Never prompt-scanned or emitted.
		}
	}
	if role != "assistant" {
		return
	}
	usageObj := mapValue(metadata["usage"])
	if usageObj == nil {
		usageObj = legacyUsage
	}
	if usageObj == nil {
		return
	}
	usage, ok := parseUsageObject(usageObj)
	if !ok {
		return
	}
	if len(b.turns) >= maxTurns {
		if !b.turnLimitReported {
			b.turnLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional goose usage turns skipped")
		}
		return
	}
	provider, model := modelFromMetadata(metadata, b.fallbackProv, b.fallbackMod)
	turnID := strings.TrimSpace(messageID)
	if turnID == "" {
		turnID = "msg:" + strconv.Itoa(msgIndex)
	}
	tc := messageToolCalls
	turn := contract.Turn{
		TurnID:        redact.Cap(turnID, 200),
		TS:            ts,
		ModelProvider: redact.Cap(redact.Text(provider), 200),
		ModelSlug:     redact.Cap(redact.Text(model), 200),
		ToolCallCount: &tc,
	}
	applyUsageToTurn(&turn, usage)
	b.turns = append(b.turns, turn)
}

func humanVisibleMessage(metadata map[string]any) bool {
	if metadata == nil {
		return true
	}
	if v, ok := boolValue(metadata, "userVisible"); ok && !v {
		return false
	}
	if v, ok := boolValue(metadata, "agentVisible"); ok && !v {
		return false
	}
	if boolTruthy(metadata["turnContext"]) || boolTruthy(metadata["compactionSummary"]) {
		return false
	}
	return true
}

func blockAudienceAllowsUser(block map[string]any) bool {
	annotations := mapValue(block["annotations"])
	if annotations == nil {
		return true
	}
	rawAudience, exists := annotations["audience"]
	if !exists || rawAudience == nil {
		return true
	}
	arr, ok := rawAudience.([]any)
	if !ok {
		return true
	}
	for _, raw := range arr {
		switch role := raw.(type) {
		case string:
			if strings.EqualFold(strings.TrimSpace(role), "user") {
				return true
			}
		case map[string]any:
			if strings.EqualFold(firstNonEmpty(sources.Str(role, "role"), sources.Str(role, "name"), sources.Str(role, "type")), "user") {
				return true
			}
		}
	}
	return false
}

func (b *gooseBuilder) handleToolRequest(block map[string]any, ts string, msgIndex, blockIdx int) bool {
	callID := strings.TrimSpace(sources.Str(block, "id"))
	name, args := extractGooseToolRequest(block)
	if name == "" {
		b.diag.AddCount("malformed-tool-call", 1, "goose tool request without name skipped")
		return false
	}
	if callID == "" {
		callID = "goose:call:" + b.externalID + ":" + strconv.Itoa(msgIndex) + ":" + strconv.Itoa(blockIdx)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	normName := normalizeGooseToolName(name)
	rawInput := gooseToolInput(name, args)
	kindName, class, safeInput, signals := sources.Classify(normName, rawInput)
	if len(b.actions) >= maxActions {
		if !b.actionLimitReported {
			b.actionLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional goose actions skipped")
		}
		return false
	}
	callTS := ts
	callAction := contract.ActionEvent{
		EventID:     "pending",
		SessionID:   b.sessionID,
		TS:          callTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kindName,
		ToolClass:   class,
		Input:       safeInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kindName),
		ToolCallID:  redact.Cap(callID, 200),
		SubAgentID:  redact.Cap(b.subAgentID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if kindName == "fetch" {
		callAction.TargetHost = sources.TargetHost(safeInput)
	}
	if kindName == "read" || kindName == "edit" || kindName == "write" {
		callAction.TargetPath = sources.TargetPath(safeInput)
	}
	b.actions = append(b.actions, callAction)
	b.seenCalls[key] = true
	b.calls[key] = &gooseCall{
		id: callID, rawName: name, kind: kindName, class: class,
		callTSMS: parseTSMS(callTS),
	}
	b.toolCalls++
	return true
}

func (b *gooseBuilder) handleToolResponse(block map[string]any, ts string) {
	callID := strings.TrimSpace(sources.Str(block, "id"))
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	call := b.calls[key]
	if call == nil {
		return
	}
	resultRaw, exists := block["toolResult"]
	if !exists || resultRaw == nil {
		resultRaw = block["tool_result"]
	}
	if resultRaw == nil {
		if strings.EqualFold(sources.Str(block, "type"), "toolResult") ||
			strings.EqualFold(sources.Str(block, "type"), "tool_result") {
			resultRaw = block
		}
	}
	outcome := inspectGooseToolResult(resultRaw)
	if len(b.actions) >= maxActions {
		if !b.actionLimitReported {
			b.actionLimitReported = true
			b.diag.AddCount("parse-limit-reached", 1, "additional goose actions skipped")
		}
		return
	}
	resultTS := ts
	if resultTS == "" {
		resultTS = b.fallbackTS
	}
	resultMS := parseTSMS(resultTS)
	exitCode := computeGooseExit(call.kind, outcome)
	var duration *int64
	if outcome.explicitDuration != nil && *outcome.explicitDuration >= 0 && *outcome.explicitDuration <= maxDurationMS {
		v := *outcome.explicitDuration
		duration = &v
	} else if call.callTSMS > 0 && resultMS > call.callTSMS {
		delta := resultMS - call.callTSMS
		if delta > 0 && delta <= maxDurationMS {
			duration = &delta
		}
	}
	resultType := "tool.result"
	if call.kind == "bash" {
		resultType = "command.result"
	}
	resultAction := contract.ActionEvent{
		EventID:    "pending",
		SessionID:  b.sessionID,
		TS:         resultTS,
		ToolName:   redact.Cap(call.rawName, 200),
		Kind:       call.kind,
		ToolClass:  call.class,
		EventType:  resultType,
		ToolCallID: redact.Cap(call.id, 200),
		SubAgentID: redact.Cap(b.subAgentID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if exitCode != nil {
		v := *exitCode
		resultAction.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		resultAction.DurationMS = &v
	}
	b.actions = append(b.actions, resultAction)
	b.seenResults[key] = true
}

func (b *gooseBuilder) finalizeActions() []contract.ActionEvent {
	if len(b.actions) > maxActions {
		b.actions = b.actions[:maxActions]
	}
	actions := make([]contract.ActionEvent, 0, len(b.actions))
	for i, a := range b.actions {
		a.SessionID = b.sessionID
		a.Seq = i
		a.EventID = sources.EventID(b.sessionID, b.actionSource, i)
		if strings.TrimSpace(a.TS) == "" {
			a.TS = b.fallbackTS
		}
		actions = append(actions, a)
	}
	return actions
}

func (b *gooseBuilder) usageTurns() []contract.Turn {
	if len(b.turns) == 0 {
		return nil
	}
	out := make([]contract.Turn, len(b.turns))
	copy(out, b.turns)
	return out
}

func (b *gooseBuilder) promptSecrets() []contract.PromptSecretHit {
	if !b.root {
		return nil
	}
	return b.scanner.Hits()
}

func extractGooseToolRequest(block map[string]any) (string, any) {
	tc := mapValue(block["toolCall"])
	if tc == nil {
		tc = mapValue(block["tool_call"])
	}
	if tc != nil {
		if status := strings.ToLower(strings.TrimSpace(sources.Str(tc, "status"))); status == "error" {
			return "", nil
		}
		if value := mapValue(tc["value"]); value != nil {
			if name := sources.Str(value, "name"); name != "" {
				return name, value["arguments"]
			}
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

func normalizeGooseToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if strings.HasPrefix(lower, "mcp__") {
		return trimmed
	}
	if strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp.") {
		rest := strings.TrimLeft(lower[4:], "_.")
		if rest == "" {
			return "mcp"
		}
		return "mcp__" + rest
	}
	prefix, tool, hasSep := strings.Cut(lower, "__")
	if !hasSep {
		tool = prefix
		prefix = ""
	}
	switch prefix {
	case "developer":
		switch tool {
		case "shell", "bash", "run_shell_command", "terminal":
			return "bash"
		case "write", "write_file", "create_file":
			return "write"
		case "edit", "str_replace", "edit_file", "multi_replace", "replace":
			return "edit"
		case "apply_patch", "patch":
			return "apply_patch"
		case "read", "read_file", "read_image", "view":
			return "read"
		case "tree", "list_files", "list_directory", "glob", "find_files":
			return "glob"
		case "grep", "search", "search_files":
			return "grep"
		}
	case "web":
		switch {
		case strings.Contains(tool, "search"):
			return "web_fetch"
		case strings.Contains(tool, "fetch"), strings.Contains(tool, "read"), strings.Contains(tool, "browse"), strings.Contains(tool, "http"):
			return "FetchURL"
		}
	case "":
		switch tool {
		case "shell", "bash", "terminal", "execute":
			return "bash"
		case "write", "write_file", "create_file":
			return "write"
		case "edit", "edit_file", "replace", "apply_patch", "patch":
			return "edit"
		case "read", "read_file", "view":
			return "read"
		case "grep", "search":
			return "grep"
		case "glob", "tree", "list_files":
			return "glob"
		case "web_fetch", "fetch", "fetch_url":
			return "FetchURL"
		case "web_search":
			return "web_fetch"
		}
	}
	if hasSep && prefix != "" {
		return "mcp__" + prefix + "__" + tool
	}
	return trimmed
}

var gooseSafeInputKeys = []string{
	"command", "cmd", "commandLine", "command_line", "script", "argv",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"notebook_path", "notebookPath", "target_file", "targetFile", "directory",
	"dir_path", "url", "uri", "query", "queries", "pattern", "regex", "glob",
	"include", "includePattern", "filePattern", "search_term", "description",
	"subagent_type", "subagentType", "agent_type", "agentType", "agent_name",
	"agentName", "task_name", "question", "skill", "name", "id", "title",
	"mode", "cwd", "workdir", "operation", "offset", "limit", "server",
	"tool", "tool_name", "resource", "resource_uri", "target", "session_id",
	"shell_id", "task_id", "taskId", "artifact_id",
}

var gooseMCPInputKeys = []string{
	"query", "queries", "file_path", "filePath", "absolute_path", "absolutePath",
	"path", "paths", "url", "uri", "pattern", "regex", "glob", "description",
	"name", "id", "target", "task_name", "session_id", "shell_id", "task_id",
	"taskId", "command", "cmd", "cwd", "workdir", "directory", "mode", "title",
	"server", "tool", "tool_name", "resource", "resource_uri", "operation",
	"skill", "question", "owner", "repo", "repository", "issue", "issue_number",
	"number", "branch", "base", "head", "ref", "state", "label", "labels",
	"milestone", "assignee", "filter", "limit", "offset",
}

func gooseToolInput(rawName string, rawArgs any) string {
	lower := strings.ToLower(strings.TrimSpace(rawName))
	prefix, tool, hasSep := strings.Cut(lower, "__")
	if !hasSep {
		tool = prefix
		prefix = ""
	}
	args, rawString := gooseArgsMap(rawArgs)
	if strings.Contains(tool, "apply_patch") || strings.Contains(tool, "patch") || strings.Contains(lower, "apply_patch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchText", "patch_text", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := patchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return patchHeaderPath(rawString)
	}
	isMCP := strings.HasPrefix(lower, "mcp__") || lower == "mcp" ||
		(hasSep && prefix != "" && prefix != "developer" && prefix != "web")
	if args == nil {
		if (prefix == "developer" && tool == "shell") || lower == "shell" || lower == "bash" {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if prefix == "developer" || prefix == "" {
		switch tool {
		case "shell", "bash", "run_shell_command", "terminal":
			if val, ok := args["command"]; ok {
				if s := commandValue(val); s != "" {
					return s
				}
			}
			return get("cmd", "commandLine", "command_line", "script")
		case "write", "write_file", "create_file", "edit", "edit_file", "str_replace", "replace", "tree", "list_files", "read", "read_file", "read_image", "view":
			return get("path", "file_path", "filePath", "absolute_path", "absolutePath", "notebook_path", "notebookPath", "target_file", "targetFile")
		case "grep", "search", "search_files":
			return get("pattern", "query", "regex", "path", "directory")
		case "glob", "find_files", "list_directory":
			return get("pattern", "glob", "path", "directory")
		case "apply_patch", "patch":
			// handled above
		}
	}
	if prefix == "web" {
		switch {
		case strings.Contains(tool, "search"):
			return get("query", "queries", "url", "uri")
		default:
			return get("url", "uri", "query")
		}
	}
	if isMCP {
		for _, key := range gooseMCPInputKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	for _, key := range gooseSafeInputKeys {
		if s := scalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func gooseArgsMap(v any) (map[string]any, string) {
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

func commandValue(v any) string {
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
				if s := firstNonEmpty(scalarString(item["value"]), scalarString(item["text"])); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.TrimSpace(strings.Join(parts, " "))
	}
	return scalarString(v)
}

func patchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ── tool result outcome parsing ─────────────────────────────────────

type gooseOutcome struct {
	hasError         bool
	denied           bool
	cancelled        bool
	timedOut         bool
	background       bool
	explicitExit     *int
	explicitDuration *int64
	text             string
}

func inspectGooseToolResult(raw any) gooseOutcome {
	var out gooseOutcome
	statusError := false
	errorText := ""
	value := raw
	if wrapper := mapValue(raw); wrapper != nil {
		status := strings.ToLower(strings.TrimSpace(sources.Str(wrapper, "status")))
		if status == "error" {
			statusError = true
			errorText = firstNonEmpty(sources.Str(wrapper, "error"), sources.Str(wrapper, "message"))
			if errorText == "" && wrapper["error"] != nil {
				collectOutputTextValue(wrapper["error"], &errorText, 0)
			}
			value = nil
		} else if val, exists := wrapper["value"]; exists {
			value = val
		} else if status == "success" {
			value = nil
		}
	}
	if statusError {
		out.hasError = true
		collectOutputText(errorText, &out.text, 0)
	}
	switch v := value.(type) {
	case map[string]any:
		if boolTruthy(v["isError"]) {
			out.hasError = true
		}
		if boolTruthy(v["is_background"]) || boolTruthy(v["isBackground"]) || boolTruthy(v["background"]) {
			out.background = true
		}
		if boolTruthy(v["timedOut"]) || boolTruthy(v["timed_out"]) {
			out.timedOut = true
		}
		if boolTruthy(v["cancelled"]) || boolTruthy(v["canceled"]) || boolTruthy(v["aborted"]) || boolTruthy(v["interrupted"]) {
			out.cancelled = true
		}
		if structured := structuredContentMap(v["structuredContent"]); structured != nil {
			if code, ok := gooseExitFromMap(structured); ok {
				cv := code
				out.explicitExit = &cv
			}
			if boolTruthy(structured["timed_out"]) || boolTruthy(structured["timedOut"]) {
				out.timedOut = true
			}
			if boolTruthy(structured["is_background"]) || boolTruthy(structured["isBackground"]) || boolTruthy(structured["background"]) {
				out.background = true
			}
			if d, ok := gooseDurationFromMap(structured); ok {
				dv := d
				out.explicitDuration = &dv
			}
			for _, key := range []string{"stdout", "stderr", "output_collection_error"} {
				if s, ok := structured[key].(string); ok && s != "" {
					collectOutputText(s, &out.text, 0)
				}
			}
		}
		if out.explicitExit == nil {
			if code, ok := gooseExitFromMap(v); ok {
				cv := code
				out.explicitExit = &cv
			}
		}
		if out.explicitDuration == nil {
			if d, ok := gooseDurationFromMap(v); ok {
				dv := d
				out.explicitDuration = &dv
			}
		}
		for _, key := range []string{"content", "output", "stdout", "stderr", "text", "message", "error", "errorMessage", "result"} {
			if inner, exists := v[key]; exists && inner != nil {
				collectOutputTextValue(inner, &out.text, 0)
			}
		}
	case []any:
		collectOutputTextValue(v, &out.text, 0)
	case string:
		collectOutputText(v, &out.text, 0)
	}
	if len(out.text) > 0 {
		lower := strings.ToLower(out.text)
		if strings.Contains(lower, "the user has declined to run this tool") ||
			strings.Contains(lower, "permission denied") || strings.Contains(lower, "denied by user") {
			out.denied = true
		}
	}
	return out
}

func structuredContentMap(v any) map[string]any {
	if m := mapValue(v); m != nil {
		return m
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(trimmed), &m) == nil {
				return m
			}
		}
	}
	return nil
}

func gooseExitFromMap(m map[string]any) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, key := range []string{"exit_code", "exitCode", "exit", "returncode", "returnCode"} {
		if v, exists := m[key]; exists && v != nil {
			if n, ok := signedInt(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				return int(n), true
			}
		}
	}
	return 0, false
}

func gooseDurationFromMap(m map[string]any) (int64, bool) {
	if m == nil {
		return 0, false
	}
	for _, key := range []string{"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "duration"} {
		if v, exists := m[key]; exists && v != nil {
			if n, ok := signedInt(v); ok && n >= 0 && n <= maxDurationMS {
				return n, true
			}
		}
	}
	return 0, false
}

func collectOutputText(text string, dst *string, depth int) {
	if text == "" || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	if len(*dst) > 0 {
		*dst += "\n"
	}
	remaining := maxResultText - len(*dst)
	if len(text) > remaining {
		text = text[:remaining]
	}
	*dst += text
}

func collectOutputTextValue(v any, dst *string, depth int) {
	if v == nil || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	switch t := v.(type) {
	case string:
		collectOutputText(t, dst, depth+1)
	case json.Number:
		collectOutputText(t.String(), dst, depth+1)
	case []any:
		for _, item := range t {
			collectOutputTextValue(item, dst, depth+1)
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(t, "type")))
		if typ == "image" || typ == "audio" || typ == "document" || typ == "resource" || typ == "resource_link" || typ == "blob" {
			return
		}
		for _, key := range []string{"text", "value", "content", "output", "stdout", "stderr", "message", "error", "errorMessage", "error_message", "result", "response", "code", "body"} {
			if inner, exists := t[key]; exists && inner != nil {
				if key == "content" && typ == "image" {
					continue
				}
				collectOutputTextValue(inner, dst, depth+1)
			}
		}
	}
}

func computeGooseExit(kind string, out gooseOutcome) *int {
	if out.explicitExit != nil {
		v := *out.explicitExit
		return &v
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.background || out.cancelled {
		return nil
	}
	if code, ok := lastExitCode(out.text); ok {
		v := code
		return &v
	}
	if noExitAcknowledgement(strings.ToLower(out.text)) {
		return nil
	}
	if out.hasError {
		v := 1
		return &v
	}
	if kind == "bash" {
		v := 0
		return &v
	}
	return nil
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "process terminated by signal",
		"command was interrupted", "interrupted", "canceled", "cancelled",
		"killed", "aborted", "context canceled", "deadline exceeded",
		"exit code: <undefined", "exit code is undefined", "exit status is unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func lastExitCode(text string) (int, bool) {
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

// ── legacy per-session JSONL store ──────────────────────────────────

type legacyMetadata struct {
	id          string
	provider    string
	model       string
	parentID    string
	sessionType string
	createdTS   string
	updatedTS   string
	usage       gooseUsage
	hasUsage    bool
}

func parseLegacyFile(fp, fallbackID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "goose legacy session file could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-goose-artifact", 1, "symlinked or non-regular goose legacy session refused")
		return nil
	}
	fileMS := info.ModTime().UnixMilli()
	fileTS := ""
	if fileMS > 0 {
		fileTS = time.UnixMilli(fileMS).UTC().Format(time.RFC3339)
	}
	if fileTS == "" {
		fileTS = time.Now().UTC().Format(time.RFC3339)
	}
	meta := legacyMetadata{id: fallbackID}
	b := newGooseBuilder(sources.SessionID(slug, fallbackID), fallbackID, fp, "tools", diag, true, "", "", fileTS)
	sawMetadata := false
	msgIndex := 0
	lineIndex := 0
	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		lineIndex++
		if m == nil {
			return true
		}
		role := strings.ToLower(strings.TrimSpace(sources.Str(m, "role")))
		if !sawMetadata && role == "" {
			sawMetadata = true
			meta = parseLegacyMetadata(m, fallbackID)
			meta.id = fallbackID
			b.externalID = fallbackID
			b.sessionID = sources.SessionID(slug, fallbackID)
			b.fallbackProv = meta.provider
			b.fallbackMod = meta.model
			if strings.EqualFold(strings.TrimSpace(meta.sessionType), "sub_agent") || strings.TrimSpace(meta.parentID) != "" {
				b.root = false
				b.subAgentID = fallbackID
			}
			return true
		}
		blocks, ok := parseLegacyContentValue(m["content"])
		if !ok {
			diag.AddCount("malformed-message-json", 1, "goose legacy message content skipped")
			return true
		}
		metadata, ok := parseLegacyMetadataObject(m["metadata"])
		if !ok {
			diag.AddCount("malformed-metadata-json", 1, "goose legacy message metadata skipped")
			metadata = map[string]any{}
		}
		ts := sqlTime(m["created"])
		if ts == "" {
			ts = sqlTime(m["created_at"])
		}
		if ts == "" {
			ts = sqlTime(m["timestamp"])
		}
		if ts == "" {
			ts = fileTS
		}
		legacyUsage := mapValue(m["usage"])
		msgID := firstNonEmpty(sources.Str(m, "id"), sources.Str(m, "message_id"))
		b.processMessage(role, ts, metadata, blocks, msgID, msgIndex, legacyUsage)
		msgIndex++
		return true
	})
	if !sawMetadata && msgIndex == 0 {
		return nil
	}
	externalID := strings.TrimSpace(meta.id)
	if externalID == "" {
		externalID = fallbackID
	}
	if externalID == "" {
		return nil
	}
	if b.sessionID != sources.SessionID(slug, externalID) {
		b.sessionID = sources.SessionID(slug, externalID)
		for i := range b.actions {
			b.actions[i].SessionID = b.sessionID
		}
	}
	actions := b.finalizeActions()
	prompts := b.promptSecrets()
	provider := strings.TrimSpace(meta.provider)
	if provider == "" {
		provider = "unknown"
	}
	model := strings.TrimSpace(meta.model)
	turns := b.usageTurns()
	if len(turns) == 0 {
		toolCount := b.toolCalls
		turn := contract.Turn{
			TurnID:        "session_rollup",
			TS:            firstNonEmpty(meta.updatedTS, b.lastTS, b.firstTS, meta.createdTS, fileTS),
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
			ToolCallCount: &toolCount,
		}
		if meta.hasUsage {
			applyUsageToTurn(&turn, meta.usage)
		}
		turns = []contract.Turn{turn}
	}
	if !b.sawMessage && !meta.hasUsage && len(actions) == 0 && len(prompts) == 0 {
		return nil
	}
	startedTS := firstNonEmpty(meta.createdTS, b.firstTS, meta.updatedTS, fileTS)
	endedTS := firstNonEmpty(meta.updatedTS, b.lastTS, b.firstTS, meta.createdTS, fileTS)
	if startedTS == "" {
		startedTS = endedTS
	}
	if endedTS == "" {
		endedTS = startedTS
	}
	if b.lastTS != "" {
		if tmLast, err1 := time.Parse(time.RFC3339Nano, b.lastTS); err1 == nil {
			if tmEnd, err2 := time.Parse(time.RFC3339Nano, endedTS); err2 == nil && tmLast.After(tmEnd) {
				endedTS = b.lastTS
			}
		}
	}
	if tmStart, err1 := time.Parse(time.RFC3339Nano, startedTS); err1 == nil {
		if tmEnd, err2 := time.Parse(time.RFC3339Nano, endedTS); err2 == nil && tmEnd.Before(tmStart) {
			endedTS = startedTS
		}
	}
	if startedTS == "" {
		return nil
	}
	sess := &contract.Session{
		SessionID:         sources.SessionID(slug, externalID),
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts,
	}
	if strings.TrimSpace(meta.parentID) != "" {
		sess.ParentSessionID = sources.SessionID(slug, strings.TrimSpace(meta.parentID))
	}
	if strings.EqualFold(strings.TrimSpace(meta.sessionType), "sub_agent") || strings.TrimSpace(meta.parentID) != "" {
		sess.SubAgentID = redact.Cap(externalID, 200)
	}
	return sess
}

func parseLegacyMetadata(m map[string]any, fallbackID string) legacyMetadata {
	out := legacyMetadata{id: fallbackID}
	if id := sources.Str(m, "id"); id != "" {
		out.id = id
	}
	out.provider = firstNonEmpty(sources.Str(m, "provider_name"), sources.Str(m, "provider"))
	out.model = firstNonEmpty(sources.Str(m, "model"), nestedString(m, "model_config", "model_name"), nestedString(m, "model_config", "model"))
	if rawModelConfig := mapValue(m["model_config"]); rawModelConfig != nil && out.model == "" {
		out.model = firstNonEmpty(sources.Str(rawModelConfig, "model_name"), sources.Str(rawModelConfig, "model"))
	}
	out.parentID = firstNonEmpty(sources.Str(m, "parent_session_id"), sources.Str(m, "parentSessionId"))
	out.sessionType = firstNonEmpty(sources.Str(m, "session_type"), sources.Str(m, "sessionType"))
	out.createdTS = firstNonEmpty(sqlTime(m["created_at"]), sqlTime(m["created"]), sqlTime(m["timestamp"]))
	out.updatedTS = firstNonEmpty(sqlTime(m["updated_at"]), sqlTime(m["updated"]))
	if usageObj := mapValue(m["usage"]); usageObj != nil {
		if usage, ok := parseUsageObject(usageObj); ok {
			out.usage = usage
			out.hasUsage = true
		}
	}
	if !out.hasUsage {
		flat := map[string]any{}
		for _, mapping := range []struct {
			dest string
			keys []string
		}{
			{"input_tokens", []string{"accumulated_input_tokens", "input_tokens", "inputTokens"}},
			{"output_tokens", []string{"accumulated_output_tokens", "output_tokens", "outputTokens"}},
			{"cache_read_tokens", []string{"accumulated_cache_read_tokens", "cache_read_input_tokens", "cache_read_tokens", "cacheReadTokens", "cacheReadInputTokens"}},
			{"cache_write_tokens", []string{"accumulated_cache_write_tokens", "cache_write_input_tokens", "cache_write_tokens", "cacheWriteTokens", "cacheWriteInputTokens"}},
		} {
			for _, key := range mapping.keys {
				if v, exists := m[key]; exists && v != nil {
					flat[mapping.dest] = v
					break
				}
			}
		}
		if len(flat) > 0 {
			if usage, ok := parseUsageObject(flat); ok {
				out.usage = usage
				out.hasUsage = true
			}
		}
	}
	return out
}

func nestedString(m map[string]any, parent, key string) string {
	if pm := mapValue(m[parent]); pm != nil {
		return sources.Str(pm, key)
	}
	return ""
}

func parseLegacyContentValue(v any) ([]map[string]any, bool) {
	switch raw := v.(type) {
	case nil:
		return nil, true
	case []any:
		blocks := make([]map[string]any, 0, len(raw))
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				blocks = append(blocks, m)
			}
		}
		return blocks, true
	case map[string]any:
		return []map[string]any{raw}, true
	case string:
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, true
		}
		if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, `"`) {
			if blocks, ok := parseContentJSON(trimmed); ok {
				return blocks, true
			}
		}
		return []map[string]any{{"type": "text", "text": raw}}, true
	default:
		return nil, false
	}
}

func parseSQLiteContent(raw string) ([]map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	return parseContentJSON(trimmed)
}

func parseContentJSON(raw string) ([]map[string]any, bool) {
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, false
	}
	switch v := parsed.(type) {
	case []any:
		blocks := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				blocks = append(blocks, m)
			}
		}
		return blocks, true
	case string:
		return []map[string]any{{"type": "text", "text": v}}, true
	case map[string]any:
		return []map[string]any{v}, true
	default:
		return nil, false
	}
}

func parseLegacyMetadataObject(v any) (map[string]any, bool) {
	if v == nil {
		return map[string]any{}, true
	}
	switch x := v.(type) {
	case map[string]any:
		return x, true
	case string:
		return parseMetadataJSON(x)
	default:
		return map[string]any{}, false
	}
}

func parseMetadataJSON(raw string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return map[string]any{}, true
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil, false
	}
	m, ok := parsed.(map[string]any)
	if !ok || m == nil {
		return nil, false
	}
	return m, true
}

func parseUsageObject(v any) (gooseUsage, bool) {
	m := mapValue(v)
	if m == nil {
		return gooseUsage{}, false
	}
	read := func(keys ...string) (int64, bool) {
		for _, key := range keys {
			if raw, exists := m[key]; exists && raw != nil {
				if n, ok := signedInt(raw); ok {
					if n < 0 {
						n = 0
					}
					return n, true
				}
			}
		}
		return 0, false
	}
	input, okIn := read("inputTokens", "input_tokens", "input")
	output, okOut := read("outputTokens", "output_tokens", "output")
	cacheRead, okRead := read("cacheReadTokens", "cache_read_tokens", "cache_read_input_tokens", "cacheReadInputTokens")
	cacheWrite, okWrite := read("cacheWriteTokens", "cache_write_tokens", "cache_write_input_tokens", "cacheWriteInputTokens")
	if !okIn && !okOut && !okRead && !okWrite {
		return gooseUsage{}, false
	}
	return gooseUsage{input: input, output: output, cacheRead: cacheRead, cacheWrite: cacheWrite}, true
}

func applyUsageToTurn(turn *contract.Turn, usage gooseUsage) {
	if turn == nil {
		return
	}
	cacheRead := nonNeg(usage.cacheRead)
	cacheWrite := nonNeg(usage.cacheWrite)
	input := nonNeg(usage.input) - cacheRead - cacheWrite
	if input < 0 {
		input = 0
	}
	turn.InputTokens = input
	turn.OutputTokens = nonNeg(usage.output)
	turn.CacheReadTokens = cacheRead
	turn.CacheWriteTokens = cacheWrite
}

func modelFromMetadata(metadata map[string]any, fallbackProvider, fallbackModel string) (string, string) {
	provider := strings.TrimSpace(fallbackProvider)
	model := strings.TrimSpace(fallbackModel)
	if inference := mapValue(metadata["inference"]); inference != nil {
		if p := sources.Str(inference, "provider"); p != "" {
			provider = p
		}
		if m := firstNonEmpty(sources.Str(inference, "resolvedModel"), sources.Str(inference, "requestedModel"),
			sources.Str(inference, "resolved_model"), sources.Str(inference, "requested_model")); m != "" {
			model = m
		}
	}
	return provider, model
}

// ── value/time helpers ──────────────────────────────────────────────

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func boolValue(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case float64:
		if x == 0 {
			return false, true
		}
		return true, true
	case int64:
		return x != 0, true
	case int:
		return x != 0, true
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n != 0, true
		}
	}
	return false, false
}

func boolTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	}
	return false
}

func scalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case float64:
		if math.IsNaN(s) || math.IsInf(s, 0) || s != math.Trunc(s) {
			return ""
		}
		return strconv.FormatInt(int64(s), 10)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case json.Number:
		return strings.TrimSpace(string(s))
	}
	return ""
}

func scalarValue(v any) string {
	if s := scalarString(v); s != "" {
		return s
	}
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			if s := scalarString(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func signedInt(v any) (int64, bool) {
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

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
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
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return sqlTime(n)
		}
		if f, err := t.Float64(); err == nil {
			return sqlTime(int64(f))
		}
	default:
		return ""
	}
	return ""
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
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return sqlTime(int64(f))
	}
	return ""
}

func parseTSMS(ts string) int64 {
	if strings.TrimSpace(ts) == "" {
		return 0
	}
	if tm, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return tm.UTC().UnixMilli()
	}
	return 0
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
