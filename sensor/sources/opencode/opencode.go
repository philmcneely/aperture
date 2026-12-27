// Package opencode reads OpenCode session stores: the SQLite database
// (${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db, honoring OPENCODE_DB
// and channel database names) and the legacy JSON storage tree under
// sibling storage/ (session/<project>/<id>.json, message/<session>/<id>.json,
// part/<message>/<id>.json).
//
// SQLite snapshots use bounded WAL-safe reads. Both the v1 session/message/part
// tables and the v2 session_v2/session_message tables are supported; v2 is
// preferred when present and populated. Legacy storage fills in sessions not
// present in the database.
//
// Prompt-secret scanning is limited to genuine human user text parts in root
// sessions: user text parts on non-summary/non-internal-agent messages,
// excluding synthetic/ignored parts. Synthetic/ignored text, file/attachment
// payloads, internal agents, compaction summaries, assistant text, reasoning,
// subtask prompts, tool arguments, tool outputs, child-session prompts, and
// raw DB/JSON payloads are never prompt-scanned or emitted.
//
// Assistant messages with token counters become usage turns preserving the
// store's disjoint counters (fresh input, output, reasoning folded into output,
// cache read, cache write) and per-message tool-call counts; sessions without
// usage emit a zero-token session_rollup using session aggregate counters when
// no per-message turns exist. Tool parts become classified call actions with
// native call IDs and safe scalar inputs only (commands, paths, patterns,
// URLs/queries, task descriptions, question text, safe MCP scalars; never file
// contents, edit hunks/patches, prompts, messages, or outputs), paired with
// result actions carrying explicit metadata exit codes, status-error exits,
// shell output exit-code text fallback, and state start/end durations.
// Parent sessions and child subagent sessions both emit with
// ParentSessionId/SubAgentId lineage; child actions carry SubAgentId.
// Symlinked/non-regular DB/storage artifacts are refused and snapshot/query/
// malformed-row/JSON/parse-limit failures emit content-free diagnostics.
package opencode

import (
	"database/sql"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "opencode"

const (
	maxSessions           = 2000
	maxMessagesPerSession = 20_000
	maxPartsPerSession    = 50_000
	maxTurns              = 2000
	maxActions            = 5000
	maxDurationMS         = 31_536_000_000
	maxJSONFileBytes      = 8 * 1024 * 1024
	maxLegacyFiles        = 20_000
)

var (
	exitCodeRe     = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?|Exit status:?)\s*[:=]?\s*(-?\d+)`)
	patchFileRe    = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
	standardChans  = map[string]bool{"latest": true, "dev": true, "beta": true, "next": true, "prod": true}
	internalAgents = map[string]bool{
		"system": true, "title": true, "summary": true, "compaction": true,
		"checkpoint-writer": true, "dream": true, "distill": true,
		"reflection": true, "reflection-v2": true, "init": true,
		"recall": true, "memory": true,
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	if dbPath := opencodeDBPath(); dbPath != "" {
		if info, err := os.Lstat(dbPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	if storage := opencodeStoragePath(); storage != "" {
		if info, err := os.Lstat(filepath.Join(storage, "session")); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func opencodeDataDir() string {
	if configured := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); configured != "" {
		if filepath.IsAbs(configured) {
			return filepath.Join(filepath.Clean(configured), "opencode")
		}
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "opencode")
}

func opencodeDBPath() string {
	data := opencodeDataDir()
	if data == "" {
		return ""
	}
	override := strings.TrimSpace(os.Getenv("OPENCODE_DB"))
	if override == ":memory:" {
		return ""
	}
	if override != "" {
		if filepath.IsAbs(override) {
			return filepath.Clean(override)
		}
		return filepath.Join(data, override)
	}
	name := "opencode.db"
	channel := strings.TrimSpace(os.Getenv("OPENCODE_CHANNEL"))
	disabled := strings.TrimSpace(os.Getenv("OPENCODE_DISABLE_CHANNEL_DB"))
	if channel != "" && !standardChans[strings.ToLower(channel)] &&
		disabled != "1" && !strings.EqualFold(disabled, "true") {
		if safe := sanitizeChannel(channel); safe != "" {
			name = "opencode-" + safe + ".db"
		}
	}
	return filepath.Join(data, name)
}

func sanitizeChannel(channel string) string {
	var b strings.Builder
	for _, r := range channel {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

func opencodeStoragePath() string {
	data := opencodeDataDir()
	if data == "" {
		return ""
	}
	return filepath.Join(data, "storage")
}

type tokenCounts struct {
	input      int64
	output     int64
	reasoning  int64
	cacheRead  int64
	cacheWrite int64
}

func (t tokenCounts) any() bool {
	return t.input > 0 || t.output > 0 || t.reasoning > 0 || t.cacheRead > 0 || t.cacheWrite > 0
}

type tokenJSON struct {
	Input     int64 `json:"input"`
	Output    int64 `json:"output"`
	Reasoning int64 `json:"reasoning"`
	Total     int64 `json:"total"`
	Cache     struct {
		Read  int64 `json:"read"`
		Write int64 `json:"write"`
	} `json:"cache"`
}

func (t tokenJSON) counts() tokenCounts {
	return tokenCounts{
		input:      nonNeg(t.Input),
		output:     nonNeg(t.Output),
		reasoning:  nonNeg(t.Reasoning),
		cacheRead:  nonNeg(t.Cache.Read),
		cacheWrite: nonNeg(t.Cache.Write),
	}
}

type sessionRow struct {
	id       string
	parentID string
	agent    string
	provider string
	model    string
	created  int64
	updated  int64
	tokens   tokenCounts
}

type messageData struct {
	Role       string      `json:"role"`
	Agent      string      `json:"agent"`
	AgentID    string      `json:"agentID"`
	ProviderID string      `json:"providerID"`
	ModelID    string      `json:"modelID"`
	Model      modelFields `json:"model"`
	Time       struct {
		Created   int64 `json:"created"`
		Completed int64 `json:"completed"`
	} `json:"time"`
	Tokens  tokenJSON       `json:"tokens"`
	Summary json.RawMessage `json:"summary"`
}

type modelFields struct {
	ProviderID string `json:"providerID"`
	Provider   string `json:"provider"`
	ModelID    string `json:"modelID"`
	Model      string `json:"model"`
	ID         string `json:"id"`
}

type messageRow struct {
	id      string
	created int64
	data    messageData
	summary bool
}

type partData struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Synthetic bool            `json:"synthetic"`
	Ignored   bool            `json:"ignored"`
	CallID    string          `json:"callID"`
	CallIDSnk string          `json:"call_id"`
	Tool      string          `json:"tool"`
	State     json.RawMessage `json:"state"`
	Tokens    json.RawMessage `json:"tokens"`
}

type partState struct {
	Status   string          `json:"status"`
	Input    json.RawMessage `json:"input"`
	Output   string          `json:"output"`
	Error    string          `json:"error"`
	Title    string          `json:"title"`
	Metadata json.RawMessage `json:"metadata"`
	Time     struct {
		Start int64 `json:"start"`
		End   int64 `json:"end"`
	} `json:"time"`
}

type partRow struct {
	id        string
	messageID string
	created   int64
	updated   int64
	data      partData
}

type actionDraft struct {
	ts    int64
	order int
	idx   int
	event contract.ActionEvent
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}

	if dbPath := opencodeDBPath(); dbPath != "" {
		info, err := os.Lstat(dbPath)
		if err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				opts.Diagnostics.AddCount("unsafe-opencode-artifact", 1, "symlinked or non-regular OpenCode database refused")
			} else {
				for _, sess := range scanSQLite(dbPath, opts) {
					key := strings.ToLower(sess.ExternalSessionID)
					if key != "" && seen[key] {
						continue
					}
					if key != "" {
						seen[key] = true
					}
					out = append(out, sess)
					if len(out) >= maxSessions {
						opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional OpenCode sessions skipped")
						return out, nil
					}
				}
			}
		} else if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "OpenCode database could not be inspected")
		}
	}

	for _, sess := range scanLegacyStorage(opts, seen) {
		key := strings.ToLower(sess.ExternalSessionID)
		if key != "" && seen[key] {
			continue
		}
		if key != "" {
			seen[key] = true
		}
		if beforeSince(&sess, opts.SinceMillis) {
			continue
		}
		out = append(out, sess)
		if len(out) >= maxSessions {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional OpenCode sessions skipped")
			break
		}
	}
	return out, nil
}

// ── SQLite loading ──────────────────────────────────────────────────

func scanSQLite(dbPath string, opts sources.ScanOpts) []contract.Session {
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "OpenCode database could not be opened")
		return nil
	}
	defer cleanup()

	if tableExists(db, "session_v2") && tableExists(db, "session_message") {
		if sessions := scanV2(db, dbPath, opts); len(sessions) > 0 {
			return sessions
		}
	}
	if tableExists(db, "session") {
		return scanV1(db, dbPath, opts)
	}
	opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode session schema missing")
	return nil
}

func tableExists(db *sql.DB, table string) bool {
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name); err != nil {
		return false
	}
	return name != ""
}

func tableColumns(db *sql.DB, table string) map[string]bool {
	out := map[string]bool{}
	rows, err := db.Query(`PRAGMA table_info("` + table + `")`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(name))] = true
	}
	return out
}

func colExpr(cols map[string]bool, name, fallback string) string {
	if cols[strings.ToLower(name)] {
		return `COALESCE("` + name + `", ` + fallback + `)`
	}
	return fallback
}

func scanV1(db *sql.DB, dbPath string, opts sources.ScanOpts) []contract.Session {
	cols := tableColumns(db, "session")
	if !cols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode session table missing id")
		return nil
	}
	timeExpr := colExpr(cols, "time_updated", colExpr(cols, "time_created", "0"))
	query := `SELECT ` + colExpr(cols, "id", `''`) + `, ` +
		colExpr(cols, "parent_id", `''`) + `, ` +
		colExpr(cols, "time_created", "0") + `, ` +
		colExpr(cols, "time_updated", "0") + `, ` +
		colExpr(cols, "agent", `''`) + `, ` +
		colExpr(cols, "model", `''`) + `, ` +
		colExpr(cols, "tokens_input", "0") + `, ` +
		colExpr(cols, "tokens_output", "0") + `, ` +
		colExpr(cols, "tokens_reasoning", "0") + `, ` +
		colExpr(cols, "tokens_cache_read", "0") + `, ` +
		colExpr(cols, "tokens_cache_write", "0") + `
		FROM session WHERE ` + timeExpr + ` >= ?
		ORDER BY ` + timeExpr + ` DESC, id LIMIT ?`
	rows, err := db.Query(query, opts.SinceMillis, maxSessions+1)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode session query failed")
		return nil
	}
	var list []sessionRow
	malformed := 0
	limitHit := false
	for rows.Next() {
		if len(list) >= maxSessions {
			limitHit = true
			break
		}
		var sr sessionRow
		var modelRaw string
		var tin, tout, treason, tcr, tcw int64
		if err := rows.Scan(&sr.id, &sr.parentID, &sr.created, &sr.updated,
			&sr.agent, &modelRaw, &tin, &tout, &treason, &tcr, &tcw); err != nil {
			malformed++
			continue
		}
		sr.id = strings.TrimSpace(sr.id)
		if sr.id == "" {
			malformed++
			continue
		}
		sr.parentID = strings.TrimSpace(sr.parentID)
		sr.agent = strings.TrimSpace(sr.agent)
		sr.provider, sr.model = parseModelRef(modelRaw)
		sr.tokens = tokenCounts{
			input: nonNeg(tin), output: nonNeg(tout), reasoning: nonNeg(treason),
			cacheRead: nonNeg(tcr), cacheWrite: nonNeg(tcw),
		}
		list = append(list, sr)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode session query ended early")
	}
	_ = rows.Close()
	if malformed > 0 {
		opts.Diagnostics.AddCount("malformed-session-row", malformed, "OpenCode session rows skipped")
	}
	if limitHit {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional OpenCode sessions skipped")
	}

	var out []contract.Session
	for _, sr := range list {
		msgs := loadV1Messages(db, sr.id, sr.created, opts.Diagnostics)
		parts := loadV1Parts(db, sr.id, sr.created, opts.Diagnostics)
		if sess := parseSessionData(sr, msgs, parts, dbPath, opts); sess != nil {
			out = append(out, *sess)
		}
	}
	return out
}

func loadV1Messages(db *sql.DB, sessionID string, fallbackMS int64, diag *sources.Diagnostics) []*messageRow {
	cols := tableColumns(db, "message")
	if !cols["session_id"] || !cols["data"] {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode message table schema incomplete")
		return nil
	}
	timeExpr := colExpr(cols, "time_created", "0")
	query := `SELECT ` + colExpr(cols, "id", `''`) + `, ` + timeExpr + `, ` +
		colExpr(cols, "data", `'{}'`) + `
		FROM message WHERE session_id = ? ORDER BY ` + timeExpr + `, id LIMIT ?`
	rows, err := db.Query(query, sessionID, maxMessagesPerSession+1)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode message query failed")
		return nil
	}
	defer rows.Close()
	var out []*messageRow
	malformed := 0
	limitHit := false
	for rows.Next() {
		if len(out) >= maxMessagesPerSession {
			limitHit = true
			break
		}
		var id, raw string
		var created int64
		if err := rows.Scan(&id, &created, &raw); err != nil {
			malformed++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformed++
			continue
		}
		var data messageData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			malformed++
			continue
		}
		if data.Time.Created <= 0 {
			data.Time.Created = created
		}
		if data.Time.Created <= 0 {
			data.Time.Created = fallbackMS
		}
		out = append(out, &messageRow{id: id, created: created, data: data, summary: hasJSONValue(data.Summary)})
	}
	if malformed > 0 {
		diag.AddCount("malformed-message-row", malformed, "OpenCode message rows skipped")
	}
	if limitHit {
		diag.AddCount("parse-limit-reached", 1, "additional OpenCode messages skipped")
	}
	return out
}

func loadV1Parts(db *sql.DB, sessionID string, fallbackMS int64, diag *sources.Diagnostics) []*partRow {
	cols := tableColumns(db, "part")
	if !cols["session_id"] || !cols["data"] {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode part table schema incomplete")
		return nil
	}
	timeExpr := colExpr(cols, "time_created", "0")
	query := `SELECT ` + colExpr(cols, "id", `''`) + `, ` +
		colExpr(cols, "message_id", `''`) + `, ` + timeExpr + `, ` +
		colExpr(cols, "time_updated", timeExpr) + `, ` +
		colExpr(cols, "data", `'{}'`) + `
		FROM part WHERE session_id = ? ORDER BY ` + timeExpr + `, id LIMIT ?`
	rows, err := db.Query(query, sessionID, maxPartsPerSession+1)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode part query failed")
		return nil
	}
	defer rows.Close()
	var out []*partRow
	malformed := 0
	limitHit := false
	for rows.Next() {
		if len(out) >= maxPartsPerSession {
			limitHit = true
			break
		}
		var id, messageID, raw string
		var created, updated int64
		if err := rows.Scan(&id, &messageID, &created, &updated, &raw); err != nil {
			malformed++
			continue
		}
		id = strings.TrimSpace(id)
		messageID = strings.TrimSpace(messageID)
		if id == "" || messageID == "" {
			malformed++
			continue
		}
		var data partData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			malformed++
			continue
		}
		if created <= 0 {
			created = fallbackMS
		}
		if updated <= 0 {
			updated = created
		}
		out = append(out, &partRow{id: id, messageID: messageID, created: created, updated: updated, data: data})
	}
	if malformed > 0 {
		diag.AddCount("malformed-part-row", malformed, "OpenCode part rows skipped")
	}
	if limitHit {
		diag.AddCount("parse-limit-reached", 1, "additional OpenCode parts skipped")
	}
	return out
}

// ── v2 SQLite loading ───────────────────────────────────────────────

func scanV2(db *sql.DB, dbPath string, opts sources.ScanOpts) []contract.Session {
	cols := tableColumns(db, "session_v2")
	if !cols["id"] {
		return nil
	}
	timeExpr := colExpr(cols, "time_updated", colExpr(cols, "time_created", "0"))
	query := `SELECT ` + colExpr(cols, "id", `''`) + `, ` +
		colExpr(cols, "parent_id", `''`) + `, ` +
		colExpr(cols, "time_created", "0") + `, ` +
		colExpr(cols, "time_updated", "0") + `, ` +
		colExpr(cols, "agent", `''`) + `, ` +
		colExpr(cols, "model", `''`) + `, ` +
		colExpr(cols, "tokens_input", "0") + `, ` +
		colExpr(cols, "tokens_output", "0") + `, ` +
		colExpr(cols, "tokens_reasoning", "0") + `, ` +
		colExpr(cols, "tokens_cache_read", "0") + `, ` +
		colExpr(cols, "tokens_cache_write", "0") + `
		FROM session_v2 WHERE ` + timeExpr + ` >= ?
		ORDER BY ` + timeExpr + ` DESC, id LIMIT ?`
	rows, err := db.Query(query, opts.SinceMillis, maxSessions+1)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode v2 session query failed")
		return nil
	}
	var list []sessionRow
	malformed := 0
	limitHit := false
	for rows.Next() {
		if len(list) >= maxSessions {
			limitHit = true
			break
		}
		var sr sessionRow
		var modelRaw string
		var tin, tout, treason, tcr, tcw int64
		if err := rows.Scan(&sr.id, &sr.parentID, &sr.created, &sr.updated,
			&sr.agent, &modelRaw, &tin, &tout, &treason, &tcr, &tcw); err != nil {
			malformed++
			continue
		}
		sr.id = strings.TrimSpace(sr.id)
		if sr.id == "" {
			malformed++
			continue
		}
		sr.parentID = strings.TrimSpace(sr.parentID)
		sr.agent = strings.TrimSpace(sr.agent)
		sr.provider, sr.model = parseModelRef(modelRaw)
		sr.tokens = tokenCounts{
			input: nonNeg(tin), output: nonNeg(tout), reasoning: nonNeg(treason),
			cacheRead: nonNeg(tcr), cacheWrite: nonNeg(tcw),
		}
		list = append(list, sr)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "OpenCode v2 session query ended early")
	}
	_ = rows.Close()
	if malformed > 0 {
		opts.Diagnostics.AddCount("malformed-session-row", malformed, "OpenCode v2 session rows skipped")
	}
	if limitHit {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional OpenCode sessions skipped")
	}

	var out []contract.Session
	for _, sr := range list {
		msgs, parts := loadV2Messages(db, sr.id, sr.created, opts.Diagnostics)
		if sess := parseSessionData(sr, msgs, parts, dbPath, opts); sess != nil {
			out = append(out, *sess)
		}
	}
	return out
}

func loadV2Messages(db *sql.DB, sessionID string, fallbackMS int64, diag *sources.Diagnostics) ([]*messageRow, []*partRow) {
	cols := tableColumns(db, "session_message")
	if !cols["session_id"] || !cols["data"] {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode v2 message table schema incomplete")
		return nil, nil
	}
	seqExpr := colExpr(cols, "seq", "0")
	timeExpr := colExpr(cols, "time_created", "0")
	query := `SELECT ` + colExpr(cols, "id", `''`) + `, ` +
		colExpr(cols, "type", `''`) + `, ` + timeExpr + `, ` +
		colExpr(cols, "data", `'{}'`) + `
		FROM session_message WHERE session_id = ?
		ORDER BY ` + seqExpr + `, ` + timeExpr + `, id LIMIT ?`
	rows, err := db.Query(query, sessionID, maxMessagesPerSession+1)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "OpenCode v2 message query failed")
		return nil, nil
	}
	defer rows.Close()

	var msgs []*messageRow
	var parts []*partRow
	malformed := 0
	limitHit := false
	for rows.Next() {
		if len(msgs) >= maxMessagesPerSession {
			limitHit = true
			break
		}
		var id, colType, raw string
		var rowTime int64
		if err := rows.Scan(&id, &colType, &rowTime, &raw); err != nil {
			malformed++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformed++
			continue
		}
		var data map[string]any
		if err := json.Unmarshal([]byte(raw), &data); err != nil || data == nil {
			malformed++
			continue
		}
		msgType := strings.ToLower(strings.TrimSpace(firstNonEmpty(strField(data, "type"), colType)))
		if rowTime <= 0 {
			rowTime = fallbackMS
		}
		switch msgType {
		case "user":
			text := strField(data, "text")
			msgTime := rowTime
			if tm, _ := parseV2Time(data["time"]); tm > 0 {
				msgTime = tm
			}
			m := &messageRow{id: id, created: msgTime, data: messageData{Role: "user"}}
			m.data.Time.Created = msgTime
			msgs = append(msgs, m)
			parts = append(parts, &partRow{
				id: id + ":text", messageID: id, created: msgTime, updated: msgTime,
				data: partData{Type: "text", Text: text},
			})
		case "assistant", "compaction":
			provider, model := parseModelRef(data["model"])
			msgCreated, msgCompleted := parseV2Time(data["time"])
			if msgCreated <= 0 {
				msgCreated = rowTime
			}
			tokens := parseTokenMap(data["tokens"])
			m := &messageRow{id: id, created: msgCreated, data: messageData{
				Role: "assistant", Agent: strField(data, "agent"),
				ProviderID: provider, ModelID: model,
			}}
			m.data.Model.ProviderID = provider
			m.data.Model.ModelID = model
			m.data.Time.Created = msgCreated
			m.data.Time.Completed = msgCompleted
			m.data.Tokens = tokens.toTokenJSON()
			msgs = append(msgs, m)
			if msgType == "assistant" {
				content, _ := data["content"].([]any)
				partIdx := 0
				for _, rawBlock := range content {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					typ := strings.ToLower(strings.TrimSpace(strField(block, "type")))
					if typ == "text" || typ == "reasoning" {
						continue
					}
					if typ != "tool" {
						continue
					}
					name := strings.TrimSpace(strField(block, "name"))
					if name == "" {
						continue
					}
					callID := strings.TrimSpace(strField(block, "id"))
					stateMap, _ := block["state"].(map[string]any)
					itemCreated, itemCompleted := parseV2Time(block["time"])
					if tm, ok := block["time"].(map[string]any); ok {
						if n, ok := signedInt(tm["ran"]); ok && n > 0 {
							itemCreated = n
						}
					}
					if itemCreated <= 0 {
						itemCreated = msgCreated
					}
					stateStatus := "pending"
					if stateMap != nil {
						switch strings.ToLower(strings.TrimSpace(strField(stateMap, "status"))) {
						case "completed":
							stateStatus = "completed"
						case "error":
							stateStatus = "error"
						case "running":
							stateStatus = "running"
						case "streaming":
							stateStatus = "pending"
						}
					}
					stateObj := map[string]any{"status": stateStatus}
					if stateMap != nil {
						if v, ok := stateMap["input"]; ok && v != nil {
							stateObj["input"] = v
						}
						if v, ok := stateMap["content"]; ok && v != nil {
							stateObj["output"] = flattenText(v)
						}
						if v, ok := stateMap["error"]; ok && v != nil {
							stateObj["error"] = flattenText(v)
						}
						if v, ok := stateMap["metadata"]; ok && v != nil {
							stateObj["metadata"] = v
						}
					}
					stateTime := map[string]any{}
					if itemCreated > 0 {
						stateTime["start"] = itemCreated
					}
					if itemCompleted > 0 {
						stateTime["end"] = itemCompleted
					}
					stateObj["time"] = stateTime
					stateRaw, _ := json.Marshal(stateObj)
					partCreated := itemCreated
					if partCreated <= 0 {
						partCreated = msgCreated
					}
					partUpdated := itemCompleted
					if partUpdated <= 0 {
						partUpdated = partCreated
					}
					parts = append(parts, &partRow{
						id: id + ":tool:" + strconv.Itoa(partIdx), messageID: id,
						created: partCreated, updated: partUpdated,
						data: partData{Type: "tool", Tool: name, CallID: callID, State: stateRaw},
					})
					partIdx++
				}
			}
		case "shell":
			created, completed := parseV2Time(data["time"])
			if created <= 0 {
				created = rowTime
			}
			if completed <= 0 {
				completed = created
			}
			status := "completed"
			switch strings.ToLower(strings.TrimSpace(strField(data, "status"))) {
			case "error", "failed":
				status = "error"
			case "running", "streaming", "pending":
				status = "running"
			}
			stateObj := map[string]any{
				"status": status,
				"input":  map[string]any{"command": strField(data, "command")},
				"output": strField(data, "output"),
				"time":   map[string]any{"start": created, "end": completed},
			}
			if exitVal, ok := data["exit"]; ok && exitVal != nil {
				if n, ok := signedInt(exitVal); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					stateObj["metadata"] = map[string]any{"exit": int(n)}
				}
			}
			stateRaw, _ := json.Marshal(stateObj)
			callID := strings.TrimSpace(strField(data, "shellID"))
			if callID == "" {
				callID = "shell:" + id
			}
			m := &messageRow{id: id, created: created, data: messageData{Role: "assistant"}}
			m.data.Time.Created = created
			m.data.Time.Completed = completed
			msgs = append(msgs, m)
			parts = append(parts, &partRow{
				id: id + ":shell", messageID: id, created: created, updated: completed,
				data: partData{Type: "tool", Tool: "bash", CallID: callID, State: stateRaw},
			})
		}
	}
	if malformed > 0 {
		diag.AddCount("malformed-message-row", malformed, "OpenCode v2 message rows skipped")
	}
	if limitHit {
		diag.AddCount("parse-limit-reached", 1, "additional OpenCode messages skipped")
	}
	return msgs, parts
}

func (t tokenCounts) toTokenJSON() tokenJSON {
	var out tokenJSON
	out.Input = t.input
	out.Output = t.output
	out.Reasoning = t.reasoning
	out.Cache.Read = t.cacheRead
	out.Cache.Write = t.cacheWrite
	return out
}

func parseTokenMap(v any) tokenCounts {
	m, ok := v.(map[string]any)
	if !ok {
		return tokenCounts{}
	}
	readNum := func(key string) int64 {
		if n, ok := signedInt(m[key]); ok && n > 0 {
			return n
		}
		return 0
	}
	var out tokenCounts
	out.input = readNum("input")
	out.output = readNum("output")
	out.reasoning = readNum("reasoning")
	if cache, ok := m["cache"].(map[string]any); ok {
		if n, ok := signedInt(cache["read"]); ok && n > 0 {
			out.cacheRead = n
		}
		if n, ok := signedInt(cache["write"]); ok && n > 0 {
			out.cacheWrite = n
		}
	}
	return out
}

func parseV2Time(v any) (int64, int64) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, 0
	}
	var created, completed int64
	if n, ok := signedInt(m["created"]); ok && n > 0 {
		created = n
	}
	if created <= 0 {
		if n, ok := signedInt(m["ran"]); ok && n > 0 {
			created = n
		}
	}
	if n, ok := signedInt(m["completed"]); ok && n > 0 {
		completed = n
	}
	return created, completed
}

// ── legacy JSON storage ─────────────────────────────────────────────

func scanLegacyStorage(opts sources.ScanOpts, skip map[string]bool) []contract.Session {
	root := opencodeStoragePath()
	if root == "" {
		return nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "OpenCode storage root could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		opts.Diagnostics.AddCount("unsafe-opencode-artifact", 1, "symlinked or non-regular OpenCode storage root refused")
		return nil
	}
	sessionRoot := filepath.Join(root, "session")
	sinfo, err := os.Lstat(sessionRoot)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "OpenCode legacy session directory could not be inspected")
		}
		return nil
	}
	if sinfo.Mode()&os.ModeSymlink != 0 || !sinfo.IsDir() {
		opts.Diagnostics.AddCount("unsafe-opencode-artifact", 1, "symlinked or non-regular OpenCode legacy session directory refused")
		return nil
	}
	files := collectLegacySessionFiles(sessionRoot, opts.Diagnostics)
	sort.Strings(files)
	var out []contract.Session
	seenLegacy := map[string]bool{}
	for _, fp := range files {
		if len(out) >= maxSessions {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional OpenCode sessions skipped")
			break
		}
		finfo, err := os.Lstat(fp)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-file", 1, "OpenCode legacy session file could not be inspected")
			continue
		}
		mtime := finfo.ModTime().UnixMilli()
		if mtime < opts.SinceMillis {
			continue
		}
		data, err := sources.ReadFileBounded(fp, maxJSONFileBytes)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-file", 1, "OpenCode legacy session file unreadable")
			continue
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil || doc == nil {
			opts.Diagnostics.AddCount("malformed-session-json", 1, "OpenCode legacy session JSON skipped")
			continue
		}
		extID := strings.TrimSpace(firstNonEmpty(strField(doc, "id"), strField(doc, "sessionID")))
		if extID == "" {
			extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
		}
		if extID == "" {
			opts.Diagnostics.AddCount("malformed-session-json", 1, "OpenCode legacy session identity missing")
			continue
		}
		key := strings.ToLower(extID)
		if skip[key] || seenLegacy[key] {
			continue
		}
		seenLegacy[key] = true
		created, updated := parseV2Time(doc["time"])
		if created <= 0 {
			if n, ok := signedInt(doc["time_created"]); ok && n > 0 {
				created = n
			}
		}
		if updated <= 0 {
			if n, ok := signedInt(doc["time_updated"]); ok && n > 0 {
				updated = n
			}
		}
		if created <= 0 {
			created = mtime
		}
		if updated <= 0 {
			updated = created
		}
		provider, model := parseModelRef(doc["model"])
		sr := sessionRow{
			id: extID, parentID: firstNonEmpty(strField(doc, "parentID"), strField(doc, "parent_id")),
			agent: strField(doc, "agent"), provider: provider, model: model,
			created: created, updated: updated,
		}
		if toks, ok := doc["tokens"]; ok && toks != nil {
			if raw, err := json.Marshal(toks); err == nil {
				var tj tokenJSON
				if json.Unmarshal(raw, &tj) == nil {
					sr.tokens = tj.counts()
				}
			}
		}
		msgs, parts := loadLegacyMessagesParts(root, extID, mtime, opts.Diagnostics)
		sess := parseSessionData(sr, msgs, parts, root, opts)
		if sess == nil {
			continue
		}
		if beforeSince(sess, opts.SinceMillis) {
			continue
		}
		out = append(out, *sess)
	}
	return out
}

func collectLegacySessionFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	seen := 0
	var walk func(string, int)
	walk = func(dir string, depth int) {
		if depth > 3 || seen >= maxLegacyFiles {
			if seen >= maxLegacyFiles {
				diag.AddCount("parse-limit-reached", 1, "additional OpenCode legacy session files skipped")
			}
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "OpenCode legacy session directory could not be read")
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(dir, name)
			info, err := os.Lstat(full)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "OpenCode legacy session artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-opencode-artifact", 1, "symlinked OpenCode legacy session artifact refused")
				continue
			}
			if info.IsDir() {
				walk(full, depth+1)
				continue
			}
			if !info.Mode().IsRegular() {
				if strings.HasSuffix(strings.ToLower(name), ".json") {
					diag.AddCount("unsafe-opencode-artifact", 1, "non-regular OpenCode legacy session artifact refused")
				}
				continue
			}
			if !strings.HasSuffix(strings.ToLower(name), ".json") {
				continue
			}
			if seen >= maxLegacyFiles {
				diag.AddCount("parse-limit-reached", 1, "additional OpenCode legacy session files skipped")
				return
			}
			seen++
			out = append(out, full)
		}
	}
	walk(root, 0)
	return out
}

func safeName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name &&
		!strings.ContainsAny(name, `/\`)
}

func legacyChildDir(storageRoot, kind, id string, diag *sources.Diagnostics) string {
	if !safeName(id) {
		return ""
	}
	dir := filepath.Join(storageRoot, kind, id)
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "OpenCode legacy directory could not be inspected")
		}
		return ""
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-opencode-artifact", 1, "symlinked or non-regular OpenCode legacy directory refused")
		return ""
	}
	return dir
}

func legacyJSONFiles(dir string, max int, diag *sources.Diagnostics, kind string) []string {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "OpenCode legacy directory could not be read")
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []string
	for _, entry := range entries {
		if len(out) >= max {
			diag.AddCount("parse-limit-reached", 1, "additional OpenCode "+kind+" files skipped")
			break
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "OpenCode legacy file could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-opencode-artifact", 1, "symlinked OpenCode legacy artifact refused")
			continue
		}
		if !info.Mode().IsRegular() {
			diag.AddCount("unsafe-opencode-artifact", 1, "non-regular OpenCode legacy artifact refused")
			continue
		}
		out = append(out, full)
	}
	return out
}

func loadLegacyMessagesParts(storageRoot, sessionID string, fallbackMS int64, diag *sources.Diagnostics) ([]*messageRow, []*partRow) {
	msgDir := legacyChildDir(storageRoot, "message", sessionID, diag)
	var msgs []*messageRow
	for _, fp := range legacyJSONFiles(msgDir, maxMessagesPerSession, diag, "message") {
		info, err := os.Lstat(fp)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "OpenCode legacy message file could not be inspected")
			continue
		}
		mtime := info.ModTime().UnixMilli()
		data, err := sources.ReadFileBounded(fp, maxJSONFileBytes)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "OpenCode legacy message file unreadable")
			continue
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil || doc == nil {
			diag.AddCount("malformed-message-json", 1, "OpenCode legacy message JSON skipped")
			continue
		}
		var md messageData
		if err := json.Unmarshal(data, &md); err != nil {
			diag.AddCount("malformed-message-json", 1, "OpenCode legacy message JSON skipped")
			continue
		}
		id := strings.TrimSpace(strField(doc, "id"))
		if id == "" {
			id = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
		}
		if id == "" {
			diag.AddCount("malformed-message-json", 1, "OpenCode legacy message identity missing")
			continue
		}
		if md.Time.Created <= 0 {
			md.Time.Created = mtime
		}
		if md.Time.Created <= 0 {
			md.Time.Created = fallbackMS
		}
		msgs = append(msgs, &messageRow{id: id, created: md.Time.Created, data: md, summary: hasJSONValue(md.Summary)})
	}

	var parts []*partRow
	// Load parts for each message in message order; parts directory keys are
	// message ids and are independent of the session id.
	for _, m := range msgs {
		partDir := legacyChildDir(storageRoot, "part", m.id, diag)
		for _, fp := range legacyJSONFiles(partDir, maxPartsPerSession-len(parts), diag, "part") {
			info, err := os.Lstat(fp)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "OpenCode legacy part file could not be inspected")
				continue
			}
			mtime := info.ModTime().UnixMilli()
			data, err := sources.ReadFileBounded(fp, maxJSONFileBytes)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "OpenCode legacy part file unreadable")
				continue
			}
			var doc map[string]any
			var pd partData
			if json.Unmarshal(data, &doc) != nil || doc == nil || json.Unmarshal(data, &pd) != nil {
				diag.AddCount("malformed-part-json", 1, "OpenCode legacy part JSON skipped")
				continue
			}
			id := strings.TrimSpace(strField(doc, "id"))
			if id == "" {
				id = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
			}
			if id == "" {
				diag.AddCount("malformed-part-json", 1, "OpenCode legacy part identity missing")
				continue
			}
			created := mtime
			updated := mtime
			if st := parsePartState(pd.State); st.Time.Start > 0 {
				created = st.Time.Start
			}
			if st := parsePartState(pd.State); st.Time.End > 0 {
				updated = st.Time.End
			}
			if updated < created {
				updated = created
			}
			parts = append(parts, &partRow{id: id, messageID: m.id, created: created, updated: updated, data: pd})
		}
	}
	sort.SliceStable(parts, func(i, j int) bool {
		if parts[i].created != parts[j].created {
			return parts[i].created < parts[j].created
		}
		if parts[i].messageID != parts[j].messageID {
			return parts[i].messageID < parts[j].messageID
		}
		return parts[i].id < parts[j].id
	})
	return msgs, parts
}

// ── shared session parser ───────────────────────────────────────────

func parseSessionData(sr sessionRow, msgs []*messageRow, partRows []*partRow, sourcePath string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	startMS, endMS := sr.created, sr.updated
	if startMS <= 0 || endMS <= 0 {
		var minMS, maxMS int64
		for _, m := range msgs {
			if m.created > 0 {
				if minMS == 0 || m.created < minMS {
					minMS = m.created
				}
				if m.created > maxMS {
					maxMS = m.created
				}
			}
		}
		for _, p := range partRows {
			if p.created > 0 {
				if minMS == 0 || p.created < minMS {
					minMS = p.created
				}
				if p.created > maxMS {
					maxMS = p.created
				}
			}
			if p.updated > maxMS {
				maxMS = p.updated
			}
		}
		if startMS <= 0 {
			startMS = minMS
		}
		if endMS <= 0 {
			endMS = maxMS
		}
	}
	if startMS <= 0 && endMS <= 0 {
		diag.AddCount("malformed-session-row", 1, "OpenCode session timestamp missing")
		return nil
	}
	if startMS <= 0 {
		startMS = endMS
	}
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedAt, endedAt := msToTS(startMS), msToTS(endMS)
	sessionID := sources.SessionID(slug, sr.id)

	attr := opts.Attribution
	if sr.agent != "" {
		attr.AgentID = slug + ":" + sr.agent
	}
	isRoot := strings.TrimSpace(sr.parentID) == ""
	isChild := !isRoot
	childTag := ""
	if isChild {
		childTag = redact.Cap(sr.id, 200)
	}

	partsByMessage := map[string][]*partRow{}
	for _, p := range partRows {
		partsByMessage[p.messageID] = append(partsByMessage[p.messageID], p)
	}

	scanner := sources.NewPromptScanner()
	var turns []contract.Turn
	var drafts []actionDraft
	var lastProvider, lastModel string
	var lastUserProvider, lastUserModel string
	seenCalls := map[string]bool{}
	partIdx := 0
	turnLimitReported := false

	for _, m := range msgs {
		role := strings.ToLower(strings.TrimSpace(m.data.Role))
		switch role {
		case "user":
			provider := firstNonEmpty(m.data.Model.ProviderID, m.data.Model.Provider, m.data.ProviderID)
			model := firstNonEmpty(m.data.Model.ModelID, m.data.Model.ID, m.data.Model.Model, m.data.ModelID)
			if provider != "" {
				lastUserProvider = provider
				lastProvider = provider
			}
			if model != "" {
				lastUserModel = model
				lastModel = model
			}
			if isRoot && humanPromptMessage(m) {
				for _, p := range partsByMessage[m.id] {
					if p.data.Type != "text" || p.data.Synthetic || p.data.Ignored {
						continue
					}
					if strings.TrimSpace(p.data.Text) != "" {
						scanner.ScanText(p.data.Text)
					}
				}
			}
		case "assistant":
			provider := firstNonEmpty(m.data.ProviderID, m.data.Model.ProviderID, m.data.Model.Provider,
				lastUserProvider, lastProvider, sr.provider)
			model := firstNonEmpty(m.data.ModelID, m.data.Model.ModelID, m.data.Model.ID,
				m.data.Model.Model, lastUserModel, lastModel, sr.model)
			if provider != "" {
				lastProvider = provider
			}
			if model != "" {
				lastModel = model
			}
			tsMS := m.data.Time.Created
			if tsMS <= 0 {
				tsMS = m.created
			}
			if tsMS <= 0 {
				tsMS = endMS
			}
			tokens := m.data.Tokens.counts()
			if !tokens.any() {
				for _, p := range partsByMessage[m.id] {
					if p.data.Type != "step-finish" || len(p.data.Tokens) == 0 {
						continue
					}
					var tj tokenJSON
					if err := json.Unmarshal(p.data.Tokens, &tj); err == nil {
						t := tj.counts()
						if t.any() {
							tokens.input += t.input
							tokens.output += t.output
							tokens.reasoning += t.reasoning
							tokens.cacheRead += t.cacheRead
							tokens.cacheWrite += t.cacheWrite
						}
					}
				}
			}
			toolCount := 0
			for _, p := range partsByMessage[m.id] {
				if p.data.Type == "tool" && strings.TrimSpace(p.data.Tool) != "" {
					toolCount++
				}
			}
			if tokens.any() {
				if len(turns) < maxTurns {
					tc := toolCount
					turnID := redact.Cap(m.id, 200)
					if turnID == "" {
						turnID = "assistant:" + strconv.Itoa(len(turns))
					}
					turns = append(turns, contract.Turn{
						TurnID:           turnID,
						TS:               msToTS(tsMS),
						ModelProvider:    redact.Cap(redact.Text(providerOrDefault(provider)), 200),
						ModelSlug:        redact.Cap(redact.Text(model), 200),
						InputTokens:      nonNeg(tokens.input),
						OutputTokens:     nonNeg(tokens.output) + nonNeg(tokens.reasoning),
						CacheReadTokens:  nonNeg(tokens.cacheRead),
						CacheWriteTokens: nonNeg(tokens.cacheWrite),
						ToolCallCount:    &tc,
					})
				} else if !turnLimitReported {
					turnLimitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional OpenCode usage turns skipped")
				}
			}
		}
	}

	for _, p := range partRows {
		if p.data.Type != "tool" {
			continue
		}
		tool := strings.TrimSpace(p.data.Tool)
		if tool == "" {
			continue
		}
		state := parsePartState(p.data.State)
		callID := strings.TrimSpace(firstNonEmpty(p.data.CallID, p.data.CallIDSnk))
		if callID == "" {
			callID = "opencode:call:" + p.id
		}
		key := strings.ToLower(callID)
		if seenCalls[key] {
			continue
		}
		seenCalls[key] = true
		callMS := state.Time.Start
		if callMS <= 0 {
			callMS = p.created
		}
		if callMS <= 0 {
			callMS = startMS
		}
		input := opencodeToolInput(tool, state.Input)
		kind, class, redactedInput, signals := sources.Classify(opencodeToolName(tool), input)
		callTS := msToTS(callMS)
		a := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   sessionID,
			Seq:         0,
			TS:          callTS,
			ToolName:    redact.Cap(tool, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SubAgentID:  childTag,
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(sourcePath, 1024)},
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(redactedInput)
		}
		drafts = append(drafts, actionDraft{ts: callMS, order: 0, idx: partIdx, event: a})
		partIdx++

		status := strings.ToLower(strings.TrimSpace(state.Status))
		if status != "completed" && status != "error" {
			continue
		}
		endMS := state.Time.End
		if endMS <= 0 {
			endMS = p.updated
		}
		if endMS <= 0 {
			endMS = callMS
		}
		var duration *int64
		if endMS > callMS {
			if ms := endMS - callMS; ms > 0 && ms <= maxDurationMS {
				duration = &ms
			}
		}
		var exitCode *int
		if code := exitCodeFromMetadata(state.Metadata); code != nil {
			exitCode = code
		} else if status == "error" {
			v := 1
			exitCode = &v
		} else if kind == "bash" {
			text := state.Output
			if text == "" {
				text = state.Error
			}
			if code, ok := exitCodeFromOutput(text); ok {
				v := code
				exitCode = &v
			}
		}
		resultType := "tool.result"
		if kind == "bash" {
			resultType = "command.result"
		}
		res := contract.ActionEvent{
			EventID:    "pending",
			SessionID:  sessionID,
			Seq:        0,
			TS:         msToTS(endMS),
			ToolName:   redact.Cap(tool, 200),
			Kind:       kind,
			ToolClass:  class,
			EventType:  resultType,
			ToolCallID: redact.Cap(callID, 200),
			SubAgentID: childTag,
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(sourcePath, 1024)},
		}
		if exitCode != nil {
			v := *exitCode
			res.ExitCode = &v
		}
		if duration != nil {
			v := *duration
			res.DurationMS = &v
		}
		drafts = append(drafts, actionDraft{ts: endMS, order: 1, idx: partIdx, event: res})
		partIdx++
	}

	sort.SliceStable(drafts, func(i, j int) bool {
		if drafts[i].ts != drafts[j].ts {
			return drafts[i].ts < drafts[j].ts
		}
		if drafts[i].order != drafts[j].order {
			return drafts[i].order < drafts[j].order
		}
		return drafts[i].idx < drafts[j].idx
	})
	actions := make([]contract.ActionEvent, 0, len(drafts))
	for i, d := range drafts {
		if i >= maxActions {
			diag.AddCount("parse-limit-reached", 1, "additional OpenCode actions skipped")
			break
		}
		a := d.event
		a.Seq = i
		a.EventID = sources.EventID(sessionID, "parts", i)
		actions = append(actions, a)
	}
	if turns == nil {
		turns = []contract.Turn{}
	}
	if len(turns) == 0 {
		provider := firstNonEmpty(lastProvider, sr.provider)
		model := firstNonEmpty(lastModel, sr.model)
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(providerOrDefault(provider)), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if sr.tokens.any() {
			rollup.InputTokens = nonNeg(sr.tokens.input)
			rollup.OutputTokens = nonNeg(sr.tokens.output) + nonNeg(sr.tokens.reasoning)
			rollup.CacheReadTokens = nonNeg(sr.tokens.cacheRead)
			rollup.CacheWriteTokens = nonNeg(sr.tokens.cacheWrite)
		}
		totalCalls := 0
		for _, d := range drafts {
			if d.order == 0 {
				totalCalls++
			}
		}
		if totalCalls > 0 {
			tc := totalCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}

	secrets := scanner.Hits()
	if !isRoot {
		secrets = nil
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(sr.id, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     secrets,
	}
	if isChild && sr.parentID != "" {
		sess.ParentSessionID = sources.SessionID(slug, sr.parentID)
		sess.SubAgentID = redact.Cap(sr.id, 200)
	}
	return sess
}

func humanPromptMessage(m *messageRow) bool {
	if m == nil || strings.ToLower(strings.TrimSpace(m.data.Role)) != "user" {
		return false
	}
	if m.summary {
		return false
	}
	if internalAgents[strings.ToLower(strings.TrimSpace(m.data.Agent))] ||
		internalAgents[strings.ToLower(strings.TrimSpace(m.data.AgentID))] {
		return false
	}
	return true
}

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]"
}

func parsePartState(raw json.RawMessage) partState {
	var state partState
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &state)
	}
	return state
}

// ── tool normalization / safe input extraction ──────────────────────

func opencodeToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	if strings.HasPrefix(lower, "mcp_") {
		return "mcp__" + trimmed
	}
	if strings.Contains(lower, "__") {
		return "mcp__" + trimmed
	}
	switch lower {
	case "bash", "shell", "exec_command", "exec", "execute", "terminal":
		return "bash"
	case "read", "read_file":
		return "read"
	case "write", "write_file":
		return "write"
	case "edit", "multiedit", "edit_file", "apply_patch", "patch":
		return "apply_patch"
	case "grep", "search":
		return "grep"
	case "glob", "list", "ls", "list_files":
		return "glob"
	case "webfetch", "fetch", "fetch_url":
		return "FetchURL"
	case "websearch", "web_search":
		return "web_fetch"
	case "task", "agent", "subagent", "actor":
		return "subagent_actor"
	}
	return trimmed
}

var opencodeSafeInputKeys = []string{
	"command", "cmd", "script", "commandLine", "command_line",
	"filePath", "file_path", "path", "paths", "absolute_path", "notebook_path",
	"target_file", "directory", "url", "uri", "query", "queries", "pattern",
	"regex", "include", "glob", "description", "subagent_type", "subagentType",
	"category", "question", "skill", "name", "id", "title", "mode", "cwd",
	"workdir", "operation", "offset", "limit", "server", "tool", "tool_name",
	"resource", "resource_uri", "target", "session_id", "shell_id", "task_id",
	"taskId", "artifact_id",
}

var opencodeMCPInputKeys = []string{
	"query", "queries", "filePath", "file_path", "path", "paths", "url", "uri",
	"pattern", "regex", "glob", "description", "name", "id", "target",
	"task_name", "session_id", "shell_id", "task_id", "taskId", "command", "cmd",
	"cwd", "workdir", "directory", "mode", "title", "server", "tool", "tool_name",
	"resource", "resource_uri", "operation", "skill", "question",
}

func opencodeToolInput(tool string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var args map[string]any
	var rawString string
	if err := json.Unmarshal(raw, &args); err != nil || args == nil {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			rawString = strings.TrimSpace(s)
		}
	}
	lower := strings.ToLower(strings.TrimSpace(tool))
	isMCP := strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "__")

	if lower == "apply_patch" || lower == "patch" || strings.Contains(lower, "apply_patch") {
		if args != nil {
			for _, key := range []string{"filePath", "file_path", "path"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patchText", "patch", "input", "diff"} {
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

	if args == nil {
		if lower == "bash" || lower == "shell" || lower == "execute" || lower == "exec" ||
			lower == "exec_command" || lower == "terminal" {
			if rawString == "" {
				return ""
			}
			if strings.HasPrefix(rawString, "{") || strings.HasPrefix(rawString, "[") {
				var parsed any
				if json.Unmarshal([]byte(rawString), &parsed) == nil {
					if inner, ok := parsed.(map[string]any); ok {
						return opencodeToolInputMap(lower, isMCP, inner)
					}
				}
				return ""
			}
			return rawString
		}
		return ""
	}
	return opencodeToolInputMap(lower, isMCP, args)
}

func opencodeToolInputMap(lower string, isMCP bool, args map[string]any) string {
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "bash", "shell", "execute", "exec", "exec_command", "terminal":
		return get("command", "cmd", "script", "commandLine", "command_line")
	case "read", "read_file", "write", "write_file", "edit", "multiedit", "edit_file", "notebookedit":
		return get("filePath", "file_path", "path", "notebook_path", "target_file")
	case "glob", "list", "ls", "list_files":
		return get("pattern", "glob", "path", "directory")
	case "grep", "search":
		return get("pattern", "regex", "query", "path")
	case "webfetch", "fetch", "fetch_url":
		return get("url", "uri")
	case "websearch", "web_search":
		return get("query")
	case "task", "agent", "subagent", "actor":
		return get("description", "subagent_type", "subagentType", "category", "name")
	case "question":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := scalarString(q["question"]); s != "" {
						return s
					}
				}
			}
		}
		return get("question")
	case "skill":
		return get("name", "skill", "command")
	}
	if isMCP {
		for _, key := range opencodeMCPInputKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	for _, key := range opencodeSafeInputKeys {
		if s := scalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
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

func exitCodeFromMetadata(raw json.RawMessage) *int {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil
	}
	for _, key := range []string{"exit", "exitCode", "exit_code", "returncode", "returnCode"} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		if n, ok := signedInt(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
			code := int(n)
			return &code
		}
	}
	return nil
}

func exitCodeFromOutput(text string) (int, bool) {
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

func signedInt(v any) (int64, bool) {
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
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
		}
	}
	return 0, false
}

func parseModelRef(v any) (provider, model string) {
	switch m := v.(type) {
	case string:
		s := strings.TrimSpace(m)
		if s == "" {
			return "", ""
		}
		var decoded any
		if json.Unmarshal([]byte(s), &decoded) == nil {
			if decodedMap, ok := decoded.(map[string]any); ok {
				return parseModelRef(decodedMap)
			}
		}
		if i := strings.Index(s, "/"); i > 0 {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
		}
		return "", s
	case map[string]any:
		provider = firstNonEmpty(
			strField(m, "providerID"), strField(m, "providerId"),
			strField(m, "provider"), strField(m, "provider_id"),
		)
		model = firstNonEmpty(
			strField(m, "modelID"), strField(m, "modelId"),
			strField(m, "id"), strField(m, "model"), strField(m, "name"),
		)
		return provider, model
	}
	return "", ""
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func flattenText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, raw := range t {
			s := flattenText(raw)
			if s == "" {
				continue
			}
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(s)
		}
		return b.String()
	case map[string]any:
		if s := strField(t, "text"); s != "" {
			return s
		}
		if s := strField(t, "message"); s != "" {
			return s
		}
		if inner, ok := t["content"]; ok {
			return flattenText(inner)
		}
	}
	return ""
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

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "opencode"
	}
	return strings.TrimSpace(provider)
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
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
