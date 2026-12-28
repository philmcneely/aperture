// Package paseo reads Paseo's local daemon database.
//
// Paseo is a self-hosted orchestrator that launches and supervises other
// coding agents. Its home resolves from PASEO_HOME when non-blank (leading
// tilde expanded for "~" and "~/", relative values resolved from the working
// directory), otherwise ~/.paseo on every platform, and its state lives in
// <PASEO_HOME>/paseo.db. The database is opened through sensor/sqlitesafe
// bounded WAL-safe snapshots; symlinked/non-regular paths are refused.
//
// The agents table holds one record per agent (provider, cwd, labels,
// runtime model, timestamps). The timeline tables hold one projected history
// scope per root agent plus provider-subagent child scopes:
//   - timeline_rows row JSON carries user_message text directly and
//     tool_call metadata/details; streamed assistant_message/reasoning text
//     chunks live separately in timeline_text.
//   - Rewind retires rows without deleting them; rows remain stored with
//     retired_by set and are audited as recorded (rewound history is not
//     hidden).
//
// This adapter reads only the agents and timeline_rows columns needed for
// forensics. Assistant/reasoning text chunks are never decoded or emitted.
// Prompt-secret scanning is limited to genuine human user text in root
// sessions: root-scope user_message rows with non-empty item text, skipping
// rejected submitted prompts and leading <system-reminder> wrappers.
// Provider-subagent child scopes, delegated child agents carrying the
// paseo.parent-agent-id label, queued/injected agent messages projected by
// Paseo into tool_call rows, runtime/host prompt text (providerPromptText),
// images, assistant text/reasoning, tool arguments' file contents, tool
// results/outputs, and raw DB payloads are never prompt-scanned or emitted
// as prompt text.
//
// Tool calls become classified actions from Paseo's normalized underling
// detail (shell/read/edit/write/search/fetch/sub_agent/worktree_setup/plan/
// plain_text/unknown), preserving native call IDs, shell exit codes/output
// exit-code fallback, failed/canceled exit 1, explicit search/fetch
// durations, and worktree setup command expansion. Paseo stores no raw token
// counters (sessionMetrics/turnMetrics are preformatted display strings and
// are ignored), so each session emits one zero-token session_rollup carrying
// provider/model and total tool-call count. Child scopes and delegated
// child agents carry SubAgentId and ParentSessionId and their prompts are
// never scanned. Malformed rows, unsafe artifacts, and query failures emit
// content-free diagnostics.
package paseo

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "paseo"

const (
	maxSessions           = 2000
	maxRowsPerScope       = 50_000
	maxActions            = 5000
	maxAgentRecordBytes   = 4 * 1024 * 1024
	maxScopeDescriptorLen = 256 * 1024
	maxRowChars           = 2 * 1024 * 1024
	maxResultText         = 256 * 1024
	maxDurationMS         = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func realFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func (Adapter) Discover() bool {
	dbPath := paseoDBPath()
	return dbPath != "" && realFile(dbPath)
}

func baseHome() string {
	if runtime.GOOS == "windows" {
		if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
			return home
		}
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		return home
	}
	if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
		return home
	}
	home, _ := os.UserHomeDir()
	return home
}

func expandPaseoTilde(home, raw string) string {
	if raw == "~" {
		if home != "" {
			return home
		}
		return raw
	}
	if strings.HasPrefix(raw, "~/") && home != "" {
		return filepath.Join(home, raw[2:])
	}
	return raw
}

// paseoHomeDir mirrors resolvePaseoHome: a blank PASEO_HOME counts as unset,
// non-blank values expand "~"/"~/" and resolve relative to the working
// directory, and the default is ~/.paseo.
func paseoHomeDir() string {
	raw := os.Getenv("PASEO_HOME")
	if strings.TrimSpace(raw) == "" {
		raw = "~/.paseo"
	}
	raw = expandPaseoTilde(baseHome(), raw)
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	if raw == "" {
		return ""
	}
	return filepath.Clean(raw)
}

func paseoDBPath() string {
	home := paseoHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "paseo.db")
}

func parseISOMs(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func fileMtimeMS(path string) int64 {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0
	}
	return info.ModTime().UnixMilli()
}

func minPositive(values ...int64) int64 {
	var min int64
	for _, v := range values {
		if v > 0 && (min == 0 || v < min) {
			min = v
		}
	}
	return min
}

func maxPositive(values ...int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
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
	if cols[strings.ToLower(name)] {
		return name
	}
	return "NULL"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return slug
	}
	return strings.TrimSpace(provider)
}

type agentHead struct {
	id           string
	provider     string
	createdAt    string
	updatedAt    string
	lastActivity string
}

type agentRecord struct {
	ID             string            `json:"id"`
	Provider       string            `json:"provider"`
	Cwd            string            `json:"cwd"`
	Title          string            `json:"title"`
	CreatedAt      string            `json:"createdAt"`
	UpdatedAt      string            `json:"updatedAt"`
	LastActivityAt string            `json:"lastActivityAt"`
	Labels         map[string]string `json:"labels"`
	Internal       bool              `json:"internal"`
	Background     bool              `json:"background"`
	RuntimeInfo    *struct {
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		SessionID string `json:"sessionId"`
	} `json:"runtimeInfo"`
	Config *struct {
		Model string `json:"model"`
	} `json:"config"`
}

type scopeHead struct {
	id           int64
	subagentID   string
	descriptor   string
	childRetired bool
}

type scopeDescriptor struct {
	ID             string `json:"id"`
	ParentAgentID  string `json:"parentAgentId"`
	ParentSubagent string `json:"parentSubagentId"`
	Provider       string `json:"provider"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Status         string `json:"status"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
	ToolCallID     string `json:"toolCallId"`
	Cwd            string `json:"cwd"`
	Subtitle       string `json:"subtitle"`
}

type paseoRow struct {
	Seq                int64           `json:"seq"`
	Timestamp          string          `json:"timestamp"`
	Item               paseoItem       `json:"item"`
	Provider           string          `json:"provider"`
	TurnID             string          `json:"turnId"`
	ProviderMessageID  string          `json:"providerMessageId"`
	ProviderPromptText string          `json:"providerPromptText"`
	Rejected           bool            `json:"rejected"`
	TurnMetrics        json.RawMessage `json:"turnMetrics"`
}

type paseoMCP struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
}

type paseoItem struct {
	Type            string            `json:"type"`
	Text            string            `json:"text"`
	MessageID       string            `json:"messageId"`
	ClientMessageID string            `json:"clientMessageId"`
	Images          []json.RawMessage `json:"images"`
	Author          json.RawMessage   `json:"author"`
	CallID          string            `json:"callId"`
	Name            string            `json:"name"`
	Status          string            `json:"status"`
	MCP             *paseoMCP         `json:"mcp"`
	Detail          json.RawMessage   `json:"detail"`
	Error           json.RawMessage   `json:"error"`
}

type paseoToolDetail struct {
	Type            string   `json:"type"`
	Command         string   `json:"command"`
	Cwd             string   `json:"cwd"`
	Output          string   `json:"output"`
	ExitCode        *int     `json:"exitCode"`
	FilePath        string   `json:"filePath"`
	Content         string   `json:"content"`
	OldString       string   `json:"oldString"`
	NewString       string   `json:"newString"`
	UnifiedDiff     string   `json:"unifiedDiff"`
	Query           string   `json:"query"`
	ToolName        string   `json:"toolName"`
	FilePaths       []string `json:"filePaths"`
	URL             string   `json:"url"`
	Prompt          string   `json:"prompt"`
	Result          string   `json:"result"`
	Code            *int     `json:"code"`
	DurationMs      *int64   `json:"durationMs"`
	DurationSeconds *float64 `json:"durationSeconds"`
	WorktreePath    string   `json:"worktreePath"`
	BranchName      string   `json:"branchName"`
	Log             string   `json:"log"`
	Commands        []struct {
		Index      int    `json:"index"`
		Command    string `json:"command"`
		Cwd        string `json:"cwd"`
		Log        string `json:"log"`
		Status     string `json:"status"`
		ExitCode   *int   `json:"exitCode"`
		DurationMs *int64 `json:"durationMs"`
	} `json:"commands"`
	SubAgentType   string          `json:"subAgentType"`
	Description    string          `json:"description"`
	ChildSessionID string          `json:"childSessionId"`
	Label          string          `json:"label"`
	Text           string          `json:"text"`
	Input          json.RawMessage `json:"input"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	homeDir := paseoHomeDir()
	dbPath := paseoDBPath()
	if homeDir == "" || dbPath == "" {
		return nil, nil
	}
	if homeInfo, err := os.Lstat(homeDir); err == nil {
		if homeInfo.Mode()&os.ModeSymlink != 0 || !homeInfo.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Paseo home refused")
			return nil, nil
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-directory", 1, "Paseo home could not be inspected")
		return nil, nil
	} else {
		return nil, nil
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if side, err := os.Lstat(dbPath + suffix); err == nil {
			if side.Mode()&os.ModeSymlink != 0 || !side.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Paseo database sidecar refused")
				return nil, nil
			}
		} else if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "Paseo database sidecar could not be inspected")
			return nil, nil
		}
	}
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "Paseo home could not be inspected")
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Paseo database refused")
		return nil, nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("sqlite-open-failed", 1, "Paseo database could not be opened")
		return nil, nil
	}
	defer cleanup()

	agentCols, err := tableColumns(db, "agents")
	if err != nil || len(agentCols) == 0 || !agentCols["id"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents table unavailable")
		return nil, nil
	}
	scopeCols, err := tableColumns(db, "timeline_scopes")
	if err != nil || len(scopeCols) == 0 || !scopeCols["id"] || !scopeCols["agent_id"] || !scopeCols["subagent_id"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scope table unavailable")
		return nil, nil
	}
	rowCols, err := tableColumns(db, "timeline_rows")
	if err != nil || len(rowCols) == 0 || !rowCols["scope_id"] || !rowCols["seq_start"] || !rowCols["item_type"] || !rowCols["row"] {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline row table unavailable")
		return nil, nil
	}
	orderBy := "id"
	if agentCols["created_at"] {
		orderBy = "created_at, id"
	}
	agentQuery := fmt.Sprintf(
		"SELECT %s FROM agents ORDER BY %s LIMIT %d",
		strings.Join([]string{
			sqlCol(agentCols, "id"),
			sqlCol(agentCols, "provider"),
			sqlCol(agentCols, "created_at"),
			sqlCol(agentCols, "updated_at"),
			sqlCol(agentCols, "last_activity_at"),
		}, ", "),
		orderBy,
		maxSessions+1,
	)
	rows, err := db.Query(agentQuery)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents query failed")
		return nil, nil
	}
	var heads []agentHead
	tooManyAgents := false
	for rows.Next() {
		var id, provider, created, updated, activity sql.NullString
		if err := rows.Scan(&id, &provider, &created, &updated, &activity); err != nil {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent row skipped")
			continue
		}
		if len(heads) >= maxSessions {
			tooManyAgents = true
			break
		}
		extID := strings.TrimSpace(id.String)
		if extID == "" {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent row missing id")
			continue
		}
		heads = append(heads, agentHead{
			id:           extID,
			provider:     strings.TrimSpace(provider.String),
			createdAt:    strings.TrimSpace(created.String),
			updatedAt:    strings.TrimSpace(updated.String),
			lastActivity: strings.TrimSpace(activity.String),
		})
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo agents query failed")
	}
	_ = rows.Close()
	if tooManyAgents {
		diag.AddCount("session-limit-reached", 1, "additional Paseo agents skipped")
	}

	seen := map[string]bool{}
	fileMS := fileMtimeMS(dbPath)
	var out []contract.Session
	limitHit := false
	for _, head := range heads {
		if limitHit {
			break
		}
		rec := readAgentRecord(db, agentCols, head.id, diag)
		extID := redact.Cap(redact.Text(head.id), 200)
		if extID == "" {
			diag.AddCount("malformed-agent-row", 1, "Paseo agent id invalid")
			continue
		}
		provider := firstNonEmpty(rec.Provider, head.provider)
		model := ""
		if rec.RuntimeInfo != nil {
			provider = firstNonEmpty(provider, rec.RuntimeInfo.Provider)
			model = strings.TrimSpace(rec.RuntimeInfo.Model)
		}
		if rec.Config != nil {
			model = firstNonEmpty(model, rec.Config.Model)
		}
		agentCreated := parseISOMs(firstNonEmpty(rec.CreatedAt, head.createdAt))
		agentUpdated := parseISOMs(firstNonEmpty(rec.UpdatedAt, head.updatedAt))
		agentActivity := parseISOMs(firstNonEmpty(rec.LastActivityAt, head.lastActivity))
		agentUpdated = maxPositive(agentUpdated, agentActivity)

		parentLabel := ""
		if rec.Labels != nil {
			parentLabel = strings.TrimSpace(rec.Labels["paseo.parent-agent-id"])
		}
		delegated := parentLabel != ""
		agentSubID := ""
		agentParentSessionID := ""
		if delegated {
			agentSubID = redact.Cap(redact.Text(extID), 200)
			agentParentSessionID = sources.SessionID(slug, redact.Cap(redact.Text(parentLabel), 200))
		}

		scopes := readScopes(db, scopeCols, head.id, diag)
		for _, scope := range scopes {
			if len(out) >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional Paseo sessions skipped")
				limitHit = true
				break
			}
			var sess *contract.Session
			if scope.subagentID == "" {
				extKey := extID
				sess = parseScope(db, rowCols, dbPath, head.id, extID, extKey, scope, provider, model,
					agentCreated, agentUpdated, agentSubID, agentParentSessionID, !delegated, agentSubID, fileMS, opts, diag)
			} else {
				subIDRaw := redact.Cap(redact.Text(scope.subagentID), 200)
				if subIDRaw == "" {
					diag.AddCount("malformed-timeline-scope", 1, "Paseo child timeline scope missing subagent id")
					continue
				}
				extKey := extID + ":subagent:" + subIDRaw
				var desc scopeDescriptor
				if strings.TrimSpace(scope.descriptor) != "" {
					if err := json.Unmarshal([]byte(scope.descriptor), &desc); err != nil {
						diag.AddCount("malformed-scope-descriptor", 1, "Paseo child timeline descriptor malformed")
					}
				}
				childProvider := firstNonEmpty(desc.Provider, provider)
				descCreated := parseISOMs(desc.CreatedAt)
				descUpdated := parseISOMs(desc.UpdatedAt)
				baseCreated := descCreated
				if baseCreated <= 0 {
					baseCreated = agentCreated
				}
				baseUpdated := maxPositive(descUpdated, descCreated)
				if baseUpdated <= 0 {
					baseUpdated = agentUpdated
				}
				sess = parseScope(db, rowCols, dbPath, head.id, extID, extKey, scope, childProvider, model,
					baseCreated, baseUpdated, subIDRaw, sources.SessionID(slug, extID), false, subIDRaw, fileMS, opts, diag)
			}
			if sess == nil || seen[sess.ExternalSessionID] {
				continue
			}
			seen[sess.ExternalSessionID] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

func readAgentRecord(db *sql.DB, cols map[string]bool, id string, diag *sources.Diagnostics) agentRecord {
	var rec agentRecord
	if !cols["record_json"] {
		return rec
	}
	row := db.QueryRow(
		"SELECT CASE WHEN length(record_json) <= ? THEN record_json ELSE NULL END FROM agents WHERE id = ?",
		maxAgentRecordBytes, id,
	)
	var raw sql.NullString
	if err := row.Scan(&raw); err != nil {
		if err != sql.ErrNoRows {
			diag.AddCount("sqlite-query-failed", 1, "Paseo agent record query failed")
		}
		return rec
	}
	if !raw.Valid {
		diag.AddCount("parse-limit-reached", 1, "Paseo agent record over size limit skipped")
		return rec
	}
	if err := json.Unmarshal([]byte(raw.String), &rec); err != nil {
		diag.AddCount("malformed-agent-record", 1, "Paseo agent record malformed")
		return agentRecord{}
	}
	return rec
}

func readScopes(db *sql.DB, cols map[string]bool, agentID string, diag *sources.Diagnostics) []scopeHead {
	descExpr := "NULL"
	if cols["descriptor"] {
		descExpr = "CASE WHEN descriptor IS NULL OR length(descriptor) <= ? THEN descriptor ELSE NULL END"
	}
	childExpr := "0"
	if cols["child_retired"] {
		childExpr = "child_retired"
	}
	query := fmt.Sprintf(
		"SELECT id, subagent_id, %s, %s FROM timeline_scopes WHERE agent_id = ? "+
			"ORDER BY CASE WHEN subagent_id IS NULL THEN 0 ELSE 1 END, id LIMIT %d",
		descExpr, childExpr, maxSessions+1,
	)
	var rows *sql.Rows
	var err error
	if cols["descriptor"] {
		rows, err = db.Query(query, maxScopeDescriptorLen, agentID)
	} else {
		rows, err = db.Query(query, agentID)
	}
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scopes query failed")
		return nil
	}
	defer rows.Close()
	var out []scopeHead
	for rows.Next() {
		var id int64
		var subID, desc sql.NullString
		var retired sql.NullInt64
		if err := rows.Scan(&id, &subID, &desc, &retired); err != nil {
			diag.AddCount("malformed-timeline-scope", 1, "Paseo timeline scope skipped")
			continue
		}
		sub := strings.TrimSpace(subID.String)
		if id <= 0 || (subID.Valid && sub == "") {
			diag.AddCount("malformed-timeline-scope", 1, "Paseo timeline scope missing identity")
			continue
		}
		if len(out) >= maxSessions {
			diag.AddCount("session-limit-reached", 1, "additional Paseo timeline scopes skipped")
			break
		}
		out = append(out, scopeHead{
			id:           id,
			subagentID:   sub,
			descriptor:   desc.String,
			childRetired: retired.Valid && retired.Int64 != 0,
		})
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline scopes query failed")
	}
	return out
}

func parseScope(
	db *sql.DB,
	rowCols map[string]bool,
	dbPath, agentID, agentExtID, extKey string,
	scope scopeHead,
	provider, model string,
	baseStartMS, baseEndMS int64,
	subAgentID, parentSessionID string,
	promptEligible bool,
	actionSubAgentID string,
	fileMS int64,
	opts sources.ScanOpts,
	diag *sources.Diagnostics,
) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	extID := redact.Cap(redact.Text(extKey), 200)
	if extID == "" {
		return nil
	}
	sessionID := sources.SessionID(slug, extID)
	fallbackMS := minPositive(baseStartMS, baseEndMS, fileMS)
	if fallbackMS <= 0 {
		fallbackMS = fileMS
	}

	rowExpr := "CASE WHEN length(row) <= ? THEN row ELSE NULL END"
	query := fmt.Sprintf(
		"SELECT seq_start, %s, %s, %s, %s, %s FROM timeline_rows WHERE scope_id = ? ORDER BY seq_start LIMIT %d",
		sqlCol(rowCols, "seq_end"),
		sqlCol(rowCols, "retired_by"),
		sqlCol(rowCols, "turn_id"),
		sqlCol(rowCols, "item_type"),
		rowExpr,
		maxRowsPerScope+1,
	)
	rows, err := db.Query(query, maxRowChars, scope.id)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "Paseo timeline rows query failed")
		return nil
	}
	defer rows.Close()

	scanner := sources.NewPromptScanner()
	b := &actionBuilder{
		sessionID:  sessionID,
		sourcePath: dbPath,
		subAgentID: actionSubAgentID,
		diag:       diag,
	}
	sawContent := false
	malformedRows := 0
	oversizedRows := 0
	rowCount := 0
	var minEventMS, maxEventMS int64
	observeTime := func(ms int64) {
		if ms <= 0 {
			return
		}
		if minEventMS == 0 || ms < minEventMS {
			minEventMS = ms
		}
		if ms > maxEventMS {
			maxEventMS = ms
		}
	}
	for rows.Next() {
		rowCount++
		if rowCount > maxRowsPerScope {
			diag.AddCount("parse-limit-reached", 1, "additional Paseo timeline rows skipped")
			break
		}
		var seqStart int64
		var seqEnd, retiredBy sql.NullInt64
		var dbTurnID, itemType, rawRow sql.NullString
		if err := rows.Scan(&seqStart, &seqEnd, &retiredBy, &dbTurnID, &itemType, &rawRow); err != nil {
			malformedRows++
			continue
		}
		if !rawRow.Valid {
			oversizedRows++
			continue
		}
		var row paseoRow
		if err := json.Unmarshal([]byte(rawRow.String), &row); err != nil || row.Item.Type == "" {
			malformedRows++
			continue
		}
		var rawMap map[string]any
		_ = json.Unmarshal([]byte(rawRow.String), &rawMap)
		rowTurnID := firstNonEmpty(row.TurnID, strings.TrimSpace(dbTurnID.String),
			sources.Str(rawMap, "turnId"), sources.Str(rawMap, "turn_id"))
		if types := strings.TrimSpace(itemType.String); types != "" && row.Item.Type != types {
			malformedRows++
			continue
		}
		tsMS := int64(0)
		if strings.TrimSpace(row.Timestamp) != "" {
			tsMS = parseISOMs(row.Timestamp)
			if tsMS <= 0 {
				malformedRows++
				continue
			}
		} else {
			tsMS = fallbackMS
		}
		observeTime(tsMS)
		ts := msToTS(tsMS)

		switch row.Item.Type {
		case "user_message":
			if row.Item.Text != "" || len(row.Item.Images) > 0 {
				sawContent = true
			}
			if promptEligible && !row.Rejected && row.Item.Text != "" && paseoPromptEligible(rawMap, row) {
				if cleaned := strings.TrimSpace(stripPaseoReminders(row.Item.Text)); cleaned != "" &&
					!strings.HasPrefix(cleaned, "<") && !isPaseoSystemText(cleaned) {
					scanner.ScanText(cleaned)
				}
			}
		case "assistant_message", "reasoning":
			sawContent = true
		case "error", "notification":
			sawContent = true
		case "tool_call":
			sawContent = true
			emitToolCallRow(b, row, rawMap, ts, tsMS, rowTurnID)
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("read-error", 1, "Paseo timeline row stream ended early")
	}
	if malformedRows > 0 {
		diag.AddCount("malformed-event-row", malformedRows, "malformed Paseo timeline events skipped")
	}
	if oversizedRows > 0 {
		diag.AddCount("parse-limit-reached", oversizedRows, "oversized Paseo timeline events skipped")
	}
	if !sawContent && len(b.actions) == 0 && scanner.Hits() == nil {
		return nil
	}

	startMS := minPositive(baseStartMS, minEventMS, fallbackMS)
	if startMS <= 0 {
		diag.AddCount("malformed-event-row", 1, "Paseo session timestamp missing")
		return nil
	}
	endMS := maxPositive(baseEndMS, maxEventMS, startMS)
	if endMS < startMS {
		endMS = startMS
	}
	if opts.SinceMillis > 0 && endMS < opts.SinceMillis {
		return nil
	}
	startedAt, endedAt := msToTS(startMS), msToTS(endMS)

	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               endedAt,
		ModelProvider:    redact.Cap(redact.Text(providerOrDefault(provider)), 200),
		ModelSlug:        redact.Cap(redact.Text(model), 200),
		InputTokens:      0,
		OutputTokens:     0,
		CacheReadTokens:  0,
		CacheWriteTokens: 0,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: extID,
		Attribution:       opts.Attribution,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     scanner.Hits(),
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(redact.Text(subAgentID), 200)
	}
	if parentSessionID != "" {
		sess.ParentSessionID = parentSessionID
	}
	return sess
}

var paseoReminderBlocks = []string{
	"system-reminder", "system_reminder", "system-notification", "system_notification",
	"system-alert", "system_alert", "local-command", "local-command-stdout", "local-command-stderr",
	"command-name", "command-message", "command-args", "environment_context",
	"environment_details", "environment-details", "user_info", "rules", "git_status",
	"attached_files", "memory", "context", "summary", "conversation_summary",
	"agent_skills", "custom_subagents", "mcp", "repository_info", "project_layout",
	"files", "folders", "external_links", "skill", "skills", "timestamp",
}

func paseoTruthy(v any) bool {
	switch x := v.(type) {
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
		return x != 0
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

func paseoPromptMapEligible(m map[string]any) bool {
	if m == nil {
		return true
	}
	if v, exists := m["visibility"]; exists && v != nil {
		if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated",
		"rejected", "userRejected", "user_rejected",
	} {
		if paseoTruthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !paseoTruthy(v) {
			return false
		}
	}
	for _, key := range []string{"sender", "fromAgent", "from_agent"} {
		if v, exists := m[key]; exists && v != nil {
			return false
		}
	}
	for _, key := range []string{"hookEventName", "hookStatus", "hook_event_name", "hook_status"} {
		if strings.TrimSpace(sources.Str(m, key)) != "" {
			return false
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
	for _, key := range []string{"metadata", "meta"} {
		if sub := sources.Sub(m, key); sub != nil && !paseoPromptMapEligible(sub) {
			return false
		}
	}
	for _, key := range []string{"source", "sourceKind", "source_kind", "origin", "kind", "originKind"} {
		if s := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); s != "" {
			switch s {
			case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected", "plugin", "runtime", "runtime-context",
				"rules", "compaction", "fork", "assistant", "planner":
				return false
			}
		}
	}
	if src := sources.Sub(m, "source"); src != nil {
		if !paseoPromptMapEligible(src) {
			return false
		}
	}
	if author := sources.Sub(m, "author"); author != nil {
		for _, key := range []string{"kind", "type", "role"} {
			switch strings.ToLower(strings.TrimSpace(sources.Str(author, key))) {
			case "agent", "assistant", "system", "subagent", "automation", "bot", "tool", "hook":
				return false
			}
		}
	}
	return true
}

func paseoPromptEligible(rawRow map[string]any, row paseoRow) bool {
	if row.Rejected {
		return false
	}
	if !paseoPromptMapEligible(rawRow) {
		return false
	}
	if rawRow != nil {
		if item := sources.Sub(rawRow, "item"); item != nil && !paseoPromptMapEligible(item) {
			return false
		}
	}
	return true
}

func stripPaseoReminders(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		trimmed := strings.TrimLeft(low, " \t\r\n")
		if trimmed == "" {
			return ""
		}
		if strings.HasPrefix(trimmed, "[request interrupted") {
			return ""
		}
		offset := len(low) - len(trimmed)
		bestIdx := -1
		bestName := ""
		for _, name := range paseoReminderBlocks {
			open := "<" + name
			idx := strings.Index(low[offset:], open)
			if idx < 0 {
				continue
			}
			idx += offset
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

func isPaseoSystemText(text string) bool {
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

// ── action builder ──────────────────────────────────────────────────

type paseoOutcomeResult struct {
	exitCode   *int
	duration   *int64
	decision   string
	emitResult bool
}

type toolCallSpec struct {
	toolName   string
	normalized string
	input      string
	callID     string
	turnID     string
	status     string
	ts         string
	outcome    paseoOutcomeResult
}

type paseoCallState struct {
	toolName      string
	normalized    string
	kind          string
	class         string
	callID        string
	turnID        string
	ts            string
	emittedResult bool
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	subAgentID    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
	seenCalls     map[string]*paseoCallState
}

func (b *actionBuilder) ensureCapacity() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitReported {
		if b.diag != nil {
			b.diag.AddCount("parse-limit-reached", 1, "additional Paseo actions skipped")
		}
		b.limitReported = true
	}
	return false
}

func (b *actionBuilder) sourceRef() *contract.SourceRef {
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *actionBuilder) emit(spec toolCallSpec) {
	callID := strings.TrimSpace(spec.callID)
	if callID == "" {
		b.callSeq++
		callID = "paseo:call:" + strconv.Itoa(b.callSeq)
	}
	callID = redact.Cap(redact.Text(callID), 200)
	key := strings.ToLower(strings.TrimSpace(callID))
	if b.seenCalls == nil {
		b.seenCalls = map[string]*paseoCallState{}
	}
	if state, ok := b.seenCalls[key]; ok {
		if state.emittedResult || !spec.outcome.emitResult {
			return
		}
		b.emitResult(state, spec.outcome, spec.ts)
		return
	}
	b.toolCalls++
	toolName := redact.Cap(redact.Text(spec.toolName), 200)
	if toolName == "" {
		toolName = redact.Cap(redact.Text(spec.normalized), 200)
	}
	kind, class, input, signals := sources.Classify(spec.normalized, spec.input)
	state := &paseoCallState{
		toolName: toolName, normalized: spec.normalized, kind: kind, class: class,
		callID: callID, turnID: spec.turnID, ts: spec.ts,
	}
	// Reserve the key even if the action cap prevents emitting the call.
	b.seenCalls[key] = state
	if !b.ensureCapacity() {
		state.emittedResult = true
		return
	}
	call := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "events", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          spec.ts,
		ToolName:    toolName,
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  callID,
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
	}
	if spec.turnID = strings.TrimSpace(spec.turnID); spec.turnID != "" {
		call.TurnID = redact.Cap(redact.Text(spec.turnID), 200)
		state.turnID = spec.turnID
	}
	if b.subAgentID != "" {
		call.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if kind == "fetch" {
		call.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		call.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, call)
	b.seq++
	if spec.outcome.emitResult {
		b.emitResult(state, spec.outcome, spec.ts)
	}
}

func (b *actionBuilder) emitResult(state *paseoCallState, outcome paseoOutcomeResult, ts string) {
	if state == nil || state.emittedResult {
		return
	}
	if !b.ensureCapacity() {
		state.emittedResult = true
		return
	}
	eventType := "tool.result"
	if state.kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "events", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   state.toolName,
		Kind:       state.kind,
		ToolClass:  state.class,
		EventType:  eventType,
		ToolCallID: state.callID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   outcome.decision,
	}
	if state.turnID != "" {
		result.TurnID = redact.Cap(redact.Text(state.turnID), 200)
	}
	if b.subAgentID != "" {
		result.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if outcome.exitCode != nil {
		v := clampPaseoInt32(*outcome.exitCode)
		if v != nil {
			result.ExitCode = v
		}
	}
	if outcome.duration != nil && *outcome.duration >= 0 && *outcome.duration <= maxDurationMS {
		v := *outcome.duration
		result.DurationMS = &v
	}
	b.actions = append(b.actions, result)
	state.emittedResult = true
	b.seq++
}

func clampPaseoInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func paseoMapAt(arr []any, index int) map[string]any {
	if index < 0 || index >= len(arr) {
		return nil
	}
	m, _ := arr[index].(map[string]any)
	return m
}

func emitToolCallRow(b *actionBuilder, row paseoRow, rawMap map[string]any, ts string, tsMS int64, turnID string) {
	item := row.Item
	var detail paseoToolDetail
	detailParsed := false
	if len(item.Detail) > 0 && string(item.Detail) != "null" {
		if err := json.Unmarshal(item.Detail, &detail); err == nil {
			detailParsed = true
		}
	}
	if !detailParsed {
		detail = paseoToolDetail{Type: "unknown"}
	}
	var detailRaw map[string]any
	if len(item.Detail) > 0 && string(item.Detail) != "null" {
		_ = json.Unmarshal(item.Detail, &detailRaw)
	}
	itemRaw := sources.Sub(rawMap, "item")
	detailType := strings.ToLower(strings.TrimSpace(detail.Type))
	if detailType == "" {
		detailType = "unknown"
	}
	status := strings.ToLower(strings.TrimSpace(item.Status))
	rawName := strings.TrimSpace(item.Name)
	if rawName == "" && item.MCP != nil {
		rawName = firstNonEmpty(item.MCP.Tool, item.MCP.Server, "mcp")
	}
	if rawName == "" {
		rawName = firstNonEmpty(detailType, "tool")
	}
	if detailType == "worktree_setup" && len(detail.Commands) > 0 {
		var rawCommands []any
		if detailRaw != nil {
			rawCommands, _ = detailRaw["commands"].([]any)
		}
		for index, command := range detail.Commands {
			cmdStatus := strings.ToLower(strings.TrimSpace(command.Status))
			cmdRaw := paseoMapAt(rawCommands, index)
			var cmdDuration *int64
			if command.DurationMs != nil {
				v := *command.DurationMs
				cmdDuration = &v
			}
			cmdText := command.Log
			outcome := inspectPaseoOutcome(paseoOutcomeInput{
				status: cmdStatus, normalizedName: "bash", tsMS: tsMS, text: cmdText,
				explicitExit: command.ExitCode, durationMS: cmdDuration,
				maps: []map[string]any{cmdRaw},
			})
			suffix := command.Index
			if suffix <= 0 {
				suffix = index + 1
			}
			callID := redact.Cap(redact.Text(strings.TrimSpace(item.CallID)), 200)
			if callID == "" {
				callID = "paseo-worktree"
			}
			callID = fmt.Sprintf("%s:command:%d", callID, suffix)
			b.emit(toolCallSpec{
				toolName:   firstNonEmpty(rawName, "bash"),
				normalized: "bash",
				input:      command.Command,
				callID:     callID,
				turnID:     turnID,
				status:     cmdStatus,
				ts:         ts,
				outcome:    outcome,
			})
		}
		return
	}

	normalizedName := paseoToolNormalizedName(detailType, detail, rawName, item.MCP)
	input := paseoToolInput(detailType, detail, normalizedName, rawName, detailRaw, itemRaw, rawMap)
	outcome := inspectPaseoOutcome(paseoOutcomeInput{
		status: status, normalizedName: normalizedName, tsMS: tsMS, text: detail.Output,
		explicitExit: detail.ExitCode, durationMS: detail.DurationMs, durationSeconds: detail.DurationSeconds,
		maps: []map[string]any{rawMap, itemRaw, detailRaw},
	})
	b.emit(toolCallSpec{
		toolName:   rawName,
		normalized: normalizedName,
		input:      input,
		callID:     item.CallID,
		turnID:     turnID,
		status:     status,
		ts:         ts,
		outcome:    outcome,
	})
}

func paseoToolNormalizedName(detailType string, detail paseoToolDetail, rawName string, mcp *paseoMCP) string {
	if mcp != nil && (strings.TrimSpace(mcp.Server) != "" || strings.TrimSpace(mcp.Tool) != "") {
		server := strings.TrimSpace(mcp.Server)
		tool := strings.TrimSpace(mcp.Tool)
		if server == "" {
			server = "mcp"
		}
		if tool == "" {
			tool = firstNonEmpty(rawName, "tool")
		}
		return "mcp__" + server + "__" + tool
	}
	switch detailType {
	case "shell":
		return "bash"
	case "read":
		return "read"
	case "edit":
		return "edit"
	case "write":
		return "write"
	case "search":
		if strings.EqualFold(detail.ToolName, "web_search") {
			return "web_fetch"
		}
		return firstNonEmpty(detail.ToolName, "search")
	case "fetch":
		return "web_fetch"
	case "sub_agent":
		return "subagent"
	case "worktree_setup":
		return "bash"
	default:
		return firstNonEmpty(rawName, detailType, "tool")
	}
}

// ── safe scalar inputs ──────────────────────────────────────────────

var paseoMCPInputKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

var paseoSafeInputKeys = []string{
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"notebook_path", "notebookPath", "target_file", "targetFile", "source_path",
	"destination_path", "url", "uri", "query", "queries", "pattern", "patterns",
	"regex", "glob", "glob_pattern", "globPattern", "filePattern", "include",
	"search_term", "searchTerm", "description", "title", "name", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId",
	"capability", "skill", "mode", "operation", "server", "serverName", "tool",
	"tool_name", "toolName", "resource", "resource_uri",
}

var paseoCommandKeys = []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv", "script"}

func paseoStringScalar(v any) string {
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
			if s := paseoStringScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func paseoArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case json.RawMessage:
		return paseoArgsMap(string(x))
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, `"`) {
			var decoded string
			if json.Unmarshal([]byte(trimmed), &decoded) == nil {
				return paseoArgsMap(decoded)
			}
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

func paseoQuestionValue(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		for _, item := range x {
			if s := paseoQuestionValue(item); s != "" {
				return s
			}
		}
	case map[string]any:
		for _, key := range []string{"question", "header", "title", "text", "name", "description"} {
			if s := paseoQuestionValue(x[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

func paseoQuestionInput(args map[string]any) string {
	for _, key := range []string{"questions", "questionnaire"} {
		if s := paseoQuestionValue(args[key]); s != "" {
			return s
		}
	}
	for _, key := range []string{"question", "title", "name", "description"} {
		if s := paseoStringScalar(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func paseoMCPInput(args map[string]any) string {
	for _, container := range []string{"arguments", "args", "params", "input"} {
		if nested, _ := paseoArgsMap(args[container]); nested != nil {
			for _, key := range paseoMCPInputKeys {
				if s := paseoStringScalar(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range paseoMCPInputKeys {
		if s := paseoStringScalar(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func paseoHasPrefixLower(s, prefix string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), prefix)
}

func paseoToolInput(detailType string, detail paseoToolDetail, normalizedName, rawName string, detailRaw, itemRaw, rawRow map[string]any) string {
	lowerNorm := strings.ToLower(strings.TrimSpace(normalizedName))
	lowerRaw := strings.ToLower(strings.TrimSpace(rawName))
	if strings.Contains(lowerRaw, "patch") || strings.Contains(lowerNorm, "patch") {
		if s := paseoToolInputFromArgs(normalizedName, rawName, detail.Input); s != "" {
			return s
		}
		if p := strings.TrimSpace(detail.FilePath); p != "" {
			return p
		}
	}
	isMCP := strings.HasPrefix(lowerNorm, "mcp") || strings.HasPrefix(lowerRaw, "mcp") || strings.Contains(lowerRaw, "mcptool")
	if isMCP {
		if detail.Input != nil {
			if args, _ := paseoArgsMap(detail.Input); args != nil {
				if s := paseoMCPInput(args); s != "" {
					return s
				}
			}
		}
		if detail.Query != "" {
			return strings.TrimSpace(detail.Query)
		}
		if detail.FilePath != "" {
			return strings.TrimSpace(detail.FilePath)
		}
		if detail.URL != "" {
			return strings.TrimSpace(detail.URL)
		}
		if detail.Description != "" {
			return strings.TrimSpace(detail.Description)
		}
		return ""
	}
	switch detailType {
	case "shell":
		return strings.TrimSpace(detail.Command)
	case "read", "edit", "write":
		if p := strings.TrimSpace(detail.FilePath); p != "" {
			return p
		}
		for _, path := range detail.FilePaths {
			if strings.TrimSpace(path) != "" {
				return strings.TrimSpace(path)
			}
		}
		return ""
	case "search":
		if q := strings.TrimSpace(detail.Query); q != "" {
			return q
		}
		for _, path := range detail.FilePaths {
			if strings.TrimSpace(path) != "" {
				return strings.TrimSpace(path)
			}
		}
		return ""
	case "fetch":
		return strings.TrimSpace(detail.URL)
	case "sub_agent":
		return firstNonEmpty(detail.Description, detail.SubAgentType, detail.ChildSessionID)
	case "worktree_setup":
		return firstNonEmpty(detail.BranchName, detail.WorktreePath)
	case "plain_text":
		return strings.TrimSpace(detail.Label)
	case "plan":
		return strings.TrimSpace(detail.Label)
	default:
		return paseoToolInputFromArgs(normalizedName, rawName, detail.Input)
	}
}

func paseoToolInputFromArgs(normalizedName, rawName string, raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(rawName))
	norm := strings.ToLower(strings.TrimSpace(normalizedName))
	args, rawString := paseoArgsMap(string(raw))
	isMCP := strings.HasPrefix(norm, "mcp") || strings.HasPrefix(lower, "mcp") || strings.Contains(lower, "mcptool")
	if isMCP {
		if args != nil {
			return paseoMCPInput(args)
		}
		return ""
	}
	isPatch := lower == "apply_patch" || lower == "applypatch" || lower == "patch" || strings.Contains(lower, "patch")
	if isPatch {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := paseoStringScalar(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patch_text", "patchText", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return extractPatchPath(rawString)
	}
	isQuestion := strings.Contains(lower, "question") || strings.Contains(lower, "ask") ||
		strings.Contains(norm, "question") || strings.Contains(norm, "ask")
	if isQuestion && args != nil {
		if s := paseoQuestionInput(args); s != "" {
			return s
		}
	}
	isShell := norm == "bash" || lower == "bash" || lower == "shell" || lower == "run_command" ||
		lower == "runcommand" || lower == "exec" || lower == "exec_command" || lower == "terminal"
	if args == nil {
		if rawString == "" {
			return ""
		}
		if isShell {
			return rawString
		}
		switch norm {
		case "read", "grep", "glob", "search", "webfetch", "web_fetch", "fetchurl", "fetch", "websearch":
			return rawString
		default:
			return ""
		}
	}
	if isShell {
		for _, key := range paseoCommandKeys {
			if s := paseoCommandValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := paseoStringScalar(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read", "write", "edit":
		return get("path", "paths", "file_path", "filePath", "absolute_path", "absolutePath", "notebook_path", "notebookPath", "target_file", "targetFile")
	case "grep", "search":
		return get("pattern", "patterns", "query", "queries", "regex", "path", "directory", "target_directory")
	case "glob":
		return get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory")
	case "webfetch", "web_fetch", "fetchurl", "websearch":
		if strings.Contains(lower, "search") {
			return get("search_term", "searchTerm", "query", "queries", "url", "uri")
		}
		return get("url", "uri", "query", "queries")
	case "subagent", "task", "agent":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	}
	for _, key := range paseoSafeInputKeys {
		if s := paseoStringScalar(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func paseoCommandValue(v any) string {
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

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ", "*** Move to File: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

// ── outcome inspection ──────────────────────────────────────────────

type paseoOutcomeState struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	success          bool
	metaStartMS      int64
	metaFinishMS     int64
}

type paseoOutcomeInput struct {
	status          string
	normalizedName  string
	tsMS            int64
	text            string
	explicitExit    *int
	durationMS      *int64
	durationSeconds *float64
	maps            []map[string]any
}

func paseoStatusString(raw any) string {
	switch x := raw.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s := strings.TrimSpace(sources.Str(x, key)); s != "" {
				return s
			}
		}
	}
	return ""
}

func (o *paseoOutcomeState) applyStatusString(s string) {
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
	case strings.Contains(l, "acknowledg"), l == "ack":
		o.ack = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"), strings.Contains(l, "inprogress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"), strings.Contains(l, "queued"),
		strings.Contains(l, "waiting"), strings.Contains(l, "started"):
		o.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"), l == "ok":
		o.success = true
	}
}

func paseoInt64(v any) (int64, bool) {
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
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			return int64(f), true
		}
	}
	return 0, false
}

func paseoFloat(v any) (float64, bool) {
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

func paseoTimeMS(v any) int64 {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UnixMilli()
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			if f > 1e11 {
				return int64(math.Round(f))
			}
			if f > 0 {
				return int64(math.Round(f * 1000))
			}
		}
	case float64:
		if x > 1e11 {
			return int64(math.Round(x))
		}
		if x > 0 {
			return int64(math.Round(x * 1000))
		}
	case int:
		if x > 0 {
			return int64(x)
		}
	case int64:
		if x > 0 {
			return x
		}
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return paseoTimeMS(f)
		}
	}
	return 0
}

func paseoSkipOutcomeKey(norm string) bool {
	switch norm {
	case "content", "input", "arguments", "args", "prompt", "text", "old", "new",
		"oldstring", "newstring", "oldtext", "newtext", "stdout", "stderr", "log",
		"patch", "diff", "output", "result", "commands":
		return true
	}
	return false
}

func applyPaseoOutcomeMap(m map[string]any, o *paseoOutcomeState, depth int) {
	if m == nil || o == nil || depth > 6 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw := m[k]
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
		if strings.HasPrefix(norm, "elapsed") {
			if strings.Contains(norm, "second") {
				if f, ok := paseoFloat(raw); ok && f >= 0 {
					if ms := int64(math.Round(f * 1000)); ms >= 0 && ms <= maxDurationMS {
						dv := ms
						o.explicitDuration = &dv
					}
				}
			} else if n, ok := paseoInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			} else if f, ok := paseoFloat(raw); ok && f >= 0 {
				if ms := int64(math.Round(f)); ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
			continue
		}
		switch norm {
		case "exitcode", "exitstatus", "returncode", "exit":
			if n, ok := paseoInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				o.explicitExit = &cv
			}
		case "durationms", "duration", "elapsedms", "elapsed", "totaldurationms", "latencyms":
			if n, ok := paseoInt64(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				o.explicitDuration = &dv
			}
		case "durationseconds", "elapsedseconds", "walltimeseconds", "walltime":
			if f, ok := paseoFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					dv := ms
					o.explicitDuration = &dv
				}
			}
		case "iserror", "haserror":
			if paseoTruthy(raw) {
				o.hasError = true
			}
		case "error":
			if paseoTruthy(raw) || sources.Sub(m, k) != nil {
				o.hasError = true
			}
		case "success":
			if b, ok := raw.(bool); ok {
				if !b {
					o.hasError = true
				} else {
					o.success = true
				}
			}
		case "userrejected", "rejected", "declined", "denied", "permissiondenied":
			if paseoTruthy(raw) || sources.Sub(m, k) != nil {
				o.denied = true
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if paseoTruthy(raw) {
				o.cancelled = true
			}
		case "timedout", "timeout":
			if paseoTruthy(raw) || sources.Sub(m, k) != nil {
				o.timedOut = true
			}
		case "background", "isbackground", "backgrounded", "runinbackground":
			if paseoTruthy(raw) {
				o.background = true
			}
		case "inprogress", "running":
			if paseoTruthy(raw) {
				o.inProgress = true
			}
		case "acknowledgementtype", "acknowledgmenttype", "acktype":
			if s := paseoStatusString(raw); s != "" {
				o.ack = true
				o.applyStatusString(s)
			}
		case "status", "outcome", "state":
			if s := paseoStatusString(raw); s != "" {
				o.applyStatusString(s)
			}
		case "code", "name", "reason":
			if s, ok := raw.(string); ok {
				l := strings.ToLower(s)
				if strings.Contains(l, "denied") || strings.Contains(l, "deny") ||
					strings.Contains(l, "rejected") || strings.Contains(l, "declined") {
					o.denied = true
				}
				if strings.Contains(l, "timedout") || strings.Contains(l, "timed_out") || strings.Contains(l, "timeout") {
					o.timedOut = true
				}
				if strings.Contains(l, "cancel") || strings.Contains(l, "abort") || strings.Contains(l, "interrupt") {
					o.cancelled = true
				}
			}
		case "startedat", "starttime", "startedatms", "startms", "starttimems", "starttimestamp", "start":
			if ms := paseoTimeMS(raw); ms > 0 {
				o.metaStartMS = ms
			}
		case "finishedat", "endtime", "finishedatms", "endms", "completedat", "completedatms",
			"finishedtimems", "endtimems", "endtimestamp", "finished":
			if ms := paseoTimeMS(raw); ms > 0 {
				o.metaFinishMS = ms
			}
		}
		if depth >= 6 || paseoSkipOutcomeKey(norm) {
			continue
		}
		switch v := raw.(type) {
		case map[string]any:
			applyPaseoOutcomeMap(v, o, depth+1)
		case []any:
			for _, item := range v {
				if sub, ok := item.(map[string]any); ok {
					applyPaseoOutcomeMap(sub, o, depth+1)
				}
			}
		}
	}
}

func paseoOutcomeText(base map[string]any, extra string, startMS, finishMS *int64) string {
	var b strings.Builder
	if extra != "" {
		b.WriteString(extra)
		if b.Len() >= maxResultText {
			return b.String()[:maxResultText]
		}
		b.WriteByte('\n')
	}
	var appendText func(v any, depth int)
	appendText = func(v any, depth int) {
		if v == nil || depth > 5 || b.Len() >= maxResultText {
			return
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(x)
			}
		case map[string]any:
			for _, key := range []string{"error", "error_message", "errorMessage", "message", "reason", "detail", "stderr", "stdout"} {
				if val, exists := x[key]; exists {
					appendText(val, depth+1)
					if b.Len() >= maxResultText {
						return
					}
				}
			}
		}
	}
	if base != nil {
		for _, key := range []string{"error", "error_message", "errorMessage", "message", "stderr", "stdout", "result"} {
			if val, exists := base[key]; exists {
				appendText(val, 0)
				if b.Len() >= maxResultText {
					return b.String()[:maxResultText]
				}
			}
		}
	}
	if startMS != nil || finishMS != nil {
		_ = startMS
		_ = finishMS
	}
	if b.Len() > maxResultText {
		return b.String()[:maxResultText]
	}
	return b.String()
}

func inspectPaseoOutcome(in paseoOutcomeInput) paseoOutcomeResult {
	var st paseoOutcomeState
	if in.explicitExit != nil {
		v := *in.explicitExit
		st.explicitExit = &v
	}
	if in.durationMS != nil && *in.durationMS >= 0 && *in.durationMS <= maxDurationMS {
		v := *in.durationMS
		st.explicitDuration = &v
	}
	if in.durationSeconds != nil && *in.durationSeconds >= 0 {
		ms := int64(math.Round(*in.durationSeconds * 1000))
		if ms >= 0 && ms <= maxDurationMS {
			st.explicitDuration = &ms
		}
	}
	for _, m := range in.maps {
		applyPaseoOutcomeMap(m, &st, 0)
	}
	var textBuilder strings.Builder
	textBuilder.WriteString(in.text)
	for _, m := range in.maps {
		if extra := paseoOutcomeText(m, "", nil, nil); extra != "" {
			if textBuilder.Len() >= maxResultText {
				break
			}
			textBuilder.WriteByte('\n')
			remaining := maxResultText - textBuilder.Len()
			if len(extra) > remaining {
				extra = extra[:remaining]
			}
			textBuilder.WriteString(extra)
		}
	}
	text := textBuilder.String()
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			applyPaseoOutcomeMap(obj, &st, 0)
		}
	}
	if strings.TrimSpace(in.status) != "" {
		st.applyStatusString(in.status)
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"denied by the user", "the user has denied", "user denied", "request was rejected",
		"user denied permission",
	} {
		if strings.Contains(lower, marker) {
			st.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:", "timed out", "timeout"} {
		if strings.Contains(lower, marker) {
			st.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		"cancelled", "canceled", "aborted",
	} {
		if strings.Contains(lower, marker) {
			st.cancelled = true
			break
		}
	}
	for _, marker := range []string{"background shell started", "moved to background", "running in background", "backgrounded", "background job", "in background"} {
		if strings.Contains(lower, marker) {
			st.background = true
			break
		}
	}
	for _, marker := range []string{"still running", "in progress", "acknowledg", "command accepted", "job started", "pending", "queued", "waiting"} {
		if strings.Contains(lower, marker) {
			if strings.Contains(lower, "acknowledg") || strings.Contains(lower, "accepted") || strings.Contains(lower, "started") {
				st.ack = true
			} else {
				st.inProgress = true
			}
			break
		}
	}
	normalizedLower := strings.ToLower(strings.TrimSpace(in.normalizedName))
	kind, _, _, _ := sources.Classify(normalizedLower, "")
	isBash := kind == "bash"
	var exit *int
	if st.explicitExit != nil {
		if v := clampPaseoInt32(*st.explicitExit); v != nil {
			exit = v
		}
	} else if st.denied {
		v := 1
		exit = &v
	} else if st.timedOut || st.cancelled || st.background || st.inProgress || st.ack {
		exit = nil
	} else if isBash {
		if code, ok := paseoExitCodeFromText(text); ok {
			v := code
			exit = &v
		} else if paseoNoExitAcknowledgement(lower) {
			exit = nil
		} else if st.hasError {
			v := 1
			exit = &v
		} else if st.success || strings.TrimSpace(in.status) == "" {
			v := 0
			exit = &v
		}
	} else if st.hasError {
		v := 1
		exit = &v
	}
	duration := st.explicitDuration
	if duration == nil && st.metaStartMS > 0 {
		finish := st.metaFinishMS
		if finish <= 0 {
			finish = in.tsMS
		}
		if finish > st.metaStartMS && finish-st.metaStartMS <= maxDurationMS {
			d := finish - st.metaStartMS
			duration = &d
		}
	}
	decision := ""
	if st.denied {
		decision = "deny"
	}
	terminal := false
	switch strings.ToLower(strings.TrimSpace(in.status)) {
	case "completed", "complete", "success", "succeeded", "ok", "done", "finished",
		"failed", "failure", "error", "canceled", "cancelled", "aborted", "interrupted",
		"timeout", "timed_out", "timedout", "denied", "rejected", "declined",
		"background", "backgrounded", "acknowledged", "acknowledgement", "ack", "accepted", "stopped",
		"in_progress", "in-progress", "inprogress":
		terminal = true
	}
	emitResult := terminal || st.denied || st.timedOut || st.cancelled || st.background ||
		st.hasError || st.ack || st.success || st.explicitExit != nil || st.explicitDuration != nil
	return paseoOutcomeResult{exitCode: exit, duration: duration, decision: decision, emitResult: emitResult}
}

func paseoNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"exit code: <undefined", "exit status: <undefined", "exit code: undefined",
		"exit status: undefined", "took longer than expected", "unknown exit code",
		"in progress", "still running", "acknowledg", "command accepted",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

var paseoExitCodeRe = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code|exit code is)\s*[:=]?\s*(-?\d+)`)

func paseoExitCodeFromText(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := paseoExitCodeRe.FindAllStringSubmatch(text, -1)
	if len(matches) > 0 {
		last := matches[len(matches)-1]
		if len(last) == 2 {
			if code, err := strconv.Atoi(strings.TrimSpace(last[1])); err == nil &&
				code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil && obj != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode", "exit"} {
				if raw, ok := obj[key]; ok && raw != nil {
					if n, ok := paseoInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
						return int(n), true
					}
				}
			}
		}
	}
	return 0, false
}
