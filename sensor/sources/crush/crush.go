// Package crush reads Crush per-project SQLite session stores (crush.db).
//
// The global projects.json registry (in Crush's data directory: XDG data home
// or ~/.local/share/crush on Unix, %LOCALAPPDATA%/crush on Windows, with
// CRUSH_GLOBAL_DATA/XDG_DATA_HOME overrides) maps each project path to its
// data_dir. Every project's crush.db has a sessions table (usage rollups and
// parent_session_id lineage) and a messages table whose JSON parts array holds
// text, reasoning, tool_call, tool_result, and shell_command entries. Schemas
// drift across Crush migrations, so columns are discovered dynamically.
//
// Prompt-secret scanning is limited to visible user prompt text from ordinary
// user messages (hidden text, context, summaries, subagent reports, tool
// results, reasoning, and shell output are never scanned).
package crush

import (
	"database/sql"
	"encoding/json"
	"fmt"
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

const slug = "crush"

const (
	maxProjectsJSONBytes = 4 * 1024 * 1024
	maxProjectDBs        = 200
	maxSessionsPerDB     = 2000
	maxMessagesPerSess   = 5000
	maxActions           = 5000
	maxDurationMS        = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("crush.projects") != "" }

type projectEntry struct {
	Path    string `json:"path"`
	DataDir string `json:"data_dir"`
}

type projectsFile struct {
	Projects []projectEntry `json:"projects"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seenDBs := map[string]bool{}
	seenSessions := map[string]bool{}
	for _, registryPath := range paths.ResolveAll("crush.projects") {
		entries := readProjects(registryPath, opts.Diagnostics)
		scannedDBs := 0
		for _, entry := range entries {
			dbPath := resolveProjectDB(entry)
			if dbPath == "" {
				opts.Diagnostics.AddCount("malformed-project-entry", 1, "crush project entry missing path/data_dir")
				continue
			}
			key := filepath.Clean(dbPath)
			if seenDBs[key] {
				continue
			}
			if scannedDBs >= maxProjectDBs {
				opts.Diagnostics.AddCount("project-limit-reached", 1, "additional crush project stores skipped")
				break
			}
			seenDBs[key] = true
			scannedDBs++
			out = append(out, scanDB(key, opts, seenSessions)...)
		}
	}
	return out, nil
}

func readProjects(fp string, diag *sources.Diagnostics) []projectEntry {
	data, err := sources.ReadFileBounded(fp, maxProjectsJSONBytes)
	if err != nil {
		diag.AddCount("projects-file-unreadable", 1, "crush projects.json could not be read")
		return nil
	}
	var list projectsFile
	if err := json.Unmarshal(data, &list); err != nil {
		diag.AddCount("malformed-projects-json", 1, "crush projects.json is malformed")
		return nil
	}
	return list.Projects
}

func resolveProjectDB(e projectEntry) string {
	projectPath := strings.TrimSpace(e.Path)
	dataDir := strings.TrimSpace(e.DataDir)
	if dataDir == "" {
		if projectPath == "" {
			return ""
		}
		dataDir = filepath.Join(projectPath, ".crush")
	} else if !filepath.IsAbs(dataDir) {
		if projectPath == "" {
			return ""
		}
		dataDir = filepath.Join(projectPath, dataDir)
	}
	return filepath.Join(filepath.Clean(dataDir), "crush.db")
}

func scanDB(dbPath string, opts sources.ScanOpts, seenSessions map[string]bool) []contract.Session {
	if info, err := os.Lstat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil // stale registry entry
		}
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "crush.db could not be opened")
		return nil
	} else if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "crush.db could not be opened")
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "crush.db could not be opened")
		return nil
	}
	defer cleanup()

	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "crush sessions table unavailable")
		return nil
	}
	messageCols, err := tableColumns(db, "messages")
	if err != nil || len(messageCols) == 0 {
		messageCols = nil
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "crush messages table unavailable")
	}

	sessionQuery := buildSessionsQuery(sessionCols)
	messageQuery := ""
	if len(messageCols) > 0 {
		messageQuery = buildMessagesQuery(messageCols)
	}
	rows, err := db.Query(sessionQuery)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "crush sessions query failed")
		return nil
	}
	defer rows.Close()

	var out []contract.Session
	malformedSessions, malformedParts := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-row", malformedSessions, "crush session rows skipped")
		opts.Diagnostics.AddCount("malformed-message-parts", malformedParts, "crush message parts skipped")
	}()
	for rows.Next() {
		var id string
		var createdRaw, updatedRaw any
		var promptTokens, completionTokens int64
		var parentID string
		if err := rows.Scan(
			&id, &createdRaw, &updatedRaw, &promptTokens, &completionTokens, &parentID,
		); err != nil {
			malformedSessions++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformedSessions++
			continue
		}
		if seenSessions[id] {
			continue
		}
		if promptTokens < 0 {
			promptTokens = 0
		}
		if completionTokens < 0 {
			completionTokens = 0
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
		fallbackTS := updatedTS
		if fallbackTS == "" {
			fallbackTS = startedTS
		}
		ms := scanMessages(db, messageQuery, id, sessionID, fallbackTS, opts.Diagnostics)
		malformedParts += ms.malformed
		if startedTS == "" {
			startedTS = ms.firstTS
		}
		if updatedTS == "" {
			updatedTS = ms.lastTS
		}
		if ms.lastTS > updatedTS {
			updatedTS = ms.lastTS
		}
		if startedTS == "" {
			startedTS = updatedTS
		}
		if updatedTS == "" {
			updatedTS = startedTS
		}
		if startedTS == "" {
			malformedSessions++
			continue
		}
		if promptTokens == 0 && completionTokens == 0 && len(ms.actions) == 0 && len(ms.prompts) == 0 {
			continue
		}
		providerName := redact.Cap(strings.TrimSpace(ms.modelProvider), 200)
		modelSlug := redact.Cap(strings.TrimSpace(ms.modelSlug), 200)
		toolCount := ms.toolCalls
		sess := contract.Session{
			SessionID:         sessionID,
			ExternalSessionID: redact.Cap(id, 200),
			Attribution:       opts.Attribution,
			StartedAt:         startedTS,
			EndedAt:           updatedTS,
			Turns: []contract.Turn{{
				TurnID:        "session_rollup",
				TS:            updatedTS,
				ModelProvider: providerName,
				ModelSlug:     modelSlug,
				InputTokens:   promptTokens,
				OutputTokens:  completionTokens,
				ToolCallCount: &toolCount,
			}},
			Actions:       ms.actions,
			PromptSecrets: ms.prompts,
		}
		if parent := strings.TrimSpace(parentID); parent != "" {
			sess.ParentSessionID = sources.SessionID(slug, parent)
		}
		seenSessions[id] = true
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "crush sessions scan ended early")
	}
	return out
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

func pickCol(cols map[string]bool, names ...string) string {
	for _, n := range names {
		if cols[n] {
			return n
		}
	}
	return ""
}

func textExpr(cols map[string]bool, names ...string) string {
	if c := pickCol(cols, names...); c != "" {
		return "COALESCE(" + c + ",'')"
	}
	return "''"
}

func numExpr(cols map[string]bool, names ...string) string {
	var parts []string
	for _, n := range names {
		if cols[n] {
			parts = append(parts, "COALESCE("+n+",0)")
		}
	}
	if len(parts) == 0 {
		return "0"
	}
	parts = append(parts, "0")
	return "CAST(COALESCE(" + strings.Join(parts, ",") + ") AS INTEGER)"
}

func nullExpr(cols map[string]bool, names ...string) string {
	if c := pickCol(cols, names...); c != "" {
		return c
	}
	return "NULL"
}

func buildSessionsQuery(cols map[string]bool) string {
	orderCol := nullExpr(cols, "updated_at", "created_at")
	if orderCol == "NULL" {
		orderCol = "rowid"
	}
	return fmt.Sprintf(
		`SELECT CAST(id AS TEXT), %s, %s, %s, %s, %s FROM sessions ORDER BY %s ASC LIMIT %d`,
		nullExpr(cols, "created_at", "updated_at"),
		nullExpr(cols, "updated_at", "created_at"),
		numExpr(cols, "prompt_tokens"),
		numExpr(cols, "completion_tokens"),
		textExpr(cols, "parent_session_id"),
		orderCol,
		maxSessionsPerDB,
	)
}

func buildMessagesQuery(cols map[string]bool) string {
	tsCol := pickCol(cols, "created_at", "updated_at", "timestamp")
	tsExpr := "NULL"
	if tsCol != "" {
		tsExpr = tsCol
	}
	idExpr := "''"
	if cols["id"] {
		idExpr = "CAST(id AS TEXT)"
	}
	summaryExpr := "0"
	if cols["is_summary_message"] {
		summaryExpr = "COALESCE(is_summary_message,0)"
	}
	orderExpr := "rowid ASC"
	if cols["created_at"] {
		orderExpr = "created_at ASC, rowid ASC"
	} else if cols["updated_at"] {
		orderExpr = "updated_at ASC, rowid ASC"
	}
	return fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s FROM messages WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		idExpr,
		textExpr(cols, "role"),
		textExpr(cols, "parts"),
		tsExpr,
		textExpr(cols, "model"),
		textExpr(cols, "model_name"),
		textExpr(cols, "provider"),
		summaryExpr,
		orderExpr,
		maxMessagesPerSess,
	)
}

type part struct {
	typ  string
	data map[string]any
}

type callMeta struct {
	name      string
	kind      string
	class     string
	startedMS int64
}

type messageScan struct {
	actions       []contract.ActionEvent
	firstTS       string
	lastTS        string
	prompts       []contract.PromptSecretHit
	toolCalls     int
	modelProvider string
	modelSlug     string
	malformed     int
}

func scanMessages(db *sql.DB, query, externalSessionID, sessionID, fallbackTS string, diag *sources.Diagnostics) messageScan {
	var res messageScan
	if strings.TrimSpace(query) == "" {
		return res
	}
	rows, err := db.Query(query, externalSessionID)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "crush messages query failed")
		return res
	}
	defer rows.Close()

	promptScanner := sources.NewPromptScanner()
	calls := map[string]callMeta{}
	seq := 0
	for rows.Next() {
		var msgID, role, partsRaw, model, modelName, provider string
		var tsRaw, summaryRaw any
		if err := rows.Scan(&msgID, &role, &partsRaw, &tsRaw, &model, &modelName, &provider, &summaryRaw); err != nil {
			res.malformed++
			continue
		}
		ts := sqlTime(tsRaw)
		if ts == "" {
			ts = fallbackTS
		}
		if ts != "" {
			if res.firstTS == "" {
				res.firstTS = ts
			}
			res.lastTS = ts
		}
		if p := strings.TrimSpace(provider); p != "" {
			res.modelProvider = p
		}
		slug := strings.TrimSpace(model)
		if slug == "" {
			slug = strings.TrimSpace(modelName)
		}
		if slug != "" {
			res.modelSlug = slug
		}
		parts, ok := parseParts(partsRaw)
		if !ok {
			res.malformed++
			continue
		}
		isSummary := truthy(summaryRaw)
		role = strings.ToLower(strings.TrimSpace(role))
		isPrompt := role == "user" && !isSummary && !hasPart(parts, "shell_command") && !hasPart(parts, "sub_agent_report")
		eventTS := ts
		if eventTS == "" {
			continue
		}
		for _, p := range parts {
			switch p.typ {
			case "text":
				if isPrompt && !boolValue(p.data["hidden"]) {
					promptScanner.ScanText(sources.Str(p.data, "text"))
				}
			case "tool_call":
				if len(res.actions) >= maxActions {
					continue
				}
				name := strings.TrimSpace(sources.Str(p.data, "name"))
				if name == "" {
					continue
				}
				kind, class, input, signals := sources.Classify(name, rawToolInput(p.data["input"]))
				a := contract.ActionEvent{
					EventID:     sources.EventID(sessionID, "messages", seq),
					SessionID:   sessionID,
					Seq:         seq,
					TS:          eventTS,
					ToolName:    redact.Cap(name, 200),
					Kind:        kind,
					ToolClass:   class,
					Input:       input,
					RiskSignals: signals,
					EventType:   contract.DefaultEventType(kind),
				}
				callID := strings.TrimSpace(sources.Str(p.data, "id"))
				if callID != "" {
					a.ToolCallID = redact.Cap(callID, 200)
					calls[callID] = callMeta{
						name: name, kind: kind, class: class, startedMS: intValue(p.data["started_at_ms"]),
					}
				}
				if kind == "fetch" {
					a.TargetHost = sources.TargetHost(input)
				}
				if kind == "read" || kind == "edit" || kind == "write" {
					a.TargetPath = sources.TargetPath(input)
				}
				res.actions = append(res.actions, a)
				seq++
				res.toolCalls++
			case "tool_result":
				if len(res.actions) >= maxActions {
					continue
				}
				callID := strings.TrimSpace(sources.Str(p.data, "tool_call_id"))
				name := strings.TrimSpace(sources.Str(p.data, "name"))
				meta, matched := calls[callID]
				if name == "" && matched {
					name = meta.name
				}
				if name == "" {
					continue
				}
				kind, class := meta.kind, meta.class
				if !matched {
					kind, class, _, _ = sources.Classify(name, "")
				}
				eventType := "tool.result"
				if kind == "bash" {
					eventType = "command.result"
				}
				a := contract.ActionEvent{
					EventID:   sources.EventID(sessionID, "messages", seq),
					SessionID: sessionID,
					Seq:       seq,
					TS:        eventTS,
					ToolName:  redact.Cap(name, 200),
					Kind:      kind,
					ToolClass: class,
					EventType: eventType,
				}
				if callID != "" {
					a.ToolCallID = redact.Cap(callID, 200)
				}
				if strings.EqualFold(strings.TrimSpace(sources.Str(p.data, "outcome")), "denied") {
					a.Decision = "deny"
				}
				if matched && meta.startedMS > 0 {
					if finished := intValue(p.data["finished_at_ms"]); finished >= meta.startedMS {
						if d := finished - meta.startedMS; d <= maxDurationMS {
							v := d
							a.DurationMS = &v
						}
					}
				}
				res.actions = append(res.actions, a)
				seq++
			case "shell_command":
				if len(res.actions) >= maxActions {
					continue
				}
				command := sources.Str(p.data, "command")
				if strings.TrimSpace(command) == "" {
					continue
				}
				kind, class, input, signals := sources.Classify("bash", command)
				a := contract.ActionEvent{
					EventID:     sources.EventID(sessionID, "messages", seq),
					SessionID:   sessionID,
					Seq:         seq,
					TS:          eventTS,
					ToolName:    "bash",
					Kind:        kind,
					ToolClass:   class,
					Input:       input,
					RiskSignals: signals,
					EventType:   contract.DefaultEventType(kind),
				}
				if id := strings.TrimSpace(msgID); id != "" {
					a.ToolCallID = redact.Cap(id, 200)
				}
				if v, ok := intField(p.data["exit_code"]); ok {
					a.ExitCode = &v
				}
				res.actions = append(res.actions, a)
				seq++
				res.toolCalls++
			}
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "crush messages scan ended early")
	}
	res.prompts = promptScanner.Hits()
	return res
}

func parseParts(raw string) ([]part, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, true
	}
	var items []any
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, false
	}
	out := make([]part, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
		data := m
		if wrapped := sources.Sub(m, "data"); wrapped != nil {
			data = wrapped
		}
		out = append(out, part{typ: typ, data: data})
	}
	return out, true
}

func hasPart(parts []part, typ string) bool {
	for _, p := range parts {
		if p.typ == typ {
			return true
		}
	}
	return false
}

// rawToolInput turns a stored tool-call input (normally a JSON string) into
// the bounded scalar argument used for classification.
func rawToolInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil {
			if primary := sources.PrimaryInput(obj); primary != "" {
				return primary
			}
			return raw
		}
		var str string
		if json.Unmarshal([]byte(raw), &str) == nil {
			return str
		}
		return raw
	case map[string]any:
		if primary := sources.PrimaryInput(t); primary != "" {
			return primary
		}
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
		return ""
	default:
		return ""
	}
}

func boolValue(v any) bool {
	b, _ := v.(bool)
	return b
}

func intValue(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			return int64(f)
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i
		}
	}
	return 0
}

func intField(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int64:
		return int(n), true
	case int:
		return n, true
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	case string:
		s := strings.TrimSpace(t)
		return s == "1" || strings.EqualFold(s, "true")
	case []byte:
		s := strings.TrimSpace(string(t))
		return s == "1" || strings.EqualFold(s, "true")
	default:
		return false
	}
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
