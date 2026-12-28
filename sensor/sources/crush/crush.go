// Package crush reads Crush per-project SQLite session stores (crush.db).
//
// The global projects.json registry (in Crush's data directory: XDG data home
// or ~/.local/share/crush on Unix, %LOCALAPPDATA%/crush on Windows, with
// CRUSH_GLOBAL_DATA/XDG_DATA_HOME overrides) maps each project path to its
// data_dir. Every project's crush.db has a sessions table (usage rollups and
// parent_session_id lineage) and a messages table whose JSON parts array holds
// text, reasoning, image_url, binary, tool_call, tool_result, finish,
// shell_command, and sub_agent_report entries. Schemas drift across Crush
// migrations, so columns and value units are discovered dynamically.
//
// Prompt-secret scanning is limited to visible user prompt text from ordinary
// user messages (hidden text, context, summaries, subagent reports, tool
// results, reasoning, images/binary payloads, finish text, shell output, and
// injected system/tool content are never scanned). Assistant tool_call and
// shell_command parts become classified actions with safe scalar inputs only
// (commands, paths, patterns/queries/URLs, descriptions, safe MCP scalars,
// apply_patch header path; never file contents, edit old/new text, patches,
// prompts, or outputs), native/synthesized call IDs (deduped), and artifact
// provenance. tool_result parts pair by tool_call_id using structured
// outcome/is_error/metadata/content exit code, foreground bash success 0,
// errors/denials 1, cancelled/timeout/background acknowledgements without
// invented exits, explicit or timestamp-derived durations, and no output
// emission. shell_command records emit paired bash call/result actions with
// explicit exit_code (unknown stays unknown), and child sessions carry
// parent_session_id/SubAgentId lineage. Symlinked/non-regular registry/store
// artifacts are refused and failures emit content-free diagnostics.
package crush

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

const slug = "crush"

const (
	maxProjectsJSONBytes = 4 * 1024 * 1024
	maxProjectDBs        = 200
	maxSessionsPerDB     = 2000
	maxMessagesPerSess   = 5000
	maxActions           = 5000
	maxDurationMS        = 31_536_000_000
	maxResultText        = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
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
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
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
	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("projects-file-unreadable", 1, "crush projects.json could not be read")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-crush-artifact", 1, "symlinked or non-regular crush projects.json refused")
		return nil
	}
	if info.Size() > maxProjectsJSONBytes {
		diag.AddCount("parse-limit-reached", 1, "crush projects.json exceeds size limit")
		return nil
	}
	data, err := sources.ReadFileBounded(fp, maxProjectsJSONBytes)
	if err != nil {
		diag.AddCount("projects-file-unreadable", 1, "crush projects.json could not be read")
		return nil
	}
	var list projectsFile
	if err := json.Unmarshal(data, &list); err != nil {
		var direct []projectEntry
		if err2 := json.Unmarshal(data, &direct); err2 != nil {
			diag.AddCount("malformed-projects-json", 1, "crush projects.json is malformed")
			return nil
		}
		return direct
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
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	if dirInfo, err := os.Lstat(filepath.Dir(dbPath)); err == nil && dirInfo.Mode()&os.ModeSymlink != 0 {
		diag.AddCount("unsafe-crush-artifact", 1, "symlinked crush project data directory refused")
		return nil
	}
	if info, err := os.Lstat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil // stale registry entry
		}
		diag.AddCount("sqlite-open-failed", 1, "crush.db could not be opened")
		return nil
	} else if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		diag.AddCount("unsafe-crush-artifact", 1, "symlinked or non-regular crush.db refused")
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("sqlite-open-failed", 1, "crush.db could not be opened")
		return nil
	}
	defer cleanup()

	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		diag.AddCount("sqlite-query-failed", 1, "crush sessions table unavailable")
		return nil
	}
	messageCols, err := tableColumns(db, "messages")
	if err != nil || len(messageCols) == 0 {
		messageCols = nil
		diag.AddCount("sqlite-query-failed", 1, "crush messages table unavailable")
	}

	sessionQuery := buildSessionsQuery(sessionCols)
	messageQuery := ""
	if len(messageCols) > 0 {
		messageQuery = buildMessagesQuery(messageCols)
	}
	rows, err := db.Query(sessionQuery)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "crush sessions query failed")
		return nil
	}
	defer rows.Close()

	var out []contract.Session
	malformedSessions, malformedParts := 0, 0
	defer func() {
		diag.AddCount("malformed-session-row", malformedSessions, "crush session rows skipped")
		diag.AddCount("malformed-message-parts", malformedParts, "crush message parts skipped")
	}()
	sessionCount := 0
	sessionLimitReported := false
	for rows.Next() {
		if sessionCount >= maxSessionsPerDB {
			if !sessionLimitReported {
				sessionLimitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional crush sessions skipped")
			}
			break
		}
		sessionCount++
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
		seenKey := strings.ToLower(id)
		if seenSessions[seenKey] {
			continue
		}
		if promptTokens < 0 || completionTokens < 0 {
			malformedSessions++
			continue
		}
		createdTS := sqlTime(createdRaw)
		updatedTS := sqlTime(updatedRaw)
		parent := strings.TrimSpace(parentID)
		isChild := parent != "" && !strings.EqualFold(parent, id)
		subAgentID := ""
		if isChild {
			subAgentID = redact.Cap(id, 200)
		}
		sessionID := sources.SessionID(slug, id)
		fallbackTS := updatedTS
		if fallbackTS == "" {
			fallbackTS = createdTS
		}
		ms := scanMessages(db, dbPath, messageQuery, id, sessionID, fallbackTS, subAgentID, diag)
		malformedParts += ms.malformed
		startedTS, updatedTS := minMaxSessionTS(createdTS, updatedTS, ms.firstTS, ms.lastTS)
		if startedTS == "" {
			malformedSessions++
			continue
		}
		if updatedTS == "" {
			updatedTS = startedTS
		}
		if opts.SinceMillis > 0 {
			if t, err := time.Parse(time.RFC3339, updatedTS); err == nil && t.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		if promptTokens == 0 && completionTokens == 0 && len(ms.actions) == 0 && len(ms.prompts) == 0 && !ms.sawContent {
			continue
		}
		providerName := redact.Cap(redact.Text(strings.TrimSpace(ms.modelProvider)), 200)
		modelSlug := redact.Cap(redact.Text(strings.TrimSpace(ms.modelSlug)), 200)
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
		if isChild {
			sess.ParentSessionID = sources.SessionID(slug, parent)
			sess.SubAgentID = redact.Cap(id, 200)
		}
		seenSessions[seenKey] = true
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "crush sessions scan ended early")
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
		maxSessionsPerDB+1,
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
		maxMessagesPerSess+1,
	)
}

type part struct {
	typ  string
	data map[string]any
}

type crushCall struct {
	callID    string
	name      string
	kind      string
	class     string
	turnID    string
	startedMS int64
	callTSMS  int64
}

type crushPending struct {
	data  map[string]any
	ts    string
	msgID string
}

type crushBuilder struct {
	sessionID       string
	externalID      string
	sourcePath      string
	subAgentID      string
	diag            *sources.Diagnostics
	actions         []contract.ActionEvent
	calls           map[string]crushCall
	pending         map[string]crushPending
	seenCalls       map[string]bool
	seenResults     map[string]bool
	callSeq         int
	toolCalls       int
	actionLimitDone bool
}

func newCrushBuilder(sessionID, externalID, sourcePath, subAgentID string, diag *sources.Diagnostics) *crushBuilder {
	return &crushBuilder{
		sessionID: sessionID, externalID: externalID, sourcePath: sourcePath,
		subAgentID: subAgentID, diag: diag,
		calls: map[string]crushCall{}, pending: map[string]crushPending{},
		seenCalls: map[string]bool{}, seenResults: map[string]bool{},
	}
}

func (b *crushBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *crushBuilder) reportActionLimit() {
	if b.actionLimitDone {
		return
	}
	b.actionLimitDone = true
	b.diag.AddCount("parse-limit-reached", 1, "additional crush actions skipped")
}

func (b *crushBuilder) addCall(name, callID string, rawInput any, ts, turnID string, startedMS int64) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		b.callSeq++
		callID = fmt.Sprintf("crush:call:%s:%d", b.externalID, b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return callID, false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	normName := normalizeCrushToolName(name)
	safeInput := crushToolInput(name, rawInput)
	kind, class, input, signals := sources.Classify(normName, safeInput)
	meta := crushCall{
		callID: callID, name: name, kind: kind, class: class, turnID: turnID,
		startedMS: startedMS, callTSMS: tsMillis(ts),
	}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			TS:          ts,
			ToolName:    redact.Cap(redact.Text(name), 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(redact.Text(callID), 200),
			SubAgentID:  redact.Cap(b.subAgentID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   b.sourceRef(),
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		b.actions = append(b.actions, a)
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitToolResult(meta, key, pending.data, pending.ts, pending.msgID)
	}
	return callID, true
}

func (b *crushBuilder) addResult(callID string, data map[string]any, ts, msgID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	if meta, ok := b.calls[key]; ok {
		b.emitToolResult(meta, key, data, ts, msgID)
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = crushPending{data: data, ts: ts, msgID: msgID}
	}
}

func (b *crushBuilder) addShellResult(callID string, exit *int, ts string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	meta, ok := b.calls[key]
	if !ok {
		return
	}
	b.emitComputedResult(meta, key, exit, nil, "", ts)
}

func (b *crushBuilder) emitToolResult(meta crushCall, key string, data map[string]any, ts, msgID string) {
	if b.seenResults[key] {
		return
	}
	b.seenResults[key] = true
	exit, duration, decision := inspectCrushToolResult(meta, data, ts)
	b.emitComputedResult(meta, key, exit, duration, decision, ts)
}

func (b *crushBuilder) emitComputedResult(meta crushCall, key string, exit *int, duration *int64, decision, ts string) {
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	if strings.TrimSpace(ts) == "" {
		if meta.callTSMS > 0 {
			ts = time.UnixMilli(meta.callTSMS).UTC().Format(time.RFC3339)
		}
	}
	a := contract.ActionEvent{
		EventID:    "pending",
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SubAgentID: redact.Cap(b.subAgentID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   decision,
	}
	if exit != nil {
		v := *exit
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			a.ExitCode = &v
		}
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
}

func (b *crushBuilder) finalizeActions(fallbackTS string) []contract.ActionEvent {
	if len(b.actions) == 0 {
		return nil
	}
	actions := make([]contract.ActionEvent, 0, len(b.actions))
	for i, a := range b.actions {
		a.SessionID = b.sessionID
		a.Seq = i
		a.EventID = sources.EventID(b.sessionID, "messages", i)
		if strings.TrimSpace(a.TS) == "" {
			a.TS = fallbackTS
		}
		actions = append(actions, a)
	}
	return actions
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
	sawContent    bool
}

func scanMessages(db *sql.DB, dbPath, query, externalSessionID, sessionID, fallbackTS, subAgentID string, diag *sources.Diagnostics) messageScan {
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
	b := newCrushBuilder(sessionID, externalSessionID, dbPath, subAgentID, diag)
	msgIndex := 0
	limitReported := false
	for rows.Next() {
		if msgIndex >= maxMessagesPerSess {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional crush messages skipped")
			}
			break
		}
		msgIndex++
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
		if ts == "" {
			continue
		}
		if res.firstTS == "" {
			res.firstTS = ts
		}
		res.lastTS = ts
		roleLower := strings.ToLower(strings.TrimSpace(role))
		if roleLower == "assistant" {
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
		}
		parts, ok := parseParts(partsRaw)
		if !ok {
			res.malformed++
			continue
		}
		if len(parts) > 0 && (roleLower == "user" || roleLower == "assistant" || roleLower == "tool") {
			res.sawContent = true
		}
		isSummary := truthy(summaryRaw)
		isPrompt := roleLower == "user" && !isSummary && subAgentID == "" &&
			!hasPart(parts, "shell_command") && !hasPart(parts, "sub_agent_report")
		for partIdx, p := range parts {
			switch p.typ {
			case "text":
				if isPrompt && !truthy(p.data["hidden"]) {
					promptScanner.ScanText(sources.Str(p.data, "text"))
				}
			case "tool_call":
				name := strings.TrimSpace(sources.Str(p.data, "name"))
				if name == "" {
					diag.AddCount("malformed-tool-call", 1, "crush tool_call missing name skipped")
					continue
				}
				callID := strings.TrimSpace(sources.Str(p.data, "id"))
				rawInput := p.data["input"]
				if rawInput == nil {
					rawInput = p.data["arguments"]
				}
				var startedMS int64
				if v, ok := crushInt64(p.data["started_at_ms"]); ok {
					startedMS = v
				}
				b.addCall(name, callID, rawInput, ts, msgID, startedMS)
			case "tool_result":
				callID := firstNonEmptyCrush(
					sources.Str(p.data, "tool_call_id"),
					sources.Str(p.data, "toolCallId"),
					sources.Str(p.data, "toolCallID"),
				)
				if callID == "" {
					diag.AddCount("malformed-tool-result", 1, "crush tool_result missing call id skipped")
					continue
				}
				b.addResult(callID, p.data, ts, msgID)
			case "shell_command":
				command := strings.TrimSpace(sources.Str(p.data, "command"))
				if command == "" {
					continue
				}
				baseID := strings.TrimSpace(msgID)
				if baseID == "" {
					baseID = fmt.Sprintf("crush:bash:%s:%d:%d", externalSessionID, msgIndex, partIdx)
				}
				if b.seenCalls[strings.ToLower(baseID)] {
					baseID = fmt.Sprintf("%s:%d", baseID, partIdx)
				}
				if assigned, ok := b.addCall("bash", baseID, command, ts, msgID, 0); ok {
					var exit *int
					if v, ok := crushInt64(p.data["exit_code"]); ok && v >= math.MinInt32 && v <= math.MaxInt32 {
						cv := int(v)
						exit = &cv
					}
					b.addShellResult(assigned, exit, ts)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("sqlite-query-failed", 1, "crush messages scan ended early")
	}
	res.actions = b.finalizeActions(fallbackTS)
	res.toolCalls = b.toolCalls
	res.prompts = promptScanner.Hits()
	if res.modelProvider == "" && res.modelSlug != "" {
		res.modelProvider = inferCrushProvider(res.modelSlug)
	}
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

// ── tool name normalization and safe inputs ──────────────────────────

func normalizeCrushToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") ||
		strings.HasPrefix(lower, "listmcp") || strings.HasPrefix(lower, "readmcp") {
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
	case "bash", "shell", "terminal":
		return "bash"
	case "view", "read", "read_file", "readlints", "read_lints", "diagnostics", "lsp_diagnostics",
		"references", "lsp_references", "lsp_definition", "lsp_call_hierarchy", "lsp_symbols",
		"job_output", "job_list", "crush_info", "crush_logs", "list_mcp_resources", "read_mcp_resource":
		return "read"
	case "write", "write_file":
		return "write"
	case "edit", "multiedit", "multi_edit", "edit_file", "lsp_rename", "lsp_replace_symbol", "lsp_rename_symbol", "delete":
		return "edit"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "grep", "sourcegraph", "semantic_search", "semantic_index", "web_search":
		if lower == "web_search" {
			return "web_fetch"
		}
		return "grep"
	case "glob", "ls", "list", "list_dir", "list_files", "find":
		return "glob"
	case "fetch", "download", "agentic_fetch", "web_fetch", "webfetch", "fetch_url":
		return "FetchURL"
	case "agent", "agent_dispatch", "agent_send", "agent_status", "agent_stop", "create_agent":
		return "subagent_actor"
	}
	return trimmed
}

var crushSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "url", "uri", "query", "queries", "search_term",
	"searchTerm", "pattern", "regex", "include", "glob", "filePattern",
	"description", "name", "title", "id", "target", "agent", "agent_id", "agentId",
	"agent_type", "agentType", "subagent_type", "subagentType", "server",
	"serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
	"symbol", "skill", "mode", "operation", "task_id", "taskId", "session_id",
	"shell_id", "artifact_id",
}

var crushMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "regex", "glob", "description", "name",
	"id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func crushArgsMap(v any) (map[string]any, string) {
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

func crushScalarValue(v any) string {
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
			if s := crushScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func crushCommandValue(v any) string {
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
				if s := firstNonEmptyCrush(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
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

func crushPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func crushToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := normalizeCrushToolName(name)
	args, rawString := crushArgsMap(raw)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command"} {
				if s := crushCommandValue(args[key]); s != "" {
					return s
				}
			}
			return ""
		}
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := crushScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchText", "patch_text", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := crushPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return crushPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := crushScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read":
		if s := get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "uri", "url", "symbol", "query", "name"); s != "" {
			return s
		}
	case "write", "edit":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile")
	case "grep":
		return get("pattern", "query", "regex", "include", "path", "directory")
	case "glob":
		return get("pattern", "glob", "path", "directory", "ignore")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("query", "queries", "search_term", "searchTerm", "url", "uri")
		}
		return get("url", "uri", "file_path", "filePath", "path", "query")
	case "subagent_actor":
		return get("description", "name", "title", "agent", "agentId", "agent_id", "target", "task_id", "taskId")
	}
	if strings.HasPrefix(norm, "mcp") {
		for _, key := range crushMCPSafeKeys {
			if s := crushScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input"} {
			if nested, _ := crushArgsMap(args[container]); nested != nil {
				for _, key := range crushMCPSafeKeys {
					if s := crushScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	if lower == "question" || strings.Contains(lower, "question") || strings.Contains(lower, "ask") {
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmptyCrush(sources.Str(q, "question"), sources.Str(q, "title")); s != "" {
						return s
					}
				}
			}
		}
		if s := get("question", "title", "name", "description"); s != "" {
			return s
		}
	}
	for _, key := range crushSafeInputKeys {
		if s := crushScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type crushOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	finishedMS       int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
}

func inspectCrushToolResult(meta crushCall, data map[string]any, resultTS string) (*int, *int64, string) {
	var out crushOutcome
	if truthy(data["is_error"]) || truthy(data["isError"]) {
		out.hasError = true
	}
	switch strings.ToLower(strings.TrimSpace(sources.Str(data, "outcome"))) {
	case "denied":
		out.denied = true
	case "cancelled", "canceled", "interrupted", "aborted":
		out.cancelled = true
	case "timeout", "timed_out", "timedout":
		out.timedOut = true
	case "background", "backgrounded":
		out.background = true
	case "error", "failed", "failure":
		out.hasError = true
	}
	var metaStart, metaEnd int64
	applyOutcomeMap := func(m map[string]any, allowTimes bool) {
		if m == nil {
			return
		}
		for _, key := range []string{"exit_code", "exitCode", "exit", "returncode", "returnCode"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := crushInt64(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					cv := int(n)
					out.explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"duration_ms", "durationMs", "elapsed_ms", "elapsedMs"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := crushInt64(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"duration_seconds", "durationSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := crushFloat(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		if allowTimes {
			for _, key := range []string{"start_time", "startTime", "started_at_ms", "startedAtMs"} {
				if raw, ok := m[key]; ok && raw != nil {
					if n, ok := crushInt64(raw); ok && n > 0 {
						metaStart = n
					}
				}
			}
			for _, key := range []string{"end_time", "endTime", "finished_at_ms", "finishedAtMs"} {
				if raw, ok := m[key]; ok && raw != nil {
					if n, ok := crushInt64(raw); ok && n > 0 {
						metaEnd = n
					}
				}
			}
		}
		for _, key := range []string{"background", "is_background", "isBackground", "backgrounded"} {
			if truthy(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if v, ok := m[key]; ok && v != nil && (truthy(v) || mapValueAny(v) != nil) {
				out.timedOut = true
			}
		}
		for _, key := range []string{"cancelled", "canceled", "interrupted", "aborted"} {
			if truthy(m[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"denied", "rejected", "permission_denied", "permissionDenied"} {
			if truthy(m[key]) || mapValueAny(m[key]) != nil {
				out.denied = true
			}
		}
	}
	applyOutcomeMap(data, true)
	if raw, ok := data["finished_at_ms"]; ok && raw != nil {
		if n, ok := crushInt64(raw); ok && n > 0 {
			out.finishedMS = n
		}
	}
	if raw, ok := data["finishedAtMs"]; ok && raw != nil {
		if n, ok := crushInt64(raw); ok && n > 0 {
			out.finishedMS = n
		}
	}
	if out.finishedMS == 0 && metaEnd > 0 {
		out.finishedMS = metaEnd
	}
	if metaData := parseCrushMetadata(data["metadata"]); metaData != nil {
		applyOutcomeMap(metaData, true)
		if out.finishedMS == 0 && metaEnd > 0 {
			out.finishedMS = metaEnd
		}
	}
	text := sources.Str(data, "content")
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected",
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
	exit := computeCrushExit(meta.kind, out, text)
	var duration *int64
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	} else if meta.startedMS > 0 {
		finish := out.finishedMS
		if finish <= 0 {
			finish = tsMillis(resultTS)
		}
		if finish >= meta.startedMS {
			if d := finish - meta.startedMS; d > 0 && d <= maxDurationMS {
				duration = &d
			}
		}
	} else if metaStart > 0 && metaEnd >= metaStart {
		if d := metaEnd - metaStart; d > 0 && d <= maxDurationMS {
			duration = &d
		}
	} else if meta.callTSMS > 0 {
		if finish := tsMillis(resultTS); finish > meta.callTSMS {
			if d := finish - meta.callTSMS; d > 0 && d <= maxDurationMS {
				duration = &d
			}
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return exit, duration, decision
}

func computeCrushExit(kind string, out crushOutcome, text string) *int {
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
	if out.timedOut || out.cancelled || out.background {
		return nil
	}
	if kind == "bash" {
		if code, ok := crushLastExitCode(text); ok {
			v := code
			return &v
		}
		if crushNoExitAcknowledgement(strings.ToLower(text)) {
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

func crushNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "took longer than expected", "timed out", "command timed out",
		"timeout", "timed_out", "terminated by signal", "command was aborted before completion",
		"command aborted", "operation aborted", "interrupted", "canceled", "cancelled",
		"deadline exceeded", "terminated without an exit code", "exit code is undefined",
		"exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func crushLastExitCode(text string) (int, bool) {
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

func parseCrushMetadata(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" || !strings.HasPrefix(raw, "{") {
			return nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil {
			return m
		}
	}
	return nil
}

func mapValueAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// ── timestamps, numbers, and model inference ────────────────────────

func tsMillis(ts string) int64 {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return 0
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UnixMilli()
	}
	return 0
}

func minMaxSessionTS(values ...string) (string, string) {
	var start, end time.Time
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			continue
		}
		if start.IsZero() || t.Before(start) {
			start = t
		}
		if end.IsZero() || t.After(end) {
			end = t
		}
	}
	if start.IsZero() {
		return "", ""
	}
	return start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339)
}

func firstNonEmptyCrush(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func crushInt64(v any) (int64, bool) {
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
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			return int64(f), true
		}
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			return int64(f), true
		}
	}
	return 0, false
}

func crushFloat(v any) (float64, bool) {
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
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func inferCrushProvider(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return ""
	}
	if idx := strings.Index(lower, "/"); idx > 0 {
		prefix := strings.TrimSpace(lower[:idx])
		if prefix != "" && prefix != "openrouter" && prefix != "cursor" {
			return prefix
		}
		lower = lower[idx+1:]
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"), strings.HasPrefix(lower, "o3"),
		strings.HasPrefix(lower, "o4"), strings.HasPrefix(lower, "o5"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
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
