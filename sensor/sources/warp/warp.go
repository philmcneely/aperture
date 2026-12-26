// Package warp reads Warp terminal desktop agent history from warp.sqlite.
//
// Warp's desktop store lives under the app-group container on macOS
// (~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application
// Support/dev.warp.Warp-*/warp.sqlite) and platform app-data/state roots on
// Windows/Linux (plus the older legacy paths). Stores are opened through
// sqlitesafe's bounded WAL-safe snapshots with dynamic columns so schema drift
// degrades cleanly; symlink/non-regular artifacts are refused.
//
// Conversation data is assembled from:
//   - agent_conversations (conversation_data + summary + last_modified_at):
//     parent_conversation_id lineage, usage metadata, and summary initial_query;
//     legacy conversation_data.messages arrays remain supported;
//   - ai_queries (conversation_id, exchange_id, start_ts, input, model_id):
//     one query turn per row, with prompt text extracted only from Query.text
//     inside the input JSON array (context/attachments are never scanned);
//   - blocks linked to a conversation through ai_metadata.conversation_id or
//     agent_view_visibility origin_conversation_id: bash call/result actions
//     with ANSI-stripped commands, exit codes, and derived durations. The
//     commands table and blocks attached only as terminal context are not
//     attributed to agent sessions.
//
// Prompt-secret scanning is limited to genuine human prompt text in root
// sessions (no parent_conversation_id): Query.text strings from ai_queries and
// summary.initial_query. Context payloads, referenced attachments, terminal
// commands/outputs, server conversation tokens, usage metadata, model/tool
// stats, titles, legacy assistant text, and child conversation prompts are
// never prompt-scanned or emitted. Warp persists only per-conversation/model
// total token aggregates without input/output/cache buckets; those totals are
// not split or invented into turn counters. Sessions emit query turns with
// model slug (provider warp, zero token buckets) or a zero-token
// session_rollup with linked tool-call count; legacy conversation_data
// messages keep their assistant-turn behavior. Timestamps parse Warp's naive
// SQLite timestamps as UTC. Malformed JSON/query/block rows, symlink refusals,
// and parse limits emit content-free diagnostics.
package warp

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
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

const slug = "warp"

const (
	maxConversations = 2000
	maxQueries       = 20000
	maxBlocks        = 5000
	maxSessions      = 500
	maxTurns         = 2000
	maxActions       = 5000
	maxDurationMS    = 31_536_000_000
)

var ansiEscapeRe = regexp.MustCompile("\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\x07]*(?:\x07|\x1b\\\\))")

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, path := range paths.ResolveAll("warp.sqlite") {
		info, err := os.Lstat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	for _, dbPath := range paths.ResolveAll("warp.sqlite") {
		info, err := os.Lstat(dbPath)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Warp database could not be inspected")
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-warp-artifact", 1, "symlinked or non-regular Warp database refused")
			continue
		}
		sessions, err := scanDB(dbPath, info.ModTime().UnixMilli(), opts, diag)
		if err != nil {
			return out, err
		}
		for i := range sessions {
			sess := &sessions[i]
			if beforeSince(sess, opts.SinceMillis) || seen[sess.SessionID] {
				continue
			}
			seen[sess.SessionID] = true
			out = append(out, *sess)
			if len(out) >= maxSessions {
				diag.AddCount("parse-limit-reached", 1, "additional Warp sessions skipped")
				return out, nil
			}
		}
	}
	return out, nil
}

func scanDB(dbPath string, dbMtimeMS int64, opts sources.ScanOpts, diag *sources.Diagnostics) ([]contract.Session, error) {
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil, err
	}
	defer cleanup()

	tables, err := listTables(db)
	if err != nil {
		return nil, err
	}
	if !tables["agent_conversations"] && !tables["ai_queries"] && !tables["blocks"] {
		diag.AddCount("missing-warp-schema", 1, "Warp database has no conversation tables")
		return nil, nil
	}

	convs := map[string]*warpConvData{}
	if tables["agent_conversations"] {
		cols, err := tableColumns(db, "agent_conversations")
		if err != nil {
			return nil, err
		}
		sel := selectColumns(cols, "conversation_id", "conversation_data", "last_modified_at", "summary")
		if sel == "" {
			return nil, fmt.Errorf("warp: agent_conversations schema missing required columns")
		}
		rows, err := queryMapRows(db, "SELECT "+sel+" FROM agent_conversations LIMIT "+strconv.Itoa(maxConversations+1), maxConversations, diag)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			convID := warpString(row, "conversation_id")
			if convID == "" {
				diag.AddCount("malformed-conversation-json", 1, "Warp conversation row missing identity skipped")
				continue
			}
			rowMS, rowTS, hasTime := parseWarpTime(row["last_modified_at"])
			convs[convID] = &warpConvData{
				conversationID: convID,
				dataRaw:        warpString(row, "conversation_data"),
				summaryRaw:     warpString(row, "summary"),
				lastModifiedMS: rowMS,
				lastModifiedTS: rowTS,
				hasLastMod:     hasTime,
			}
		}
	}

	queries := map[string][]warpQueryData{}
	if tables["ai_queries"] {
		cols, err := tableColumns(db, "ai_queries")
		if err != nil {
			return nil, err
		}
		sel := selectColumns(cols, "exchange_id", "conversation_id", "start_ts", "input", "model_id", "planning_model_id", "coding_model_id")
		if sel != "" && cols["conversation_id"] {
			query := "SELECT " + sel + " FROM ai_queries"
			if cols["start_ts"] {
				query += " ORDER BY start_ts ASC"
			}
			query += " LIMIT " + strconv.Itoa(maxQueries+1)
			rows, err := queryMapRows(db, query, maxQueries, diag)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				convID := warpString(row, "conversation_id")
				if convID == "" {
					diag.AddCount("malformed-warp-query-json", 1, "Warp query row missing conversation id skipped")
					continue
				}
				tsMS, ts, ok := parseWarpTime(row["start_ts"])
				if !ok {
					diag.AddCount("malformed-warp-query-json", 1, "Warp query timestamp skipped")
					continue
				}
				input := warpString(row, "input")
				texts, parsed := extractWarpQueryTexts(input)
				if !parsed {
					diag.AddCount("malformed-warp-query-json", 1, "Warp query input JSON skipped")
				}
				queries[convID] = append(queries[convID], warpQueryData{
					exchangeID: warpString(row, "exchange_id"),
					ts:         ts,
					tsMS:       tsMS,
					model:      firstNonEmpty(warpString(row, "model_id"), warpString(row, "coding_model_id"), warpString(row, "planning_model_id")),
					prompts:    texts,
				})
			}
		}
	}

	blocksByConv := map[string][]warpBlockData{}
	if tables["blocks"] {
		cols, err := tableColumns(db, "blocks")
		if err != nil {
			return nil, err
		}
		sel := selectColumns(cols, "id", "block_id", "stylized_command", "pwd", "git_branch_name",
			"exit_code", "did_execute", "completed_ts", "start_ts", "ai_metadata", "agent_view_visibility", "is_background")
		if cols["stylized_command"] && sel != "" {
			hasAI := cols["ai_metadata"]
			hasVis := cols["agent_view_visibility"]
			if hasAI || hasVis {
				var where []string
				if hasAI {
					where = append(where, "ai_metadata IS NOT NULL")
				}
				if hasVis {
					where = append(where, "agent_view_visibility IS NOT NULL")
				}
				order := ""
				switch {
				case cols["start_ts"] && cols["completed_ts"]:
					order = " ORDER BY COALESCE(start_ts, completed_ts) ASC"
				case cols["start_ts"]:
					order = " ORDER BY start_ts ASC"
				case cols["completed_ts"]:
					order = " ORDER BY completed_ts ASC"
				case cols["id"]:
					order = " ORDER BY id ASC"
				}
				query := "SELECT " + sel + " FROM blocks WHERE (" + strings.Join(where, " OR ") + ")" + order + " LIMIT " + strconv.Itoa(maxBlocks+1)
				rows, err := queryMapRows(db, query, maxBlocks, diag)
				if err != nil {
					return nil, err
				}
				for idx, row := range rows {
					convID, actionID := parseWarpBlockLinks(warpString(row, "ai_metadata"), warpString(row, "agent_view_visibility"), diag)
					if convID == "" {
						continue
					}
					command := stripANSI(warpString(row, "stylized_command"))
					if command == "" {
						continue
					}
					startMS, startTS, hasStart := parseWarpTime(row["start_ts"])
					endMS, endTS, hasEnd := parseWarpTime(row["completed_ts"])
					didExecute, didExecuteKnown := warpBool(row["did_execute"])
					if !didExecuteKnown {
						didExecute = true
					}
					isBackground, _ := warpBool(row["is_background"])
					exitRaw, hasExit := warpInt(row["exit_code"])
					blockID := warpString(row, "block_id")
					callID := actionID
					if callID == "" {
						if blockID != "" {
							callID = "warp:block:" + blockID
						} else if id := warpString(row, "id"); id != "" {
							callID = "warp:block:" + id
						} else {
							callID = fmt.Sprintf("warp:block:row:%d", idx+1)
						}
					}
					if len(callID) > 200 {
						callID = callID[:200]
					}
					action := warpBlockData{
						callID: callID, command: command,
						startMS: startMS, startTS: startTS, hasStart: hasStart,
						endMS: endMS, endTS: endTS, hasEnd: hasEnd,
					}
					if didExecute && (hasEnd || hasExit) {
						action.hasResult = true
						if hasExit && !isBackground && exitRaw >= math.MinInt32 && exitRaw <= math.MaxInt32 {
							v := int(exitRaw)
							action.exitCode = &v
						}
						if hasStart && hasEnd && endMS > startMS && endMS-startMS <= maxDurationMS {
							v := endMS - startMS
							action.durationMS = &v
						}
					}
					blocksByConv[convID] = append(blocksByConv[convID], action)
				}
			}
		}
	}

	// Union conversation ids from metadata, queries, and linked blocks.
	idSet := map[string]bool{}
	for id := range convs {
		idSet[id] = true
	}
	for id, qs := range queries {
		if len(qs) > 0 {
			idSet[id] = true
		}
	}
	for id, bs := range blocksByConv {
		if len(bs) > 0 {
			idSet[id] = true
		}
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var out []contract.Session
	for _, convID := range ids {
		row := convs[convID]
		qs := queries[convID]
		sort.SliceStable(qs, func(i, j int) bool {
			if qs[i].tsMS != qs[j].tsMS {
				return qs[i].tsMS < qs[j].tsMS
			}
			return qs[i].exchangeID < qs[j].exchangeID
		})
		sess := parseAndBuildSession(dbPath, dbMtimeMS, convID, row, qs, blocksByConv[convID], opts, diag)
		if sess != nil {
			out = append(out, *sess)
		}
	}
	return out, nil
}

// ── session parsing (called from scanDB) ────────────────────────────

type warpConvData struct {
	conversationID string
	dataRaw        string
	summaryRaw     string
	lastModifiedMS int64
	lastModifiedTS string
	hasLastMod     bool
}

func parseAndBuildSession(dbPath string, dbMtimeMS int64, convID string, meta *warpConvData, qs []warpQueryData, blocks []warpBlockData, opts sources.ScanOpts, diag *sources.Diagnostics) *contract.Session {
	attr := opts.Attribution
	sessionID := sources.SessionID(slug, convID)
	prompts := sources.NewPromptScanner()
	metaData, summaryData := "", ""
	lastModMS, lastModTS := int64(0), ""
	hasLastMod := false
	if meta != nil {
		metaData = meta.dataRaw
		summaryData = meta.summaryRaw
		lastModMS = meta.lastModifiedMS
		lastModTS = meta.lastModifiedTS
		hasLastMod = meta.hasLastMod
	}
	malformedMeta := false
	var dataObj map[string]any
	if strings.TrimSpace(metaData) != "" {
		var raw any
		if err := json.Unmarshal([]byte(metaData), &raw); err != nil {
			malformedMeta = true
			diag.AddCount("malformed-conversation-json", 1, "Warp conversation data JSON skipped")
		} else if m, ok := raw.(map[string]any); ok {
			dataObj = m
		} else {
			malformedMeta = true
			diag.AddCount("malformed-conversation-json", 1, "Warp conversation data shape skipped")
		}
	}
	var summaryObj map[string]any
	if strings.TrimSpace(summaryData) != "" {
		var raw any
		if err := json.Unmarshal([]byte(summaryData), &raw); err != nil {
			malformedMeta = true
			diag.AddCount("malformed-conversation-json", 1, "Warp conversation summary JSON skipped")
		} else if m, ok := raw.(map[string]any); ok {
			summaryObj = m
		} else {
			malformedMeta = true
			diag.AddCount("malformed-conversation-json", 1, "Warp conversation summary shape skipped")
		}
	}
	if malformedMeta && len(qs) == 0 && len(blocks) == 0 {
		return nil
	}
	parentID := ""
	if dataObj != nil {
		parentID = firstNonEmpty(warpString(dataObj, "parent_conversation_id"), warpString(dataObj, "parentConversationId"))
	}
	if parentID == convID {
		parentID = ""
	}
	isChild := parentID != ""
	parentSessionID := ""
	subAgentID := ""
	if isChild {
		parentSessionID = sources.SessionID(slug, parentID)
		subAgentID = redact.Cap(convID, 200)
	}
	promptEligible := !isChild

	if dataObj != nil {
		if msgs, ok := dataObj["messages"].([]any); ok && len(msgs) > 0 {
			return buildLegacySession(sessionID, convID, dataObj, msgs, lastModMS, lastModTS, hasLastMod, dbMtimeMS, attr, prompts, diag, parentSessionID, subAgentID, promptEligible)
		}
	}

	var turns []contract.Turn
	var actions []contract.ActionEvent
	var startMS, endMS int64
	addTS := func(ms int64) {
		if ms <= 0 {
			return
		}
		if startMS == 0 || ms < startMS {
			startMS = ms
		}
		if ms > endMS {
			endMS = ms
		}
	}
	if hasLastMod {
		addTS(lastModMS)
	}
	if summaryObj != nil && promptEligible {
		if initQuery := warpString(summaryObj, "initial_query", "initialQuery"); strings.TrimSpace(initQuery) != "" {
			prompts.ScanText(initQuery)
		}
	}
	fallbackModel := conversationTokenModel(dataObj)
	seq := 0
	turnsTruncated := false
	for idx, q := range qs {
		addTS(q.tsMS)
		if promptEligible {
			for _, text := range q.prompts {
				if strings.TrimSpace(text) != "" {
					prompts.ScanText(text)
				}
			}
		}
		if len(turns) >= maxTurns {
			if !turnsTruncated {
				turnsTruncated = true
				diag.AddCount("parse-limit-reached", 1, "additional Warp query turns skipped")
			}
			continue
		}
		queryID := q.exchangeID
		if queryID == "" {
			queryID = strconv.Itoa(idx)
		}
		model := firstNonEmpty(q.model, fallbackModel)
		turns = append(turns, contract.Turn{
			TurnID:        redact.Cap(convID+":query:"+queryID, 200),
			TS:            q.ts,
			ModelProvider: "warp",
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		})
	}

	actionLimit := false
	toolCalls := 0
	sort.SliceStable(blocks, func(i, j int) bool {
		ti := blocks[i].startMS
		if ti == 0 {
			ti = blocks[i].endMS
		}
		tj := blocks[j].startMS
		if tj == 0 {
			tj = blocks[j].endMS
		}
		if ti != tj {
			return ti < tj
		}
		return blocks[i].callID < blocks[j].callID
	})
	fallbackTS := lastModTS
	if fallbackTS == "" {
		fallbackTS = msToTS(dbMtimeMS)
	}
	for _, b := range blocks {
		if b.hasStart {
			addTS(b.startMS)
		}
		if b.hasEnd {
			addTS(b.endMS)
		}
		callTS := b.startTS
		if callTS == "" {
			callTS = b.endTS
		}
		if callTS == "" {
			callTS = fallbackTS
		}
		resultTS := b.endTS
		if resultTS == "" {
			resultTS = b.startTS
		}
		if resultTS == "" {
			resultTS = fallbackTS
		}
		if len(actions) >= maxActions {
			if !actionLimit {
				actionLimit = true
				diag.AddCount("parse-limit-reached", 1, "additional Warp block actions skipped")
			}
			continue
		}
		toolCalls++
		kind, class, input, signals := sources.Classify("Bash", b.command)
		call := contract.ActionEvent{
			EventID:     sources.EventID(sessionID, "warp", seq),
			SessionID:   sessionID,
			Seq:         seq,
			TS:          callTS,
			ToolName:    "Bash",
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(redact.Text(b.callID), 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(dbPath, 1024)},
		}
		if subAgentID != "" {
			call.SubAgentID = subAgentID
		}
		actions = append(actions, call)
		seq++
		if b.hasResult && len(actions) < maxActions {
			result := contract.ActionEvent{
				EventID:    sources.EventID(sessionID, "warp", seq),
				SessionID:  sessionID,
				Seq:        seq,
				TS:         resultTS,
				ToolName:   "Bash",
				Kind:       kind,
				ToolClass:  class,
				EventType:  "command.result",
				ToolCallID: redact.Cap(redact.Text(b.callID), 200),
				SourceType: "artifact",
				Confidence: "high",
				SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(dbPath, 1024)},
			}
			if subAgentID != "" {
				result.SubAgentID = subAgentID
			}
			if b.exitCode != nil {
				v := *b.exitCode
				result.ExitCode = &v
			}
			if b.durationMS != nil {
				v := *b.durationMS
				result.DurationMS = &v
			}
			actions = append(actions, result)
			seq++
		}
	}
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            fallbackTS,
			ModelProvider: "warp",
			ModelSlug:     redact.Cap(redact.Text(fallbackModel), 200),
		}
		if toolCalls > 0 {
			tc := toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if startMS == 0 {
		if endMS == 0 {
			startMS = dbMtimeMS
			endMS = dbMtimeMS
		} else {
			startMS = endMS
		}
	}
	if endMS < startMS {
		endMS = startMS
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(convID, 200),
		Attribution:       attr,
		StartedAt:         msToTS(startMS),
		EndedAt:           msToTS(endMS),
		ParentSessionID:   parentSessionID,
		SubAgentID:        subAgentID,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
}

type warpQueryData struct {
	exchangeID string
	ts         string
	tsMS       int64
	model      string
	prompts    []string
}

type warpBlockData struct {
	callID     string
	command    string
	startTS    string
	startMS    int64
	hasStart   bool
	endTS      string
	endMS      int64
	hasEnd     bool
	exitCode   *int
	durationMS *int64
	hasResult  bool
}

func buildLegacySession(sessionID, convID string, dataObj map[string]any, msgs []any, lastModMS int64, lastModTS string, hasLastMod bool, dbMtimeMS int64, attr contract.Attribution, prompts *sources.PromptScanner, diag *sources.Diagnostics, parentSessionID, subAgentID string, promptEligible bool) *contract.Session {
	_ = diag
	var turns []contract.Turn
	var firstMS, lastMS int64
	if hasLastMod {
		firstMS = lastModMS
		lastMS = lastModMS
	}
	for i, rawMsg := range msgs {
		m, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(warpString(m, "role")))
		tsMS, ts, hasTS := parseWarpTime(m["ts"])
		if hasTS {
			if firstMS == 0 || tsMS < firstMS {
				firstMS = tsMS
			}
			if tsMS > lastMS {
				lastMS = tsMS
			}
		}
		if role == "user" {
			if promptEligible {
				text := sources.ContentText(m["content"])
				if strings.TrimSpace(text) != "" {
					prompts.ScanText(text)
				}
			}
			continue
		}
		if role != "assistant" {
			continue
		}
		if !hasTS {
			if hasLastMod {
				tsMS, ts, hasTS = lastModMS, lastModTS, true
			} else {
				continue
			}
		}
		if len(turns) >= maxTurns {
			break
		}
		turns = append(turns, contract.Turn{
			TurnID:        redact.Cap(convID+":"+strconv.Itoa(i), 200),
			TS:            ts,
			ModelProvider: "warp",
			ModelSlug:     redact.Cap(redact.Text(warpString(m, "model")), 200),
		})
	}
	if len(turns) == 0 {
		return nil
	}
	if firstMS == 0 {
		firstMS = dbMtimeMS
		lastMS = dbMtimeMS
	}
	if lastMS < firstMS {
		lastMS = firstMS
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(convID, 200),
		Attribution:       attr,
		StartedAt:         msToTS(firstMS),
		EndedAt:           msToTS(lastMS),
		ParentSessionID:   parentSessionID,
		SubAgentID:        subAgentID,
		Turns:             turns,
		Actions:           []contract.ActionEvent{},
		PromptSecrets:     prompts.Hits(),
	}
}

// ── SQLite/schema helpers ───────────────────────────────────────────

func listTables(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type IN ('table','view')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = true
	}
	return out, rows.Err()
}

func selectColumns(cols map[string]bool, wanted ...string) string {
	var out []string
	for _, col := range wanted {
		if cols[strings.ToLower(col)] {
			out = append(out, col)
		}
	}
	return strings.Join(out, ", ")
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func queryMapRows(db *sql.DB, query string, max int, diag *sources.Diagnostics) ([]map[string]any, error) {
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for rows.Next() {
		if max > 0 && len(out) >= max {
			diag.AddCount("parse-limit-reached", 1, "additional Warp database rows skipped")
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, col := range cols {
			m[strings.ToLower(col)] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ── field parsing ───────────────────────────────────────────────────

func warpString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok || raw == nil {
			continue
		}
		if s := valueString(raw); strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return string(x)
	}
	return ""
}

func warpInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case []byte:
		return parseTinyInt(string(x))
	case string:
		return parseTinyInt(x)
	}
	return 0, false
}

func parseTinyInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	i, err := strconv.ParseInt(s, 10, 64)
	return i, err == nil
}

func warpBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case int64:
		return x != 0, true
	case float64:
		return x != 0, true
	case []byte:
		return parseTinyBool(string(x))
	case string:
		return parseTinyBool(x)
	}
	return false, false
}

func parseTinyBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "t", "yes":
		return true, true
	case "0", "false", "f", "no":
		return false, true
	}
	return false, false
}

func parseWarpTime(v any) (int64, string, bool) {
	switch x := v.(type) {
	case time.Time:
		ms := x.UnixMilli()
		return ms, msToTS(ms), true
	case string:
		return parseWarpTimeString(x)
	case []byte:
		return parseWarpTimeString(string(x))
	case int64:
		return parseWarpEpoch(x)
	case float64:
		if x != math.Trunc(x) {
			return 0, "", false
		}
		return parseWarpEpoch(int64(x))
	}
	return 0, "", false
}

func parseWarpEpoch(n int64) (int64, string, bool) {
	if n <= 0 {
		return 0, "", false
	}
	if n < 100_000_000_000 {
		n *= 1000
	}
	return n, msToTS(n), true
}

func parseWarpTimeString(s string) (int64, string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, "", false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return parseWarpEpoch(n)
	}
	layouts := []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if tm, err := time.Parse(layout, s); err == nil {
			ms := tm.UnixMilli()
			return ms, msToTS(ms), true
		}
	}
	return 0, "", false
}

func msToTS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	tm, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func stripANSI(s string) string {
	return strings.TrimSpace(ansiEscapeRe.ReplaceAllString(s, ""))
}

// ── query input, usage metadata, and block links ────────────────────

func extractWarpQueryTexts(input string) ([]string, bool) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, true
	}
	var raw any
	if err := json.Unmarshal([]byte(input), &raw); err != nil {
		return nil, false
	}
	var out []string
	addQuery := func(v any) {
		switch q := v.(type) {
		case map[string]any:
			if text, ok := q["text"].(string); ok && strings.TrimSpace(text) != "" {
				out = append(out, text)
			}
		case string:
			if strings.TrimSpace(q) != "" {
				out = append(out, q)
			}
		}
	}
	switch x := raw.(type) {
	case []any:
		for _, item := range x {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if q, ok := m["Query"]; ok {
				addQuery(q)
			} else if q, ok := m["query"]; ok {
				addQuery(q)
			}
		}
	case map[string]any:
		if q, ok := x["Query"]; ok {
			addQuery(q)
		} else if q, ok := x["query"]; ok {
			addQuery(q)
		}
	}
	return out, true
}

func conversationTokenModel(dataObj map[string]any) string {
	if dataObj == nil {
		return ""
	}
	var usage any
	if u := sources.Sub(dataObj, "conversation_usage_metadata"); u != nil {
		usage = u["token_usage"]
	}
	if usage == nil {
		usage = dataObj["token_usage"]
	}
	switch u := usage.(type) {
	case []any:
		for _, item := range u {
			if m, ok := item.(map[string]any); ok {
				if model := firstNonEmpty(warpString(m, "model_id"), warpString(m, "modelId")); model != "" {
					return model
				}
			}
		}
	case map[string]any:
		for _, key := range []string{"model_id", "modelId"} {
			if model := warpString(u, key); model != "" {
				return model
			}
		}
	}
	return ""
}

func parseWarpBlockLinks(aiMetadata, visibility string, diag *sources.Diagnostics) (string, string) {
	var convID, actionID string
	if strings.TrimSpace(aiMetadata) != "" {
		var raw any
		if err := json.Unmarshal([]byte(aiMetadata), &raw); err != nil {
			diag.AddCount("malformed-warp-block-json", 1, "Warp block ai_metadata JSON skipped")
		} else if m, ok := raw.(map[string]any); ok {
			convID = firstNonEmpty(warpString(m, "conversation_id"), warpString(m, "conversationId"))
			actionID = firstNonEmpty(
				warpString(m, "requested_command_action_id"),
				warpString(m, "requestedCommandActionId"),
				warpString(m, "action_id"),
				warpString(m, "actionId"),
				warpString(m, "call_id"),
				warpString(m, "callId"),
			)
		}
	}
	if strings.TrimSpace(visibility) != "" {
		var raw any
		if err := json.Unmarshal([]byte(visibility), &raw); err != nil {
			diag.AddCount("malformed-warp-block-json", 1, "Warp block visibility JSON skipped")
		} else if convID == "" {
			convID = findJSONString(raw, map[string]bool{
				"origin_conversation_id": true,
				"originConversationId":   true,
			})
		}
	}
	return convID, actionID
}

func findJSONString(v any, keys map[string]bool) string {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if keys[k] {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		// Deterministic traversal for nested maps.
		names := make([]string, 0, len(x))
		for k := range x {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if s := findJSONString(x[k], keys); s != "" {
				return s
			}
		}
	case []any:
		for _, item := range x {
			if s := findJSONString(item, keys); s != "" {
				return s
			}
		}
	}
	return ""
}
