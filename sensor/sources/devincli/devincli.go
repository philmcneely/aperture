// Package devincli reads Devin CLI session stores:
//
//   - cli/sessions.db SQLite (sessions + message_nodes forest, optional
//     subagent_heads table and tool_call_state sidecars), read through
//     WAL-safe bounded snapshots; and
//   - cli/sessions/<session-id>/{meta.json,log.jsonl} file-backed stores
//     (DEVIN_SESSION_STORE=files) with node/tool_call_state/subagent_head
//     records.
//
// Sessions live under the Devin data root (~/.local/share/devin on Linux,
// ~/Library/Application Support/devin on macOS, %APPDATA%/devin on Windows;
// DEVIN_DATA_DIR or DEVIN_SESSIONS_DIR override). Each conversation's active
// chain is walked from main_chain_id (or all nodes when absent); subagent
// heads become child sessions with parent/subagent lineage. chat_message rows
// carry user/assistant/tool/system messages, assistant tool_calls, and
// metadata metrics token counts. Prompt-secret scanning is limited to
// human-authored user messages on the main chain (is_user_input != false);
// subagent prompts, system messages, thinking, and tool output are excluded.
package devincli

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

const slug = "devin-cli"

const (
	maxSessionsPerDB = 2000
	maxNodesPerSess  = 5000
	maxFileSessions  = 2000
	maxMetaBytes     = 4 * 1024 * 1024
	maxActions       = 5000
	maxTurns         = 2000
	maxDurationMS    = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("devin.cli") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, cliDir := range paths.ResolveAll("devin.cli") {
		scanSQLiteStore(filepath.Join(cliDir, "sessions.db"), opts, seen, &out)
		scanFileStore(filepath.Join(cliDir, "sessions"), opts, seen, &out)
	}
	return out, nil
}

// ── shared chain model ──────────────────────────────────────────────

type chainNode struct {
	id       int64
	parentID int64
	hasParen bool
	ts       string
	msg      map[string]any
}

type callMeta struct {
	name      string
	kind      string
	class     string
	startedAt time.Time
	hasStart  bool
}

type sessionInfo struct {
	id          string
	model       string
	provider    string
	createdTS   string
	updatedTS   string
	parentID    string
	mainHead    int64
	hasMainHead bool
	subagentIDs []subagentHead
}

type subagentHead struct {
	agentID string
	headID  int64
}

type chainBuilder struct {
	attr           contract.Attribution
	diag           *sources.Diagnostics
	extID          string
	sessionID      string
	parentExternal string
	subAgentID     string
	scanPrompts    bool
	defaultModel   string
	defaultProv    string
	fallbackStart  string
	fallbackEnd    string

	firstTS   string
	lastTS    string
	modelSlug string
	provider  string
	turns     []contract.Turn
	actions   []contract.ActionEvent
	prompts   *sources.PromptScanner
	calls     map[string]callMeta
	seenCalls map[string]bool
	seenRes   map[string]bool
	seenMsgs  map[string]bool
	seenReqs  map[string]bool
	seq       int
	sawMsg    bool
}

func buildChainSession(info sessionInfo, chain []chainNode, parentExternal, subAgentID string, scanPrompts bool, opts sources.ScanOpts) *contract.Session {
	if len(chain) == 0 {
		return nil
	}
	extID := info.id
	if subAgentID != "" {
		extID = info.id + ":" + subAgentID
	}
	b := &chainBuilder{
		attr:           opts.Attribution,
		diag:           opts.Diagnostics,
		extID:          extID,
		sessionID:      sources.SessionID(slug, extID),
		parentExternal: parentExternal,
		subAgentID:     subAgentID,
		scanPrompts:    scanPrompts,
		defaultModel:   info.model,
		defaultProv:    info.provider,
		fallbackStart:  info.createdTS,
		fallbackEnd:    info.updatedTS,
		modelSlug:      info.model,
		provider:       info.provider,
		prompts:        sources.NewPromptScanner(),
		calls:          map[string]callMeta{},
		seenCalls:      map[string]bool{},
		seenRes:        map[string]bool{},
		seenMsgs:       map[string]bool{},
		seenReqs:       map[string]bool{},
	}
	for _, node := range chain {
		b.consume(node)
	}
	if !b.sawMsg && len(b.turns) == 0 && len(b.actions) == 0 && len(b.prompts.Hits()) == 0 {
		return nil
	}
	var started, ended string
	if subAgentID != "" {
		started = firstNonEmpty(b.firstTS, b.lastTS, info.createdTS, info.updatedTS)
		ended = firstNonEmpty(b.lastTS, b.firstTS, info.updatedTS, info.createdTS, started)
	} else {
		started = firstNonEmpty(info.createdTS, b.firstTS, b.lastTS, info.updatedTS)
		ended = firstNonEmpty(info.updatedTS, b.lastTS, b.firstTS, info.createdTS, started)
		if b.lastTS > ended {
			ended = b.lastTS
		}
	}
	if started == "" {
		return nil
	}
	if ended == "" {
		ended = started
	}
	turns := b.turns
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: redact.Cap(b.provider, 200),
			ModelSlug:     redact.Cap(b.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           b.actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	parent := firstNonEmpty(parentExternal, info.parentID)
	if parent != "" && parent != extID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return &sess
}

func (b *chainBuilder) consume(node chainNode) {
	msg := node.msg
	if msg == nil {
		return
	}
	meta := sources.Sub(msg, "metadata")
	if meta == nil {
		meta = sources.Sub(msg, "meta")
	}
	ts := node.ts
	if ts == "" && meta != nil {
		ts = tsFromAny(meta["created_at"])
	}
	if ts != "" {
		if b.firstTS == "" {
			b.firstTS = ts
		}
		b.lastTS = ts
	}
	eventTS := firstNonEmpty(ts, b.lastTS, b.firstTS, b.fallbackStart, b.fallbackEnd)
	key := strings.TrimSpace(sources.Str(msg, "message_id"))
	if key == "" {
		key = fmt.Sprintf("node_%d", node.id)
	}
	if b.seenMsgs[key] {
		return
	}
	b.seenMsgs[key] = true
	b.sawMsg = true
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	switch role {
	case "user":
		if !b.scanPrompts {
			return
		}
		if meta != nil {
			if v, ok := meta["is_user_input"]; ok {
				if bv, ok := v.(bool); ok && !bv {
					return
				}
			}
		}
		text := contentText(msg["content"])
		if text != "" && !isSystemText(text) {
			b.prompts.ScanText(text)
		}
	case "assistant":
		requestID := ""
		if meta != nil {
			requestID = strings.TrimSpace(sources.Str(meta, "request_id"))
		}
		if requestID != "" {
			if b.seenReqs[requestID] {
				return
			}
			b.seenReqs[requestID] = true
		}
		provider := ""
		model := ""
		if meta != nil {
			provider = firstNonEmpty(
				strings.TrimSpace(sources.Str(meta, "generation_provider")),
				strings.TrimSpace(sources.Str(meta, "provider")),
			)
			model = firstNonEmpty(
				strings.TrimSpace(sources.Str(meta, "generation_model")),
				strings.TrimSpace(sources.Str(meta, "model")),
			)
		}
		if provider == "" {
			provider = b.provider
		}
		if model == "" {
			model = b.modelSlug
		}
		if provider != "" {
			b.provider = provider
		}
		if model != "" {
			b.modelSlug = model
		}
		if meta != nil {
			if metrics := sources.Sub(meta, "metrics"); metrics != nil {
				hasUsage := false
				for _, k := range []string{"input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens"} {
					if _, ok := metrics[k]; ok {
						hasUsage = true
						break
					}
				}
				if hasUsage {
					inputs := nonNeg(numField(metrics, "input_tokens", "inputTokens"))
					outputs := nonNeg(numField(metrics, "output_tokens", "outputTokens"))
					cacheRead := nonNeg(numField(metrics, "cache_read_tokens", "cacheReadTokens"))
					cacheWrite := nonNeg(numField(metrics, "cache_creation_tokens", "cacheCreationTokens"))
					turnID := firstNonEmpty(requestID, key, fmt.Sprintf("node_%d", node.id))
					if len(b.turns) >= maxTurns {
						last := &b.turns[len(b.turns)-1]
						last.InputTokens += inputs
						last.OutputTokens += outputs
						last.CacheReadTokens += cacheRead
						last.CacheWriteTokens += cacheWrite
					} else {
						b.turns = append(b.turns, contract.Turn{
							TurnID:           redact.Cap(turnID, 200),
							TS:               eventTS,
							ModelProvider:    redact.Cap(provider, 200),
							ModelSlug:        redact.Cap(model, 200),
							InputTokens:      inputs,
							OutputTokens:     outputs,
							CacheReadTokens:  cacheRead,
							CacheWriteTokens: cacheWrite,
						})
					}
				}
			}
		}
		tcs, _ := msg["tool_calls"].([]any)
		for _, item := range tcs {
			tc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(sources.Str(tc, "name"))
			callID := firstNonEmpty(strings.TrimSpace(sources.Str(tc, "id")), strings.TrimSpace(sources.Str(tc, "tool_call_id")))
			args := tc["arguments"]
			if fn := sources.Sub(tc, "function"); fn != nil {
				if name == "" {
					name = strings.TrimSpace(sources.Str(fn, "name"))
				}
				if args == nil {
					args = fn["arguments"]
				}
			}
			if name == "" {
				continue
			}
			b.addCall(name, callID, inputValue(args), eventTS)
		}
	case "tool":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(msg, "tool_call_id")),
			strings.TrimSpace(sources.Str(msg, "toolCallId")),
		)
		b.addResult(callID, eventTS)
	}
}

func (b *chainBuilder) addCall(name, callID, input, eventTS string) {
	if len(b.actions) >= maxActions {
		return
	}
	if callID != "" {
		if b.seenCalls[callID] {
			return
		}
		b.seenCalls[callID] = true
	}
	kind, class, redacted, signals := sources.Classify(toolClass(name), input)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "chain", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       redacted,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
	}
	if callID != "" {
		a.ToolCallID = redact.Cap(callID, 200)
		started, _ := time.Parse(time.RFC3339, eventTS)
		b.calls[callID] = callMeta{name: name, kind: kind, class: class, startedAt: started, hasStart: !started.IsZero()}
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(redacted)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(redacted)
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *chainBuilder) addResult(callID, eventTS string) {
	if len(b.actions) >= maxActions || callID == "" || b.seenRes[callID] {
		return
	}
	meta, ok := b.calls[callID]
	if !ok {
		return
	}
	b.seenRes[callID] = true
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(b.sessionID, "chain", b.seq),
		SessionID: b.sessionID,
		Seq:       b.seq,
		TS:        eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	a.ToolCallID = redact.Cap(callID, 200)
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if meta.hasStart {
		if ended, err := time.Parse(time.RFC3339, eventTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d >= 0 && d <= maxDurationMS {
				v := d
				a.DurationMS = &v
			}
		}
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── SQLite sessions.db ──────────────────────────────────────────────

func scanSQLiteStore(dbPath string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	info, err := os.Lstat(dbPath)
	if err != nil {
		return
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "devin sessions.db could not be opened")
		return
	}
	defer cleanup()
	sessionCols, err := tableColumns(db, "sessions")
	if err != nil || len(sessionCols) == 0 || !sessionCols["id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions table unavailable")
		return
	}
	nodeCols, err := tableColumns(db, "message_nodes")
	if err != nil || len(nodeCols) == 0 {
		nodeCols = nil
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin message_nodes table unavailable")
	}
	subCols := map[string]bool{}
	if cols, err := tableColumns(db, "subagent_heads"); err == nil {
		subCols = cols
	}

	query := buildSessionsQuery(sessionCols)
	rows, err := db.Query(query)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions query failed")
		return
	}
	defer rows.Close()
	malformedSessions, malformedNodes := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-row", malformedSessions, "devin session rows skipped")
		opts.Diagnostics.AddCount("malformed-chat-message", malformedNodes, "devin chat message nodes skipped")
	}()
	for rows.Next() {
		var id, cwd, model, title, metadataRaw string
		var createdRaw, updatedRaw, mainHeadRaw any
		if err := rows.Scan(&id, &cwd, &model, &createdRaw, &updatedRaw, &title, &mainHeadRaw, &metadataRaw); err != nil {
			malformedSessions++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformedSessions++
			continue
		}
		if seen[id] {
			continue
		}
		createdTS := sqlTime(createdRaw)
		updatedTS := sqlTime(updatedRaw)
		if updatedTS != "" && opts.SinceMillis > 0 {
			if t, err := time.Parse(time.RFC3339, updatedTS); err == nil && t.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		_ = cwd
		_ = title
		info := sessionInfo{
			id:        id,
			model:     strings.TrimSpace(model),
			createdTS: createdTS,
			updatedTS: updatedTS,
		}
		if head, ok := intFromAny(mainHeadRaw); ok && head > 0 {
			info.mainHead = head
			info.hasMainHead = true
		}
		if metadataRaw != "" {
			var rm map[string]any
			if json.Unmarshal([]byte(metadataRaw), &rm) == nil && rm != nil {
				for _, key := range []string{"parent_session_id", "parent_session", "parentSessionId", "parentSession"} {
					if parent := strings.TrimSpace(sources.Str(rm, key)); parent != "" {
						info.parentID = parentExternalID(parent)
						break
					}
				}
				if prov := firstNonEmpty(
					strings.TrimSpace(sources.Str(rm, "provider")),
					strings.TrimSpace(sources.Str(rm, "generation_provider")),
				); prov != "" && info.provider == "" {
					info.provider = prov
				}
			}
		}
		if len(subCols) > 0 && subCols["session_id"] && subCols["agent_id"] && subCols["chain_node_id"] {
			info.subagentIDs = loadSubagentHeads(db, id, subCols)
		}
		nodes := []chainNode{}
		if len(nodeCols) > 0 {
			nodes, malformedNodes = loadSQLiteNodes(db, id, nodeCols, malformedNodes)
		}
		if len(nodes) == 0 {
			continue
		}
		chain := activeChain(nodes, info.mainHead, info.hasMainHead)
		mainSess := buildChainSession(info, chain, "", "", true, opts)
		if mainSess == nil || beforeSince(mainSess, opts.SinceMillis) || seen[mainSess.ExternalSessionID] {
			continue
		}
		seen[mainSess.ExternalSessionID] = true
		*out = append(*out, *mainSess)
		visited := map[int64]bool{}
		for _, n := range chain {
			visited[n.id] = true
		}
		for _, sub := range info.subagentIDs {
			if sub.agentID == "" || sub.headID <= 0 {
				continue
			}
			raw := activeChain(nodes, sub.headID, true)
			childChain := make([]chainNode, 0, len(raw))
			for _, n := range raw {
				if visited[n.id] {
					continue
				}
				childChain = append(childChain, n)
			}
			if len(childChain) == 0 {
				continue
			}
			for _, n := range childChain {
				visited[n.id] = true
			}
			child := buildChainSession(info, childChain, id, sub.agentID, false, opts)
			if child == nil || beforeSince(child, opts.SinceMillis) || seen[child.ExternalSessionID] {
				continue
			}
			seen[child.ExternalSessionID] = true
			*out = append(*out, *child)
		}
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "devin sessions scan ended early")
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

func nullExpr(cols map[string]bool, names ...string) string {
	if c := pickCol(cols, names...); c != "" {
		return c
	}
	return "NULL"
}

func buildSessionsQuery(cols map[string]bool) string {
	orderCol := nullExpr(cols, "created_at", "last_activity_at")
	if orderCol == "NULL" {
		orderCol = "rowid"
	}
	return fmt.Sprintf(
		`SELECT CAST(id AS TEXT), %s, %s, %s, %s, %s, %s, %s FROM sessions ORDER BY %s ASC LIMIT %d`,
		textExpr(cols, "working_directory"),
		textExpr(cols, "model"),
		nullExpr(cols, "created_at"),
		nullExpr(cols, "last_activity_at"),
		textExpr(cols, "title"),
		nullExpr(cols, "main_chain_id"),
		textExpr(cols, "metadata"),
		orderCol,
		maxSessionsPerDB,
	)
}

func loadSQLiteNodes(db *sql.DB, sessionID string, cols map[string]bool, malformed int) ([]chainNode, int) {
	if !cols["session_id"] || !cols["chat_message"] {
		return nil, malformed
	}
	nodeExpr := "rowid"
	orderExpr := "rowid ASC"
	if cols["node_id"] {
		nodeExpr = "node_id"
		orderExpr = "node_id ASC"
	} else if cols["row_id"] {
		nodeExpr = "row_id"
		orderExpr = "row_id ASC"
	}
	parentExpr := "NULL"
	if cols["parent_node_id"] {
		parentExpr = "parent_node_id"
	}
	tsExpr := "NULL"
	if cols["created_at"] {
		tsExpr = "created_at"
	}
	query := fmt.Sprintf(
		`SELECT %s, %s, COALESCE(chat_message,''), %s FROM message_nodes WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT %d`,
		nodeExpr, parentExpr, tsExpr, orderExpr, maxNodesPerSess,
	)
	rows, err := db.Query(query, sessionID)
	if err != nil {
		return nil, malformed
	}
	defer rows.Close()
	var out []chainNode
	for rows.Next() {
		var idRaw, parentRaw, chatRaw, tsRaw any
		if err := rows.Scan(&idRaw, &parentRaw, &chatRaw, &tsRaw); err != nil {
			malformed++
			continue
		}
		id, ok := intFromAny(idRaw)
		if !ok {
			malformed++
			continue
		}
		msg, ok := parseChatMessage(chatRaw)
		if !ok {
			malformed++
			continue
		}
		parent, hasParent := intFromAny(parentRaw)
		out = append(out, chainNode{
			id: id, parentID: parent, hasParen: hasParent,
			ts: sqlTime(tsRaw), msg: msg,
		})
	}
	return out, malformed
}

func loadSubagentHeads(db *sql.DB, sessionID string, cols map[string]bool) []subagentHead {
	orderExpr := "rowid ASC"
	if cols["updated_at"] {
		orderExpr = "updated_at ASC"
	}
	rows, err := db.Query(
		fmt.Sprintf(`SELECT CAST(agent_id AS TEXT), chain_node_id FROM subagent_heads WHERE session_id = CAST(? AS TEXT) ORDER BY %s LIMIT 200`, orderExpr),
		sessionID,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []subagentHead
	for rows.Next() {
		var agentID string
		var headRaw any
		if err := rows.Scan(&agentID, &headRaw); err != nil {
			continue
		}
		head, ok := intFromAny(headRaw)
		if !ok || strings.TrimSpace(agentID) == "" {
			continue
		}
		out = append(out, subagentHead{agentID: strings.TrimSpace(agentID), headID: head})
	}
	return out
}

// ── file-backed sessions/<id>/{meta.json,log.jsonl} ─────────────────

func scanFileStore(root string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	count := 0
	for _, entry := range entries {
		if !entry.Type().IsDir() {
			continue
		}
		if count >= maxFileSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional devin file-store sessions skipped")
			break
		}
		count++
		dir := filepath.Join(root, entry.Name())
		metaPath := filepath.Join(dir, "meta.json")
		logPath := filepath.Join(dir, "log.jsonl")
		if !regularNonSymlink(metaPath) || !regularNonSymlink(logPath) {
			continue
		}
		metaData, err := sources.ReadFileBounded(metaPath, maxMetaBytes)
		if err != nil {
			opts.Diagnostics.AddCount("malformed-session-meta", 1, "devin session meta.json could not be read")
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(metaData, &raw); err != nil || raw == nil {
			opts.Diagnostics.AddCount("malformed-session-meta", 1, "devin session meta.json is malformed")
			continue
		}
		id := strings.TrimSpace(sources.Str(raw, "id"))
		if id == "" {
			id = strings.TrimSpace(entry.Name())
		}
		if id == "" || seen[id] {
			continue
		}
		info := sessionInfo{
			id:        id,
			model:     strings.TrimSpace(sources.Str(raw, "model")),
			createdTS: tsFromAny(raw["created_at"]),
			updatedTS: tsFromAny(raw["last_activity_at"]),
		}
		for _, key := range []string{"parent_session_id", "parent_session", "parentSessionId", "parentSession"} {
			if parent := strings.TrimSpace(sources.Str(raw, key)); parent != "" {
				info.parentID = parentExternalID(parent)
				break
			}
		}
		if head, ok := intFromAny(raw["main_chain_id"]); ok && head > 0 {
			info.mainHead = head
			info.hasMainHead = true
		}
		info.subagentIDs = metaSubagentHeads(raw)
		var nodes []chainNode
		var logSubagents []subagentHead
		malformed := 0
		_ = sources.EachLineWithDiagnostics(logPath, opts.Diagnostics, func(rec map[string]any) bool {
			kind := strings.ToLower(strings.TrimSpace(sources.Str(rec, "kind")))
			at := tsFromAny(rec["at"])
			switch kind {
			case "node":
				node := sources.Sub(rec, "node")
				if node == nil {
					malformed++
					return true
				}
				nodeID, ok := intFromAny(node["id"])
				if !ok {
					malformed++
					return true
				}
				msg := sources.Sub(node, "message")
				if msg == nil {
					malformed++
					return true
				}
				parent, hasParent := intFromAny(node["parent_id"])
				ts := at
				if ts == "" {
					ts = tsFromAny(node["created_at"])
				}
				nodes = append(nodes, chainNode{id: nodeID, parentID: parent, hasParen: hasParent, ts: ts, msg: msg})
			case "subagent_head":
				agentID := strings.TrimSpace(sources.Str(rec, "agent_id"))
				head, ok := intFromAny(rec["chain_node_id"])
				if agentID != "" && ok {
					logSubagents = append(logSubagents, subagentHead{agentID: agentID, headID: head})
				}
			}
			return true
		})
		opts.Diagnostics.AddCount("malformed-chat-message", malformed, "devin log nodes skipped")
		if len(info.subagentIDs) == 0 {
			info.subagentIDs = logSubagents
		}
		if len(nodes) == 0 {
			continue
		}
		chain := activeChain(nodes, info.mainHead, info.hasMainHead)
		mainSess := buildChainSession(info, chain, "", "", true, opts)
		if mainSess == nil || beforeSince(mainSess, opts.SinceMillis) || seen[mainSess.ExternalSessionID] {
			continue
		}
		seen[mainSess.ExternalSessionID] = true
		*out = append(*out, *mainSess)
		visited := map[int64]bool{}
		for _, n := range chain {
			visited[n.id] = true
		}
		for _, sub := range info.subagentIDs {
			if sub.agentID == "" || sub.headID <= 0 {
				continue
			}
			raw := activeChain(nodes, sub.headID, true)
			childChain := make([]chainNode, 0, len(raw))
			for _, n := range raw {
				if visited[n.id] {
					continue
				}
				childChain = append(childChain, n)
			}
			if len(childChain) == 0 {
				continue
			}
			for _, n := range childChain {
				visited[n.id] = true
			}
			child := buildChainSession(info, childChain, id, sub.agentID, false, opts)
			if child == nil || beforeSince(child, opts.SinceMillis) || seen[child.ExternalSessionID] {
				continue
			}
			seen[child.ExternalSessionID] = true
			*out = append(*out, *child)
		}
	}
}

func metaSubagentHeads(raw map[string]any) []subagentHead {
	var out []subagentHead
	switch v := raw["subagent_heads"].(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, agentID := range keys {
			if head, ok := intFromAny(v[agentID]); ok {
				out = append(out, subagentHead{agentID: agentID, headID: head})
			} else if m, ok := v[agentID].(map[string]any); ok {
				if head, ok := intFromAny(firstPresent(m, "chain_node_id", "head")); ok {
					out = append(out, subagentHead{agentID: agentID, headID: head})
				}
			}
		}
	case []any:
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			agentID := strings.TrimSpace(sources.Str(m, "agent_id"))
			head, ok := intFromAny(firstPresent(m, "chain_node_id", "head"))
			if agentID != "" && ok {
				out = append(out, subagentHead{agentID: agentID, headID: head})
			}
		}
	}
	return out
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func parseChatMessage(raw any) (map[string]any, bool) {
	switch v := raw.(type) {
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) != nil || m == nil {
			return nil, false
		}
		return m, true
	case []byte:
		return parseChatMessage(string(v))
	case map[string]any:
		return v, true
	default:
		return nil, false
	}
}

// activeChain walks parent links from head (or all nodes sorted by id when no
// usable head exists), reversing into chronological root->head order.
func activeChain(nodes []chainNode, head int64, hasHead bool) []chainNode {
	if len(nodes) == 0 {
		return nil
	}
	byID := make(map[int64]chainNode, len(nodes))
	for _, n := range nodes {
		if _, exists := byID[n.id]; !exists {
			byID[n.id] = n
		}
	}
	if hasHead {
		if _, ok := byID[head]; ok {
			var chain []chainNode
			seen := map[int64]bool{}
			cursor := head
			for {
				if seen[cursor] {
					break
				}
				n, ok := byID[cursor]
				if !ok {
					break
				}
				seen[cursor] = true
				chain = append(chain, n)
				if !n.hasParen || n.parentID == 0 {
					break
				}
				cursor = n.parentID
			}
			for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
				chain[i], chain[j] = chain[j], chain[i]
			}
			return chain
		}
	}
	out := make([]chainNode, 0, len(nodes))
	seen := map[int64]bool{}
	for _, n := range nodes {
		if seen[n.id] {
			continue
		}
		seen[n.id] = true
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func toolClass(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "terminal", "shell", "run_command", "execute_command", "run_terminal_cmd", "bash", "exec":
		return "Bash"
	case "read_file", "view_file", "read":
		return "Read"
	case "write_file", "create_file", "write":
		return "Write"
	case "edit_file", "str_replace", "str_replace_editor", "apply_patch", "edit":
		return "Edit"
	case "list_dir", "list_files", "glob":
		return "Glob"
	case "grep", "search", "search_files":
		return "Grep"
	case "web_fetch", "fetch_url", "fetch":
		return "FetchURL"
	default:
		return name
	}
}

func inputValue(v any) string {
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

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				if text := sources.Str(m, "text"); text != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func isSystemText(text string) bool {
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

func regularNonSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func intFromAny(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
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
			}
		}
	}
	return 0
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func tsFromAny(v any) string {
	switch t := v.(type) {
	case string:
		return sources.NormalizeTS(t)
	case float64:
		if t <= 0 {
			return ""
		}
		return sources.NormalizeTS(t)
	case int64:
		if t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			return time.UnixMilli(t).UTC().Format(time.RFC3339)
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return tsFromAny(i)
		}
		if f, err := t.Float64(); err == nil {
			return tsFromAny(f)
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
		return tsFromAny(t)
	case float64:
		return tsFromAny(t)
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimSuffix(raw, ".jsonl")
	raw = strings.TrimSuffix(raw, ".json")
	return raw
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
