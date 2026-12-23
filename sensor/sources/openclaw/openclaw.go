// Package openclaw reads OpenClaw session transcripts from the per-agent
// state store (~/.openclaw, OPENCLAW_HOME, or OPENCLAW_STATE_DIR):
//
//   - current SQLite stores at agents/<agentId>/agent/openclaw-agent.sqlite
//     (session_windows metadata + transcript_events event payloads, including
//     event_zstd compressed payloads), read through WAL-safe snapshots; and
//   - legacy/archived JSONL transcripts under agents/<agentId>/sessions/
//     (active <sessionId>.jsonl plus .deleted/.reset/.bak archives, optionally
//     .zst compressed) and the older flat state/sessions directory.
//
// Transcript events use the Pi-derived session tree format: a session header
// followed by message/model_change/custom/compaction entries. Tool calls,
// tool results (with details exit code/duration), and bashExecution messages
// map to actions. Prompt-secret scanning is limited to visible human user
// prompt text; synthetic/internal/inter-session/runtime-context/custom
// messages, summaries, reasoning, tool results, and shell output are excluded.
package openclaw

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "openclaw"

const (
	maxAgents           = 100
	maxTranscriptFiles  = 1000
	maxSessionsPerDB    = 2000
	maxEventsPerSession = 5000
	maxTurns            = 2000
	maxActions          = 5000
	maxEventJSONBytes   = 4 * 1024 * 1024
	maxDurationMS       = 31_536_000_000
	runtimeContextBegin = "<<<BEGIN_OPENCLAW_INTERNAL_CONTEXT>>>"
	runtimeContextEnd   = "<<<END_OPENCLAW_INTERNAL_CONTEXT>>>"
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return paths.Resolve("openclaw.state") != "" }

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, stateDir := range paths.ResolveAll("openclaw.state") {
		scanStateSQLite(stateDir, opts, seen, &out)
		scanStateJSONL(stateDir, opts, seen, &out)
	}
	return out, nil
}

func agentDirs(stateDir string, diag *sources.Diagnostics) []string {
	agentsRoot := filepath.Join(stateDir, "agents")
	entries, err := os.ReadDir(agentsRoot)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if !entry.Type().IsDir() {
			continue
		}
		if len(out) >= maxAgents {
			diag.AddCount("agent-limit-reached", 1, "additional openclaw agents skipped")
			break
		}
		out = append(out, filepath.Join(agentsRoot, entry.Name()))
	}
	return out
}

// ── current per-agent SQLite transcript store ───────────────────────

type sessionMeta struct {
	id            string
	sessionKey    string
	createdTS     string
	updatedTS     string
	startedTS     string
	endedTS       string
	modelProvider string
	modelSlug     string
	parentKey     string
	spawnedBy     string
	parentSession string
}

func scanStateSQLite(stateDir string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	for _, agentDir := range agentDirs(stateDir, opts.Diagnostics) {
		dbPath := filepath.Join(agentDir, "agent", "openclaw-agent.sqlite")
		info, err := os.Lstat(dbPath)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		scanSQLiteDB(dbPath, opts, seen, out)
	}
}

func scanSQLiteDB(dbPath string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "openclaw-agent.sqlite could not be opened")
		return
	}
	defer cleanup()

	eventCols, err := tableColumns(db, "transcript_events")
	if err != nil || len(eventCols) == 0 || !eventCols["session_id"] {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "openclaw transcript_events table unavailable")
		return
	}
	metas := loadSessionMetas(db, opts.Diagnostics)
	eventQuery := buildEventQuery(eventCols)
	malformedEvents := 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-transcript-event", malformedEvents, "openclaw transcript event rows skipped")
	}()

	for _, meta := range metas {
		if meta.id == "" || seen[meta.id] {
			continue
		}
		if opts.SinceMillis > 0 && meta.endedTS != "" && meta.startedTS != "" {
			endMS, err1 := time.Parse(time.RFC3339, meta.endedTS)
			startMS, err2 := time.Parse(time.RFC3339, meta.startedTS)
			if err1 == nil && err2 == nil && endMS.UnixMilli() < opts.SinceMillis && startMS.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		builder := newSessionBuilder(opts.Attribution, opts.Diagnostics, meta.id, meta.startedTS, meta.endedTS,
			meta.modelProvider, meta.modelSlug, meta.parentSession)
		rows, err := db.Query(eventQuery, meta.id)
		if err != nil {
			opts.Diagnostics.AddCount("sqlite-query-failed", 1, "openclaw transcript_events query failed")
			continue
		}
		for rows.Next() {
			var seq int64
			var eventJSON, eventZstd, createdRaw any
			if err := rows.Scan(&seq, &eventJSON, &eventZstd, &createdRaw); err != nil {
				malformedEvents++
				continue
			}
			createdTS := sqlTime(createdRaw)
			payload, ok := decodeEventPayload(eventJSON, eventZstd, opts.Diagnostics)
			if !ok {
				malformedEvents++
				continue
			}
			entry, ok := decodeEventObject(payload)
			if !ok {
				malformedEvents++
				continue
			}
			builder.consumeEntry(entry, createdTS)
		}
		if err := rows.Err(); err != nil {
			opts.Diagnostics.AddCount("sqlite-query-failed", 1, "openclaw transcript_events scan ended early")
		}
		_ = rows.Close()
		sess := builder.finalize()
		if sess == nil {
			continue
		}
		if beforeSince(sess, opts.SinceMillis) {
			continue
		}
		if seen[sess.ExternalSessionID] {
			continue
		}
		seen[sess.ExternalSessionID] = true
		*out = append(*out, *sess)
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

func loadSessionMetas(db *sql.DB, diag *sources.Diagnostics) []sessionMeta {
	var metas []sessionMeta
	cols, err := tableColumns(db, "session_windows")
	if err == nil && len(cols) > 0 && cols["session_id"] {
		orderCol := nullExpr(cols, "updated_at", "created_at")
		if orderCol == "NULL" {
			orderCol = "rowid"
		}
		query := fmt.Sprintf(
			`SELECT CAST(session_id AS TEXT), %s, %s, %s, %s, %s, %s, %s, %s, %s FROM session_windows ORDER BY %s ASC LIMIT %d`,
			textExpr(cols, "session_key"),
			nullExpr(cols, "created_at"),
			nullExpr(cols, "updated_at"),
			nullExpr(cols, "started_at"),
			nullExpr(cols, "ended_at"),
			textExpr(cols, "model_provider"),
			textExpr(cols, "model"),
			textExpr(cols, "parent_session_key"),
			textExpr(cols, "spawned_by"),
			orderCol,
			maxSessionsPerDB,
		)
		rows, err := db.Query(query)
		if err != nil {
			diag.AddCount("sqlite-query-failed", 1, "openclaw session_windows query failed")
		} else {
			malformed := 0
			for rows.Next() {
				var m sessionMeta
				var createdRaw, updatedRaw, startedRaw, endedRaw any
				if err := rows.Scan(&m.id, &m.sessionKey, &createdRaw, &updatedRaw, &startedRaw, &endedRaw,
					&m.modelProvider, &m.modelSlug, &m.parentKey, &m.spawnedBy); err != nil {
					malformed++
					continue
				}
				m.id = strings.TrimSpace(m.id)
				if m.id == "" {
					malformed++
					continue
				}
				m.createdTS = sqlTime(createdRaw)
				m.updatedTS = sqlTime(updatedRaw)
				m.startedTS = firstNonEmpty(sqlTime(startedRaw), m.createdTS, m.updatedTS)
				m.endedTS = firstNonEmpty(sqlTime(endedRaw), m.updatedTS, m.startedTS)
				metas = append(metas, m)
			}
			if err := rows.Err(); err != nil {
				diag.AddCount("sqlite-query-failed", 1, "openclaw session_windows scan ended early")
			}
			_ = rows.Close()
			diag.AddCount("malformed-session-row", malformed, "openclaw session rows skipped")
		}
	} else {
		rows, err := db.Query(fmt.Sprintf(
			`SELECT DISTINCT CAST(session_id AS TEXT) FROM transcript_events WHERE session_id IS NOT NULL LIMIT %d`,
			maxSessionsPerDB,
		))
		if err != nil {
			diag.AddCount("sqlite-query-failed", 1, "openclaw transcript session list failed")
		} else {
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					continue
				}
				if id = strings.TrimSpace(id); id != "" {
					metas = append(metas, sessionMeta{id: id})
				}
			}
			_ = rows.Close()
		}
	}

	// Resolve parent session keys to current session ids using both
	// session_nodes and the windows we loaded.
	keyToID := map[string]string{}
	if nodeCols, err := tableColumns(db, "session_nodes"); err == nil && nodeCols["session_key"] && nodeCols["current_session_id"] {
		if rows, err := db.Query(`SELECT CAST(session_key AS TEXT), CAST(current_session_id AS TEXT) FROM session_nodes LIMIT 5000`); err == nil {
			for rows.Next() {
				var key, id string
				if err := rows.Scan(&key, &id); err == nil && key != "" && id != "" {
					keyToID[key] = id
				}
			}
			_ = rows.Close()
		}
	}
	for _, m := range metas {
		if m.sessionKey != "" {
			if _, ok := keyToID[m.sessionKey]; !ok {
				keyToID[m.sessionKey] = m.id
			}
		}
	}
	for i := range metas {
		for _, key := range []string{metas[i].parentKey, metas[i].spawnedBy} {
			if key == "" {
				continue
			}
			if id := keyToID[key]; id != "" && id != metas[i].id {
				metas[i].parentSession = id
				break
			}
		}
	}
	return metas
}

func buildEventQuery(cols map[string]bool) string {
	eventJSONExpr := "NULL"
	if cols["event_json"] {
		eventJSONExpr = "event_json"
	}
	eventZstdExpr := "NULL"
	if cols["event_zstd"] {
		eventZstdExpr = "event_zstd"
	}
	createdExpr := "NULL"
	if cols["created_at"] {
		createdExpr = "created_at"
	}
	return fmt.Sprintf(
		`SELECT seq, %s, %s, %s FROM transcript_events WHERE session_id = CAST(? AS TEXT) ORDER BY seq ASC LIMIT %d`,
		eventJSONExpr, eventZstdExpr, createdExpr, maxEventsPerSession,
	)
}

func decodeEventPayload(eventJSON, eventZstd any, diag *sources.Diagnostics) ([]byte, bool) {
	if s := rawString(eventJSON); strings.TrimSpace(s) != "" {
		return []byte(s), true
	}
	if b := rawBytes(eventZstd); len(b) > 0 {
		out, err := decodeZstdBounded(b, maxEventJSONBytes)
		if err != nil {
			diag.AddCount("transcript-decompression-failed", 1, "openclaw compressed transcript event skipped")
			return nil, false
		}
		return out, true
	}
	return nil, false
}

func decodeZstdBounded(b []byte, maxBytes int) ([]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderMaxMemory(128<<20))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxBytes {
		return nil, fmt.Errorf("decompressed transcript event exceeds bound")
	}
	return out, nil
}

func rawString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return ""
	}
}

func rawBytes(v any) []byte {
	switch t := v.(type) {
	case []byte:
		return t
	case string:
		return []byte(t)
	default:
		return nil
	}
}

func decodeEventObject(data []byte) (map[string]any, bool) {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// ── legacy / archived JSONL transcripts ─────────────────────────────

func scanStateJSONL(stateDir string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	for _, agentDir := range agentDirs(stateDir, opts.Diagnostics) {
		scanTranscriptDir(filepath.Join(agentDir, "sessions"), opts, seen, out)
	}
	// Older layouts kept sessions directly under the state directory.
	scanTranscriptDir(filepath.Join(stateDir, "sessions"), opts, seen, out)
}

func scanTranscriptDir(dir string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	count := 0
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		if !isTranscriptFileName(name) {
			continue
		}
		if count >= maxTranscriptFiles {
			opts.Diagnostics.AddCount("transcript-file-limit-reached", 1, "additional openclaw transcript files skipped")
			break
		}
		count++
		fp := filepath.Join(dir, name)
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		builder := newSessionBuilder(opts.Attribution, opts.Diagnostics, "", "", "", "", "", "")
		_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(m map[string]any) bool {
			builder.consumeEntry(m, "")
			return true
		})
		sess := builder.finalize()
		if sess == nil || beforeSince(sess, opts.SinceMillis) || seen[sess.ExternalSessionID] {
			continue
		}
		seen[sess.ExternalSessionID] = true
		*out = append(*out, *sess)
	}
}

func isTranscriptFileName(name string) bool {
	normalized := name
	if strings.HasSuffix(strings.ToLower(normalized), ".zst") {
		normalized = normalized[:len(normalized)-4]
	}
	lower := strings.ToLower(normalized)
	if strings.HasSuffix(lower, ".trajectory.jsonl") || strings.Contains(lower, ".checkpoint.") {
		return false
	}
	if strings.HasSuffix(lower, ".jsonl") {
		return true
	}
	for _, marker := range []string{".jsonl.deleted.", ".jsonl.reset.", ".jsonl.bak."} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ── shared transcript event parser ──────────────────────────────────

type callMeta struct {
	name  string
	kind  string
	class string
}

type sessionBuilder struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	expectedID string

	expectedStart    string
	expectedEnd      string
	expectedProvider string
	expectedModel    string
	expectedParent   string

	headerSeen    bool
	externalID    string
	headerParent  string
	headerTS      string
	firstTS       string
	lastTS        string
	modelProvider string
	modelSlug     string
	turns         []contract.Turn
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	prompts       *sources.PromptScanner
	seq           int
	toolCalls     int
	sawMessage    bool
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, expectedID, expectedStart, expectedEnd, expectedProvider, expectedModel, expectedParent string) *sessionBuilder {
	return &sessionBuilder{
		attr:             attr,
		diag:             diag,
		expectedID:       strings.TrimSpace(expectedID),
		expectedStart:    expectedStart,
		expectedEnd:      expectedEnd,
		expectedProvider: expectedProvider,
		expectedModel:    expectedModel,
		expectedParent:   expectedParent,
		calls:            map[string]callMeta{},
		prompts:          sources.NewPromptScanner(),
	}
}

func (b *sessionBuilder) sessionID() string {
	id := b.externalID
	if id == "" {
		id = b.expectedID
	}
	if id == "" {
		return ""
	}
	return sources.SessionID(slug, id)
}

func (b *sessionBuilder) consumeEntry(m map[string]any, fallbackTS string) {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	if typ == "session" {
		if b.headerSeen {
			return
		}
		b.headerSeen = true
		if id := strings.TrimSpace(sources.Str(m, "id")); id != "" {
			b.externalID = id
		} else if b.expectedID != "" {
			b.externalID = b.expectedID
		}
		b.headerTS = firstNonEmpty(sources.NormalizeTS(m["timestamp"]), fallbackTS)
		if b.headerTS != "" {
			if b.firstTS == "" {
				b.firstTS = b.headerTS
			}
			b.lastTS = b.headerTS
		}
		if raw := strings.TrimSpace(sources.Str(m, "parentSession")); raw != "" {
			b.headerParent = parentExternalID(raw)
		}
		return
	}
	if !b.headerSeen {
		if b.expectedID == "" {
			return
		}
		b.headerSeen = true
		b.externalID = b.expectedID
	}
	sessionID := b.sessionID()
	if sessionID == "" {
		return
	}
	ts := entryTimestamp(m)
	if ts == "" {
		ts = fallbackTS
	}
	if ts != "" {
		if b.firstTS == "" {
			b.firstTS = ts
		}
		b.lastTS = ts
	}
	eventTS := firstNonEmpty(ts, b.lastTS, b.firstTS, fallbackTS)
	if eventTS == "" {
		return
	}

	switch typ {
	case "model_change":
		if p := strings.TrimSpace(sources.Str(m, "provider")); p != "" {
			b.modelProvider = p
		}
		if id := strings.TrimSpace(sources.Str(m, "modelId")); id != "" {
			b.modelSlug = id
		}
	case "message":
		msg := sources.Sub(m, "message")
		if msg == nil {
			return
		}
		b.sawMessage = true
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		entryID := redact.Cap(strings.TrimSpace(sources.Str(m, "id")), 200)
		switch role {
		case "user":
			if isUserPrompt(msg) {
				b.prompts.ScanText(sources.ContentText(msg["content"]))
			}
		case "assistant":
			if p := strings.TrimSpace(sources.Str(msg, "provider")); p != "" {
				b.modelProvider = p
			}
			model := strings.TrimSpace(sources.Str(msg, "responseModel"))
			if model == "" {
				model = strings.TrimSpace(sources.Str(msg, "model"))
			}
			if model != "" {
				b.modelSlug = model
			}
			if usage := sources.Sub(msg, "usage"); usage != nil {
				b.appendTurn(contract.Turn{
					TurnID:           turnID(entryID, len(b.turns)),
					TS:               eventTS,
					ModelProvider:    redact.Cap(b.modelProvider, 200),
					ModelSlug:        redact.Cap(b.modelSlug, 200),
					InputTokens:      usageNum(usage, "input", "input_tokens"),
					OutputTokens:     usageNum(usage, "output", "output_tokens"),
					CacheReadTokens:  usageNum(usage, "cacheRead", "cache_read_tokens"),
					CacheWriteTokens: usageNum(usage, "cacheWrite", "cache_write_tokens"),
				})
			}
			if blocks, ok := msg["content"].([]any); ok {
				for _, item := range blocks {
					block, ok := item.(map[string]any)
					if !ok || len(b.actions) >= maxActions {
						continue
					}
					bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
					if bt != "toolcall" && bt != "tool_call" {
						continue
					}
					name := strings.TrimSpace(sources.Str(block, "name"))
					if name == "" {
						continue
					}
					kind, class, input, signals := sources.Classify(name, sources.PrimaryInput(block["arguments"]))
					a := contract.ActionEvent{
						EventID:     sources.EventID(sessionID, "messages", b.seq),
						SessionID:   sessionID,
						Seq:         b.seq,
						TS:          eventTS,
						ToolName:    redact.Cap(name, 200),
						Kind:        kind,
						ToolClass:   class,
						Input:       input,
						RiskSignals: signals,
						EventType:   contract.DefaultEventType(kind),
					}
					callID := strings.TrimSpace(sources.Str(block, "id"))
					if callID != "" {
						a.ToolCallID = redact.Cap(callID, 200)
						b.calls[callID] = callMeta{name: name, kind: kind, class: class}
					}
					if kind == "fetch" {
						a.TargetHost = sources.TargetHost(input)
					}
					if kind == "read" || kind == "edit" || kind == "write" {
						a.TargetPath = sources.TargetPath(input)
					}
					b.actions = append(b.actions, a)
					b.seq++
					b.toolCalls++
				}
			}
		case "toolresult":
			if len(b.actions) >= maxActions {
				break
			}
			callID := strings.TrimSpace(sources.Str(msg, "toolCallId"))
			name := strings.TrimSpace(sources.Str(msg, "toolName"))
			meta, matched := b.calls[callID]
			if name == "" && matched {
				name = meta.name
			}
			if name == "" {
				break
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
				EventID:   sources.EventID(sessionID, "messages", b.seq),
				SessionID: sessionID,
				Seq:       b.seq,
				TS:        eventTS,
				ToolName:  redact.Cap(name, 200),
				Kind:      kind,
				ToolClass: class,
				EventType: eventType,
			}
			if callID != "" {
				a.ToolCallID = redact.Cap(callID, 200)
			}
			if details := sources.Sub(msg, "details"); details != nil {
				applyToolResultDetails(&a, details)
			}
			b.actions = append(b.actions, a)
			b.seq++
		case "bashexecution":
			if len(b.actions) >= maxActions {
				break
			}
			command := sources.Str(msg, "command")
			if strings.TrimSpace(command) == "" {
				break
			}
			kind, class, input, signals := sources.Classify("bash", command)
			a := contract.ActionEvent{
				EventID:     sources.EventID(sessionID, "messages", b.seq),
				SessionID:   sessionID,
				Seq:         b.seq,
				TS:          eventTS,
				ToolName:    "bash",
				Kind:        kind,
				ToolClass:   class,
				Input:       input,
				RiskSignals: signals,
				EventType:   contract.DefaultEventType(kind),
			}
			if entryID != "" {
				a.ToolCallID = entryID
			}
			if v, ok := intField(msg["exitCode"]); ok {
				a.ExitCode = &v
			}
			b.actions = append(b.actions, a)
			b.seq++
			b.toolCalls++
		}
	}
}

func applyToolResultDetails(a *contract.ActionEvent, details map[string]any) {
	sourcesList := []map[string]any{details}
	if nested := sources.Sub(details, "value"); nested != nil {
		sourcesList = append(sourcesList, nested)
	}
	for _, src := range sourcesList {
		if a.DurationMS == nil {
			if n, ok := intField(src["durationMs"]); ok && n >= 0 {
				v := int64(n)
				if v <= maxDurationMS {
					a.DurationMS = &v
				}
			}
		}
		if a.ExitCode == nil {
			if n, ok := intField(src["exitCode"]); ok {
				v := n
				a.ExitCode = &v
			}
		}
		if a.Decision == "" {
			switch strings.ToLower(strings.TrimSpace(sources.Str(src, "status"))) {
			case "denied":
				a.Decision = "deny"
			case "blocked":
				a.Decision = "block"
			}
		}
	}
}

func (b *sessionBuilder) appendTurn(t contract.Turn) {
	if len(b.turns) >= maxTurns {
		last := &b.turns[len(b.turns)-1]
		last.InputTokens += t.InputTokens
		last.OutputTokens += t.OutputTokens
		last.CacheReadTokens += t.CacheReadTokens
		last.CacheWriteTokens += t.CacheWriteTokens
		return
	}
	b.turns = append(b.turns, t)
}

func (b *sessionBuilder) finalize() *contract.Session {
	externalID := b.externalID
	if externalID == "" {
		externalID = b.expectedID
	}
	if externalID == "" {
		b.diag.AddCount("malformed-session-header", 1, "openclaw session header missing or invalid")
		return nil
	}
	if !b.headerSeen {
		b.diag.AddCount("malformed-session-header", 1, "openclaw session header missing or invalid")
		return nil
	}
	if !b.sawMessage {
		return nil
	}
	startedTS := firstNonEmpty(b.headerTS, b.firstTS, b.expectedStart)
	endedTS := firstNonEmpty(b.lastTS, b.headerTS, b.expectedEnd, b.expectedStart, startedTS)
	if startedTS == "" {
		return nil
	}
	provider := firstNonEmpty(b.modelProvider, b.expectedProvider)
	modelSlug := firstNonEmpty(b.modelSlug, b.expectedModel)
	turns := b.turns
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(provider, 200),
			ModelSlug:     redact.Cap(modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         sources.SessionID(slug, externalID),
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       b.attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           b.actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	parent := firstNonEmpty(b.headerParent, b.expectedParent)
	if parent != "" && parent != externalID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	return &sess
}

func isUserPrompt(msg map[string]any) bool {
	if boolValue(msg["synthetic"]) || boolValue(msg["runtimeContextCarrier"]) {
		return false
	}
	if v, ok := msg["runtimeContext"]; ok && v != nil {
		return false
	}
	if msg["operatorMessage"] != nil {
		return false
	}
	if meta := sources.Sub(msg, "__openclaw"); meta != nil && meta["beforeAgentRunBlocked"] != nil {
		return false
	}
	if prov := sources.Sub(msg, "provenance"); prov != nil {
		switch strings.ToLower(strings.TrimSpace(sources.Str(prov, "kind"))) {
		case "", "external_user":
		case "realtime_voice":
			if !strings.EqualFold(strings.TrimSpace(sources.Str(prov, "sourceChannel")), "talk") {
				return false
			}
		default:
			return false
		}
	}
	if content, ok := msg["content"].(string); ok {
		if strings.HasPrefix(content, runtimeContextBegin) || strings.HasPrefix(content, runtimeContextEnd) {
			return false
		}
	}
	return true
}

func boolValue(v any) bool {
	b, _ := v.(bool)
	return b
}

func usageNum(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				if n >= 0 {
					return int64(n)
				}
			case int64:
				if n >= 0 {
					return n
				}
			case json.Number:
				if i, err := n.Int64(); err == nil && i >= 0 {
					return i
				}
			}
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
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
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

func entryTimestamp(m map[string]any) string {
	if ts := sources.NormalizeTS(m["timestamp"]); ts != "" {
		return ts
	}
	if msg := sources.Sub(m, "message"); msg != nil {
		return sources.NormalizeTS(msg["timestamp"])
	}
	return ""
}

func turnID(entryID string, n int) string {
	if entryID != "" {
		return entryID
	}
	return fmt.Sprintf("turn_%d", n)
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
	raw = strings.TrimSuffix(raw, ".zst")
	base := raw
	if i := strings.LastIndex(strings.ToLower(base), ".jsonl"); i > 0 {
		base = base[:i]
	}
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	return base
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
