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
// map to classified actions with native or synthesized deduped call IDs,
// artifact provenance, message TurnID, and safe scalar inputs only (commands/
// argv reduced for shell -lc, paths/URIs, patterns/queries/URLs, descriptions,
// AskUser questions, patch header path, safe MCP scalars; never file contents,
// edit old/new text, prompts, metadata bodies, or outputs). Tool results pair
// by call id with structured outcomes, bash exit-code text/JSON fallback,
// foreground success 0, errors/denials 1, cancelled/timeout/background/
// in-progress/acknowledgement results without invented exits, Decision deny,
// explicit durations over timestamp deltas, and child SubAgent lineage.
// Prompt-secret scanning is limited to genuine visible human root-session
// prompt text; synthetic/internal/inter-session/runtime-context/custom
// messages, hidden/auto flags, injected reminder/XML wrappers, summaries,
// reasoning, tool results, and shell output are excluded. Symlinked/non-regular
// artifacts are refused and failures emit bounded content-free diagnostics.
package openclaw

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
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
	maxAgents              = 100
	maxTranscriptFiles     = 1000
	maxSessionsPerDB       = 2000
	maxEventsPerSession    = 5000
	maxTurns               = 2000
	maxActions             = 5000
	maxEventJSONBytes      = 4 * 1024 * 1024
	maxTranscriptFileBytes = 64 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
	maxResultText          = 256 * 1024
	maxOutcomeDepth        = 8
	runtimeContextBegin    = "<<<BEGIN_OPENCLAW_INTERNAL_CONTEXT>>>"
	runtimeContextEnd      = "<<<END_OPENCLAW_INTERNAL_CONTEXT>>>"
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "task-notification", "local-command",
		"local-command-stdout", "local-command-stderr", "command-name", "command-message",
		"command-args", "environment_details", "environment-details", "user_info",
		"rules", "git_status", "attached_files", "memory", "memories",
		"memories_applied", "relevant_memories", "context", "summary",
		"conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "timestamp", "user_rules", "workspace_layout",
		"active_file", "current_file", "additional_data", "ide_state", "open_files",
		"workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, stateDir := range paths.ResolveAll("openclaw.state") {
		if realDir(stateDir) {
			return true
		}
	}
	return false
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	for _, stateDir := range paths.ResolveAll("openclaw.state") {
		info, err := os.Lstat(stateDir)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "openclaw state directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw state root refused")
			continue
		}
		agents := agentDirs(stateDir, diag)
		scanStateSQLite(agents, opts, seen, &out)
		scanStateJSONL(stateDir, agents, opts, seen, &out)
	}
	return out, nil
}

func agentDirs(stateDir string, diag *sources.Diagnostics) []string {
	agentsRoot := filepath.Join(stateDir, "agents")
	info, err := os.Lstat(agentsRoot)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "openclaw agents directory could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw agents directory refused")
		return nil
	}
	entries, err := os.ReadDir(agentsRoot)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "openclaw agents directory could not be read")
		return nil
	}
	var out []string
	for _, entry := range entries {
		agentPath := filepath.Join(agentsRoot, entry.Name())
		agentInfo, err := os.Lstat(agentPath)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "openclaw agent directory could not be inspected")
			continue
		}
		if agentInfo.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw agent directory refused")
			continue
		}
		if !agentInfo.IsDir() {
			continue
		}
		if len(out) >= maxAgents {
			diag.AddCount("agent-limit-reached", 1, "additional openclaw agents skipped")
			break
		}
		out = append(out, agentPath)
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

func scanStateSQLite(agents []string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	for _, agentDir := range agents {
		storeDir := filepath.Join(agentDir, "agent")
		if storeInfo, err := os.Lstat(storeDir); err == nil {
			if storeInfo.Mode()&os.ModeSymlink != 0 || !storeInfo.IsDir() {
				opts.Diagnostics.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw agent store directory refused")
				continue
			}
		} else if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw agent store directory could not be inspected")
			continue
		}
		dbPath := filepath.Join(storeDir, "openclaw-agent.sqlite")
		info, err := os.Lstat(dbPath)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw-agent.sqlite could not be inspected")
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw-agent.sqlite refused")
			continue
		}
		unsafeSidecar := false
		for _, suffix := range []string{"-wal", "-shm"} {
			side, serr := os.Lstat(dbPath + suffix)
			if serr != nil {
				if !os.IsNotExist(serr) {
					opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw-agent.sqlite sidecar could not be inspected")
					unsafeSidecar = true
					break
				}
				continue
			}
			if side.Mode()&os.ModeSymlink != 0 || !side.Mode().IsRegular() {
				opts.Diagnostics.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw-agent.sqlite sidecar refused")
				unsafeSidecar = true
				break
			}
		}
		if unsafeSidecar {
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
			endTS, err1 := time.Parse(time.RFC3339Nano, meta.endedTS)
			startTS, err2 := time.Parse(time.RFC3339Nano, meta.startedTS)
			if err1 == nil && err2 == nil && endTS.UnixMilli() < opts.SinceMillis && startTS.UnixMilli() < opts.SinceMillis {
				continue
			}
		}
		isChild := strings.TrimSpace(meta.parentSession) != "" ||
			strings.TrimSpace(meta.parentKey) != "" || strings.TrimSpace(meta.spawnedBy) != ""
		builder := newSessionBuilder(opts.Attribution, opts.Diagnostics, meta.id, meta.startedTS, meta.endedTS,
			meta.modelProvider, meta.modelSlug, meta.parentSession, dbPath, !isChild)
		if fileTS := sqlTimeFileMTime(dbPath); fileTS != "" {
			builder.fileTS = fileTS
		}
		rows, err := db.Query(eventQuery, meta.id)
		if err != nil {
			opts.Diagnostics.AddCount("sqlite-query-failed", 1, "openclaw transcript_events query failed")
			continue
		}
		eventCount := 0
		limitReported := false
		for rows.Next() {
			if eventCount >= maxEventsPerSession {
				if !limitReported {
					limitReported = true
					opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional openclaw transcript events skipped")
				}
				break
			}
			var seq int64
			var eventJSON, eventZstd, createdRaw any
			if err := rows.Scan(&seq, &eventJSON, &eventZstd, &createdRaw); err != nil {
				malformedEvents++
				continue
			}
			eventCount++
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

func sqlTimeFileMTime(path string) string {
	info, err := os.Lstat(path)
	if err != nil || info.ModTime().IsZero() {
		return ""
	}
	return info.ModTime().UTC().Format(time.RFC3339Nano)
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
			maxSessionsPerDB+1,
		)
		rows, err := db.Query(query)
		if err != nil {
			diag.AddCount("sqlite-query-failed", 1, "openclaw session_windows query failed")
		} else {
			malformed := 0
			limitReported := false
			seenRows := 0
			for rows.Next() {
				if seenRows >= maxSessionsPerDB {
					if !limitReported {
						limitReported = true
						diag.AddCount("parse-limit-reached", 1, "additional openclaw sessions skipped")
					}
					break
				}
				var m sessionMeta
				var createdRaw, updatedRaw, startedRaw, endedRaw any
				if err := rows.Scan(&m.id, &m.sessionKey, &createdRaw, &updatedRaw, &startedRaw, &endedRaw,
					&m.modelProvider, &m.modelSlug, &m.parentKey, &m.spawnedBy); err != nil {
					malformed++
					continue
				}
				seenRows++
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
			diag.AddCount("malformed-session-header", malformed, "openclaw session rows skipped")
		}
	} else {
		rows, err := db.Query(fmt.Sprintf(
			`SELECT DISTINCT CAST(session_id AS TEXT) FROM transcript_events WHERE session_id IS NOT NULL LIMIT %d`,
			maxSessionsPerDB+1,
		))
		if err != nil {
			diag.AddCount("sqlite-query-failed", 1, "openclaw transcript session list failed")
		} else {
			limitReported := false
			seenRows := 0
			for rows.Next() {
				if seenRows >= maxSessionsPerDB {
					if !limitReported {
						limitReported = true
						diag.AddCount("parse-limit-reached", 1, "additional openclaw sessions skipped")
					}
					break
				}
				var id string
				if err := rows.Scan(&id); err != nil {
					continue
				}
				seenRows++
				if id = strings.TrimSpace(id); id != "" {
					metas = append(metas, sessionMeta{id: id})
				}
			}
			if err := rows.Err(); err != nil {
				diag.AddCount("sqlite-query-failed", 1, "openclaw transcript session list scan ended early")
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
		eventJSONExpr, eventZstdExpr, createdExpr, maxEventsPerSession+1,
	)
}

func decodeEventPayload(eventJSON, eventZstd any, diag *sources.Diagnostics) ([]byte, bool) {
	if s := rawString(eventJSON); strings.TrimSpace(s) != "" {
		if len(s) > maxEventJSONBytes {
			diag.AddCount("parse-limit-reached", 1, "openclaw transcript event exceeds size limit")
			return nil, false
		}
		return []byte(s), true
	}
	if b := rawBytes(eventZstd); len(b) > 0 {
		out, err := decodeZstdBounded(b, maxEventJSONBytes)
		if err != nil {
			if strings.Contains(err.Error(), "exceeds bound") {
				diag.AddCount("parse-limit-reached", 1, "openclaw transcript event exceeds size limit")
			}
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

func scanStateJSONL(stateDir string, agents []string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	for _, agentDir := range agents {
		scanTranscriptDir(filepath.Join(agentDir, "sessions"), opts, seen, out)
	}
	// Older layouts kept sessions directly under the state directory.
	scanTranscriptDir(filepath.Join(stateDir, "sessions"), opts, seen, out)
}

func scanTranscriptDir(dir string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw sessions directory could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		opts.Diagnostics.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw sessions directory refused")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw sessions directory could not be read")
		return
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if !isTranscriptFileName(name) {
			continue
		}
		fp := filepath.Join(dir, name)
		finfo, err := os.Lstat(fp)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-file", 1, "openclaw transcript could not be inspected")
			continue
		}
		if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
			opts.Diagnostics.AddCount("unsafe-openclaw-artifact", 1, "symlinked or non-regular openclaw transcript refused")
			continue
		}
		if count >= maxTranscriptFiles {
			opts.Diagnostics.AddCount("transcript-file-limit-reached", 1, "additional openclaw transcript files skipped")
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional openclaw transcript files skipped")
			break
		}
		count++
		if finfo.Size() > maxTranscriptFileBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "openclaw transcript exceeds size limit")
			continue
		}
		if opts.SinceMillis > 0 && finfo.ModTime().UnixMilli() < opts.SinceMillis {
			continue
		}
		builder := newSessionBuilder(opts.Attribution, opts.Diagnostics, "", "", "", "", "", "", fp, true)
		builder.fileTS = finfo.ModTime().UTC().Format(time.RFC3339Nano)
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
	name      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type pendingResult struct {
	msg     map[string]any
	rec     map[string]any
	eventTS string
	entryID string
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
	sourcePath       string
	scanPrompts      bool
	fileTS           string

	headerSeen    bool
	externalID    string
	headerParent  string
	headerTS      string
	firstTS       string
	lastTS        string
	minTS         time.Time
	maxTS         time.Time
	hasTS         bool
	modelProvider string
	modelSlug     string
	turns         []contract.Turn
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	pending       map[string]pendingResult
	seenCalls     map[string]bool
	seenResults   map[string]bool
	callSeq       int
	prompts       *sources.PromptScanner
	seq           int
	toolCalls     int
	sawMessage    bool

	actionLimitReported bool
	turnLimitReported   bool
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, expectedID, expectedStart, expectedEnd, expectedProvider, expectedModel, expectedParent, sourcePath string, scanPrompts bool) *sessionBuilder {
	return &sessionBuilder{
		attr:             attr,
		diag:             diag,
		expectedID:       strings.TrimSpace(expectedID),
		expectedStart:    expectedStart,
		expectedEnd:      expectedEnd,
		expectedProvider: expectedProvider,
		expectedModel:    expectedModel,
		expectedParent:   expectedParent,
		sourcePath:       sourcePath,
		scanPrompts:      scanPrompts,
		calls:            map[string]callMeta{},
		pending:          map[string]pendingResult{},
		seenCalls:        map[string]bool{},
		seenResults:      map[string]bool{},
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

func (b *sessionBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *sessionBuilder) reportActionLimit() {
	if b.actionLimitReported {
		return
	}
	b.actionLimitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional openclaw actions skipped")
}

func (b *sessionBuilder) reportTurnLimit() {
	if b.turnLimitReported {
		return
	}
	b.turnLimitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional openclaw turns skipped")
}

func (b *sessionBuilder) touchTS(ts string) {
	if ts == "" {
		return
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return
	}
	t = t.UTC()
	if !b.hasTS || t.Before(b.minTS) {
		b.minTS = t
		b.firstTS = t.Format(time.RFC3339Nano)
	}
	if !b.hasTS || t.After(b.maxTS) {
		b.maxTS = t
	}
	b.hasTS = true
	b.lastTS = ts
}

func (b *sessionBuilder) appendAction(a contract.ActionEvent) {
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *sessionBuilder) currentExternalID() string {
	return firstNonEmpty(b.externalID, b.expectedID)
}

func (b *sessionBuilder) subAgentActive() bool {
	parent := firstNonEmpty(b.headerParent, b.expectedParent)
	ext := b.currentExternalID()
	return parent != "" && !strings.EqualFold(parent, ext)
}

func (b *sessionBuilder) addSubAgent(a *contract.ActionEvent) {
	if !b.subAgentActive() {
		return
	}
	if ext := b.currentExternalID(); ext != "" {
		a.SubAgentID = redact.Cap(redact.Text(ext), 200)
	}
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
		b.headerTS = firstNonEmpty(tsFromAny(m["timestamp"]), fallbackTS)
		if b.headerTS != "" {
			b.touchTS(b.headerTS)
		}
		if raw := strings.TrimSpace(sources.Str(m, "parentSession")); raw != "" {
			b.headerParent = parentExternalID(raw)
			b.scanPrompts = false
		}
		if raw := strings.TrimSpace(sources.Str(m, "parentSessionId")); raw != "" && b.headerParent == "" {
			b.headerParent = parentExternalID(raw)
			b.scanPrompts = false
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
		b.touchTS(ts)
	}
	eventTS := firstNonEmpty(ts, b.lastTS, b.firstTS, fallbackTS, b.fileTS, b.headerTS)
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
		entryID := redact.Cap(firstNonEmpty(strings.TrimSpace(sources.Str(m, "id")), strings.TrimSpace(sources.Str(msg, "id"))), 200)
		switch role {
		case "user":
			if b.scanPrompts && isUserPrompt(m, msg) {
				b.maybeScanPrompt(msg["content"])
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
					if !ok {
						continue
					}
					bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
					if bt != "toolcall" && bt != "tool_call" && bt != "tool_use" {
						continue
					}
					name := strings.TrimSpace(sources.Str(block, "name"))
					rawArgs := block["arguments"]
					if rawArgs == nil {
						rawArgs = block["input"]
					}
					if fn := sources.Sub(block, "function"); fn != nil {
						if name == "" {
							name = strings.TrimSpace(sources.Str(fn, "name"))
						}
						if rawArgs == nil {
							rawArgs = fn["arguments"]
						}
					}
					if name == "" {
						continue
					}
					callID := firstNonEmpty(
						strings.TrimSpace(sources.Str(block, "id")),
						strings.TrimSpace(sources.Str(block, "toolCallId")),
						strings.TrimSpace(sources.Str(block, "tool_call_id")),
						strings.TrimSpace(sources.Str(block, "callId")),
						strings.TrimSpace(sources.Str(block, "call_id")),
					)
					if callID == "" && name == "" {
						b.diag.AddCount("malformed-transcript-event", 1, "openclaw tool call missing name skipped")
					}
					b.addToolCall(name, callID, rawArgs, eventTS, entryID)
				}
			}
			for _, key := range []string{"tool_calls", "toolCalls"} {
				if arr, ok := msg[key].([]any); ok {
					for _, item := range arr {
						block, ok := item.(map[string]any)
						if !ok {
							continue
						}
						name := strings.TrimSpace(sources.Str(block, "name"))
						rawArgs := block["arguments"]
						if rawArgs == nil {
							rawArgs = block["input"]
						}
						if fn := sources.Sub(block, "function"); fn != nil {
							if name == "" {
								name = strings.TrimSpace(sources.Str(fn, "name"))
							}
							if rawArgs == nil {
								rawArgs = fn["arguments"]
							}
						}
						if name == "" {
							continue
						}
						callID := firstNonEmpty(
							strings.TrimSpace(sources.Str(block, "id")),
							strings.TrimSpace(sources.Str(block, "toolCallId")),
							strings.TrimSpace(sources.Str(block, "tool_call_id")),
						)
						b.addToolCall(name, callID, rawArgs, eventTS, entryID)
					}
				}
			}
		case "toolresult", "tool_result", "tool":
			callID := firstNonEmpty(
				strings.TrimSpace(sources.Str(msg, "toolCallId")),
				strings.TrimSpace(sources.Str(msg, "toolCallID")),
				strings.TrimSpace(sources.Str(msg, "tool_call_id")),
				strings.TrimSpace(sources.Str(msg, "callId")),
				strings.TrimSpace(sources.Str(msg, "call_id")),
				strings.TrimSpace(sources.Str(msg, "commandId")),
				strings.TrimSpace(sources.Str(msg, "command_id")),
			)
			if callID == "" {
				b.diag.AddCount("malformed-transcript-event", 1, "openclaw tool result missing call id skipped")
				break
			}
			b.addToolResult(callID, msg, m, eventTS, entryID)
		case "bashexecution", "bash_execution":
			command := strings.TrimSpace(sources.Str(msg, "command"))
			if command == "" {
				break
			}
			b.addBashExecution(msg, command, eventTS, entryID)
		}
	}
}

func (b *sessionBuilder) addToolCall(name, callID string, rawArgs any, eventTS, turnID string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	sessionID := b.sessionID()
	if sessionID == "" {
		return ""
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.callSeq++
			candidate := fmt.Sprintf("oc:call:%s:%d", b.currentExternalID(), b.callSeq)
			if !b.seenCalls[strings.ToLower(candidate)] {
				callID = candidate
				break
			}
		}
		if callID == "" {
			return ""
		}
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return key
	}
	b.seenCalls[key] = true
	b.toolCalls++
	normName := normalizeOpenClawToolName(name)
	safeInput := openClawToolInput(name, rawArgs)
	kind, class, input, signals := sources.Classify(normName, safeInput)
	started, _ := time.Parse(time.RFC3339Nano, eventTS)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: started, hasStart: !started.IsZero(),
	}
	b.calls[key] = meta
	a := contract.ActionEvent{
		EventID:     sources.EventID(sessionID, "messages", b.seq),
		SessionID:   sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    redact.Cap(redact.Text(name), 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(redact.Text(callID), 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
	}
	b.addSubAgent(&a)
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.appendAction(a)
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitToolResult(meta, key, pending.msg, pending.rec, pending.eventTS, pending.entryID)
	}
	return key
}

func (b *sessionBuilder) addToolResult(callID string, msg, rec map[string]any, eventTS, entryID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	if meta, ok := b.calls[key]; ok {
		b.emitToolResult(meta, key, msg, rec, eventTS, entryID)
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = pendingResult{msg: msg, rec: rec, eventTS: eventTS, entryID: entryID}
	}
}

func (b *sessionBuilder) emitToolResult(meta callMeta, key string, msg, rec map[string]any, eventTS, entryID string) {
	if b.seenResults[key] {
		return
	}
	b.seenResults[key] = true
	sessionID := b.sessionID()
	if sessionID == "" {
		return
	}
	outcome := inspectOpenClawOutcome(meta, msg, rec, eventTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	resultTurn := firstNonEmpty(meta.turnID, entryID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(sessionID, "messages", b.seq),
		SessionID:  sessionID,
		TurnID:     redact.Cap(redact.Text(resultTurn), 200),
		Seq:        b.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   outcome.decision,
	}
	b.addSubAgent(&a)
	if outcome.exitCode != nil {
		v := *outcome.exitCode
		a.ExitCode = &v
	}
	if outcome.duration != nil {
		v := *outcome.duration
		a.DurationMS = &v
	}
	b.appendAction(a)
}

func (b *sessionBuilder) addBashExecution(msg map[string]any, command, eventTS, entryID string) {
	sessionID := b.sessionID()
	if sessionID == "" {
		return
	}
	callID := strings.TrimSpace(entryID)
	if callID == "" {
		b.callSeq++
		callID = fmt.Sprintf("oc:bash:%s:%d", b.currentExternalID(), b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	normName := "bash"
	safeInput := openClawToolInput("bash", command)
	kind, class, input, signals := sources.Classify(normName, safeInput)
	meta := callMeta{name: "bash", kind: kind, class: class, callID: callID, turnID: entryID}
	outcome := inspectOpenClawOutcome(meta, msg, nil, eventTS)
	a := contract.ActionEvent{
		EventID:     sources.EventID(sessionID, "messages", b.seq),
		SessionID:   sessionID,
		TurnID:      redact.Cap(redact.Text(entryID), 200),
		Seq:         b.seq,
		TS:          eventTS,
		ToolName:    "bash",
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(redact.Text(callID), 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
		Decision:    outcome.decision,
	}
	b.addSubAgent(&a)
	if outcome.exitCode != nil {
		v := *outcome.exitCode
		a.ExitCode = &v
	}
	if outcome.duration != nil {
		v := *outcome.duration
		a.DurationMS = &v
	}
	b.appendAction(a)
}

func (b *sessionBuilder) appendTurn(t contract.Turn) {
	if len(b.turns) >= maxTurns {
		b.reportTurnLimit()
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
	if externalID == "" || !b.headerSeen {
		b.diag.AddCount("malformed-session-header", 1, "openclaw session header missing or invalid")
		return nil
	}
	if !b.sawMessage {
		return nil
	}
	var startT, endT time.Time
	addObserved := func(s string) {
		if s == "" {
			return
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return
		}
		t = t.UTC()
		if startT.IsZero() || t.Before(startT) {
			startT = t
		}
		if endT.IsZero() || t.After(endT) {
			endT = t
		}
	}
	if b.hasTS {
		startT, endT = b.minTS, b.maxTS
	} else {
		addObserved(b.expectedStart)
		addObserved(b.expectedEnd)
		addObserved(b.fileTS)
	}
	if startT.IsZero() {
		return nil
	}
	if endT.IsZero() {
		endT = startT
	}
	startedTS := startT.UTC().Format(time.RFC3339Nano)
	endedTS := endT.UTC().Format(time.RFC3339Nano)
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
	if parent != "" && !strings.EqualFold(parent, externalID) {
		sess.ParentSessionID = sources.SessionID(slug, parent)
		sess.SubAgentID = redact.Cap(redact.Text(externalID), 200)
	}
	return &sess
}

// ── prompt gating ────────────────────────────────────────────────────

func isUserPrompt(rec, msg map[string]any) bool {
	if msg == nil {
		return false
	}
	if !eligiblePromptFlags(rec, msg) || !eligiblePromptFlags(msg, nil) {
		return false
	}
	if prov := sources.Sub(msg, "provenance"); prov != nil {
		switch strings.ToLower(strings.TrimSpace(sources.Str(prov, "kind"))) {
		case "", "external_user", "user", "human":
		case "realtime_voice":
			if !strings.EqualFold(strings.TrimSpace(sources.Str(prov, "sourceChannel")), "talk") {
				return false
			}
		default:
			return false
		}
	}
	if prov := sources.Sub(rec, "provenance"); prov != nil {
		switch strings.ToLower(strings.TrimSpace(sources.Str(prov, "kind"))) {
		case "", "external_user", "user", "human":
		default:
			return false
		}
	}
	return true
}

func eligiblePromptFlags(m, other map[string]any) bool {
	if m == nil {
		return true
	}
	if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
		return false
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated", "auto", "automatic",
	} {
		if truthyValue(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyValue(v) {
			return false
		}
	}
	if truthyValue(m["runtimeContextCarrier"]) {
		return false
	}
	if v, ok := m["runtimeContext"]; ok && v != nil {
		return false
	}
	if v, ok := m["operatorMessage"]; ok && v != nil {
		return false
	}
	if meta := sources.Sub(m, "__openclaw"); meta != nil && meta["beforeAgentRunBlocked"] != nil {
		return false
	}
	if v, exists := m["sender"]; exists && v != nil {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "customType")) != "" ||
		strings.TrimSpace(sources.Str(m, "custom_type")) != "" {
		return false
	}
	for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status"} {
		if strings.TrimSpace(sources.Str(m, key)) != "" {
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli", "cli_tui", "cli_exec", "cli_acp", "slack", "jira",
			"linear", "microsoft-teams", "google-chat", "sessions_api", "api", "sdk",
			"ios", "imessage", "user", "human", "manual":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
		switch source {
		case "web", "desktop", "cli", "cli_tui", "cli_exec", "cli_acp", "slack", "jira",
			"linear", "microsoft-teams", "google-chat", "sessions_api", "api", "sdk",
			"ios", "imessage", "user", "human", "manual":
		default:
			return false
		}
	}
	if attrs := sources.Sub(m, "attributes"); attrs != nil {
		if !eligiblePromptFlags(attrs, nil) {
			return false
		}
	}
	_ = other
	return true
}

func (b *sessionBuilder) maybeScanPrompt(content any) {
	for _, part := range promptTextParts(content) {
		cleaned := strings.TrimSpace(stripReminderBlocks(stripInternalContext(part)))
		if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) || looksLikeRawJSON(cleaned) {
			continue
		}
		b.prompts.ScanText(cleaned)
	}
}

func promptTextParts(content any) []string {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			switch it := item.(type) {
			case string:
				if strings.TrimSpace(it) != "" {
					out = append(out, it)
				}
			case map[string]any:
				bt := strings.ToLower(strings.TrimSpace(sources.Str(it, "type")))
				if bt != "" && bt != "text" && bt != "input_text" {
					continue
				}
				if strings.TrimSpace(sources.Str(it, "visibility")) != "" ||
					truthyValue(it["hidden"]) || truthyValue(it["synthetic"]) ||
					truthyValue(it["autoGenerated"]) || truthyValue(it["auto_generated"]) {
					continue
				}
				if s := sources.Str(it, "text"); strings.TrimSpace(s) != "" {
					out = append(out, s)
					continue
				}
				if s := sources.Str(it, "content"); strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
			}
		}
		return out
	case map[string]any:
		bt := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if bt == "" || bt == "text" || bt == "input_text" {
			if !truthyValue(v["hidden"]) && !truthyValue(v["synthetic"]) {
				if s := sources.Str(v, "text"); strings.TrimSpace(s) != "" {
					return []string{s}
				}
				if s := sources.Str(v, "content"); strings.TrimSpace(s) != "" {
					return []string{s}
				}
			}
		}
	}
	return nil
}

func stripInternalContext(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		idx := strings.Index(s, runtimeContextBegin)
		if idx < 0 {
			return s
		}
		endRel := strings.Index(s[idx+len(runtimeContextBegin):], runtimeContextEnd)
		if endRel < 0 {
			return s[:idx]
		}
		end := idx + len(runtimeContextBegin) + endRel + len(runtimeContextEnd)
		s = s[:idx] + " " + s[end:]
	}
	return s
}

func stripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		bestIdx := -1
		bestName := ""
		for _, name := range reminderBlocks {
			open := "<" + name
			idx := strings.Index(low, open)
			if idx < 0 {
				continue
			}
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

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		strings.ToLower(runtimeContextBegin), strings.ToLower(runtimeContextEnd),
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func looksLikeRawJSON(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var v any
	return json.Unmarshal([]byte(t), &v) == nil
}

func boolValue(v any) bool {
	b, _ := v.(bool)
	return b
}

func truthyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "null") {
			return false
		}
		return true
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func mapValueOptional(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// ── safe scalar inputs ──────────────────────────────────────────────

func normalizeOpenClawToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(lower, "listmcp") ||
		strings.HasPrefix(lower, "readmcp") {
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
	case "bash", "shell", "terminal", "exec", "execute", "run", "run_command",
		"run_terminal_cmd", "shell_command":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace",
		"replace", "replace_file", "delete":
		return "edit"
	case "grep", "search", "sourcegraph", "semantic_search", "semantic_index":
		return "grep"
	case "glob", "ls", "list", "list_dir", "list_files", "find":
		return "glob"
	case "web_search", "websearch", "x_search", "xsearch":
		return "web_fetch"
	case "fetch", "webfetch", "web_fetch", "fetch_url", "fetchurl", "read_url_content":
		return "FetchURL"
	case "task", "agent", "subagent", "delegate", "create_agent", "spawn_agent":
		return "Task"
	case "askuser", "ask_user", "question":
		return "AskUser"
	case "skill":
		return "Skill"
	}
	return trimmed
}

var openClawSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath",
	"url", "uri", "query", "queries", "search_term", "searchTerm", "search_query",
	"searchQuery", "pattern", "patterns", "regex", "include", "glob", "glob_pattern",
	"globPattern", "filePattern", "description", "name", "title", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "server", "serverName",
	"tool", "tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"skillName", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "question", "questionnaire", "questions", "document_id", "documentId",
	"symbol", "offset", "limit",
}

var openClawMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "document_id", "documentId",
}

func openClawArgsMap(v any) (map[string]any, string) {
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

func openClawScalarValue(v any) string {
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
			if s := openClawScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func openClawCommandValue(v any) string {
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
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); strings.TrimSpace(s) != "" {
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
		if reduced := reduceShellInvocation(parts); reduced != "" {
			return reduced
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func reduceShellInvocation(parts []string) string {
	if len(parts) < 3 {
		return ""
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(parts[0])))
	switch base {
	case "bash", "sh", "zsh", "fish", "dash", "ksh":
	default:
		return ""
	}
	for i := 1; i < len(parts)-1; i++ {
		p := strings.TrimSpace(parts[i])
		if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
			return strings.Join(parts[i+1:], " ")
		}
	}
	return ""
}

func openClawPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func openClawToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := normalizeOpenClawToolName(name)
	args, rawString := openClawArgsMap(raw)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command"} {
				base := openClawCommandValue(args[key])
				if base == "" {
					continue
				}
				if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
					tokens := []string{base}
					allScalars := true
					for _, raw := range arr {
						s := openClawScalarValue(raw)
						if s == "" {
							allScalars = false
							break
						}
						tokens = append(tokens, s)
					}
					if allScalars {
						if reduced := reduceShellInvocation(tokens); reduced != "" {
							return reduced
						}
						return strings.Join(tokens, " ")
					}
				}
				return base
			}
			return ""
		}
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") ||
		strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := openClawScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := openClawPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return openClawPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch", "Task", "AskUser":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := openClawScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case "write", "edit":
		if p := openClawPatchPath(args); p != "" {
			return p
		}
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"target_file", "targetFile")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "include", "path", "directory")
	case "glob":
		return get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path",
			"paths", "directory", "include")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("query", "queries", "search_term", "searchTerm", "search_query", "searchQuery", "url", "uri")
		}
		return get("url", "uri", "file_path", "filePath", "path", "query", "queries")
	case "Task":
		return get("description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	case "AskUser":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(sources.Str(q, "question"), sources.Str(q, "title")); strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		return get("question", "questionnaire", "title", "name", "description")
	case "Skill":
		return get("skill", "skill_name", "skillName", "name", "title")
	}
	if strings.HasPrefix(norm, "mcp") {
		for _, key := range openClawMCPSafeKeys {
			if s := openClawScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "parameters", "input"} {
			if nested, _ := openClawArgsMap(args[container]); len(nested) > 0 {
				for _, key := range openClawMCPSafeKeys {
					if s := openClawScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range openClawSafeInputKeys {
		if s := openClawScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func openClawPatchPath(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
		if s, ok := m[key].(string); ok {
			if p := openClawPatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type openClawOutcome struct {
	exitCode     *int
	duration     *int64
	decision     string
	hasError     bool
	denied       bool
	blocked      bool
	timedOut     bool
	cancelled    bool
	background   bool
	inProgress   bool
	acknowledged bool
	success      bool
	text         string
}

func inspectOpenClawOutcome(meta callMeta, msg, rec map[string]any, resultTS string) openClawOutcome {
	var out openClawOutcome
	var explicitExit *int
	var explicitDuration *int64
	var applyMap func(map[string]any, int)
	applyMap = func(m map[string]any, depth int) {
		if m == nil || depth > maxOutcomeDepth {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := intField(raw); ok {
					cv := v
					explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt64(raw); ok && n <= maxDurationMS {
					dv := n
					explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "wall_time_seconds", "wallTimeSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := floatValueOK(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"isError", "is_error", "error", "hasError", "has_error"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok {
			if !v {
				out.hasError = true
			} else {
				out.success = true
			}
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "denied", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timedOut", "timed_out", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthyValue(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusStringValue(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusStringValue(m, key); s != "" {
				out.applyAckString(s)
			}
		}
		for k, v := range m {
			lk := strings.ToLower(k)
			switch lk {
			case "stdout", "stderr", "text", "body", "diff", "patch",
				"oldtext", "newtext", "old_string", "new_string", "old_str", "new_str",
				"code_content", "new_content", "original_content", "message", "prompt",
				"summary", "todos", "thinking", "reasoning":
				continue
			}
			if nested := mapValueOptional(v); nested != nil {
				applyMap(nested, depth+1)
			}
		}
	}
	applyMap(msg, 0)
	applyMap(rec, 0)

	text := openClawResultText(msg, rec)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	out.text = text
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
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

	var exit *int
	if explicitExit != nil {
		exit = clampInt32(*explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledged {
		exit = nil
	} else if meta.kind == "bash" {
		if code, ok := lastExitCodeFromText(text); ok {
			exit = clampInt32(code)
		} else if noExitAcknowledgement(lower) {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		duration = &v
	} else if meta.hasStart && !meta.startedAt.IsZero() {
		if ended, err := time.Parse(time.RFC3339Nano, resultTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				duration = &v
			}
		}
	}
	out.exitCode = exit
	out.duration = duration
	if out.denied {
		out.decision = "deny"
	} else if out.blocked {
		out.decision = "block"
	}
	return out
}

func (o *openClawOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "acknowledg"):
		o.inProgress = true
		o.acknowledged = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func (o *openClawOutcome) applyAckString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"):
		o.success = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "start"), strings.Contains(l, "acknowledg"),
		strings.Contains(l, "received"), strings.Contains(l, "submitted"),
		strings.Contains(l, "accept"), strings.Contains(l, "approve"),
		l == "ack", l == "ok":
		o.inProgress = true
		o.acknowledged = true
	}
}

func statusStringValue(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstNonEmpty(sources.Str(x, "status"), sources.Str(x, "state"),
			sources.Str(x, "value"), sources.Str(x, "name"), sources.Str(x, "type"))
	}
	return ""
}

func openClawResultText(msg, rec map[string]any) string {
	var b strings.Builder
	keys := []string{"content", "output", "text", "error", "message", "stderr", "stdout", "combined", "body"}
	appendMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range keys {
			if b.Len() >= maxResultText {
				return
			}
			if v, ok := m[key]; ok && v != nil {
				appendResultValue(&b, v)
			}
		}
	}
	appendMap(msg)
	if rec != nil {
		appendMap(rec)
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func appendResultValue(b *strings.Builder, v any) {
	if b.Len() >= maxResultText {
		return
	}
	switch x := v.(type) {
	case string:
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		remaining := maxResultText - b.Len()
		if remaining <= 0 {
			return
		}
		if len(x) > remaining {
			x = x[:remaining]
		}
		b.WriteString(x)
	case []any:
		for _, item := range x {
			appendResultValue(b, item)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "output"} {
			if s, ok := x[key].(string); ok && s != "" {
				appendResultValue(b, s)
			}
		}
	}
}

func lastExitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus"} {
				if v, ok := intField(m[key]); ok {
					return v, true
				}
			}
		}
	}
	matches := exitCodeRe.FindAllStringSubmatch(raw, -1)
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

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "backgrounded", "took longer than expected", "timed out",
		"command timed out", "timeout", "timed_out", "terminated by signal",
		"command was aborted before completion", "command aborted", "operation aborted",
		"interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined",
		"exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func nonNegInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < 0 || n > 9_007_199_254_740_991 {
			return 0, false
		}
		return int64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return i, true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil && i >= 0 {
			return i, true
		}
	}
	return 0, false
}

func floatValueOK(v any) (float64, bool) {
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
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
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
	if ts := tsFromAny(m["timestamp"]); ts != "" {
		return ts
	}
	if msg := sources.Sub(m, "message"); msg != nil {
		return tsFromAny(msg["timestamp"])
	}
	return ""
}

func tsFromAny(v any) string {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return ""
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return tsFromAny(f)
		}
	case float64:
		if tm, ok := epochFloat(t); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
	case int64:
		if tm, ok := epochInt(t); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
	case int:
		if tm, ok := epochInt(int64(t)); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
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

func epochInt(n int64) (time.Time, bool) {
	if n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		return time.Unix(0, n).UTC(), true
	case n >= 1e14:
		return time.Unix(0, n*1000).UTC(), true
	case n >= 1e12:
		return time.UnixMilli(n).UTC(), true
	default:
		return time.Unix(n, 0).UTC(), true
	}
}

func epochFloat(n float64) (time.Time, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		ns := int64(math.Round(n))
		return time.Unix(ns/1e9, ns%1e9).UTC(), true
	case n >= 1e14:
		us := int64(math.Round(n))
		return time.Unix(us/1e6, (us%1e6)*1000).UTC(), true
	case n >= 1e12:
		whole := math.Floor(n)
		ms := int64(whole)
		fracNS := int64(math.Round((n - whole) * 1e6))
		return time.Unix(ms/1000, (ms%1000)*1e6+fracNS).UTC(), true
	default:
		sec := int64(n)
		nsec := int64(math.Round((n - float64(sec)) * 1e9))
		if nsec >= 1e9 {
			sec++
			nsec -= 1e9
		}
		return time.Unix(sec, nsec).UTC(), true
	}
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
	t, err := time.Parse(time.RFC3339Nano, ts)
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
			return time.UnixMilli(t).UTC().Format(time.RFC3339Nano)
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339Nano)
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t <= 0 {
			return ""
		}
		if t > 10_000_000_000 {
			return time.UnixMilli(int64(math.Round(t))).UTC().Format(time.RFC3339Nano)
		}
		sec := int64(t)
		nsec := int64(math.Round((t - float64(sec)) * 1e9))
		if nsec >= 1e9 {
			sec++
			nsec -= 1e9
		}
		return time.Unix(sec, nsec).UTC().Format(time.RFC3339Nano)
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano)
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
		return t.UTC().Format(time.RFC3339Nano)
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339Nano)
		}
	}
	return ""
}
