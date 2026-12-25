// Package minimax reads MiniMax Code (mcode) session history under
// ${MINIMAX_DATA_DIR:-${MAVIS_DATA_DIR:-~/.minimax}}/v2/sessions (plus
// profile directories ~/.minimax-<profile> / MINIMAX_PROFILE and the legacy
// ~/.mavis data root when the primary is absent).
//
// Current sessions store canonical Pi-format history in messages.jsonl
// envelopes (message_id, turn_id, message + optional turn_config). The adapter
// falls back to legacy snapshot.json + ledger.jsonl Pi-history replay when
// messages.jsonl is absent or empty. Assistant toolCall blocks become
// classified actions with call IDs; toolResult messages pair by toolCallId
// with exit codes (structured details or trailing exit-code text) and derived
// call-to-result durations; bashExecution records emit a paired bash call/result.
// Assistant usage counters become usage turns (input/output/cache read/cache
// write; zero-token rollup fallback) and session metadata (parent lineage,
// task/subagent classification, effective model) is enriched from the runtime
// SQLite session index when available.
//
// Prompt-secret scanning is limited to genuine human user text: role=user
// records marked as host-generated (archonCompaction, backgroundTaskOrigin),
// synthetic questionnaire/permission responses, task-report deliveries, tool
// results, compaction/branch summaries, custom messages, reasoning, assistant
// text, and tool output are never scanned or emitted. When a user record
// carries genuineUserQueryText, only that recorded human text is scanned; the
// host reminder prefix is stripped otherwise. Symlinks and non-regular
// artifacts are refused and malformed history emits content-free diagnostics.
package minimax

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
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "minimax-code"

const (
	maxSessions       = 2000
	maxMessagesPerSes = 10_000
	maxLedgerEvents   = 20_000
	maxTurns          = 2000
	maxActions        = 5000
	maxManifestBytes  = 64 * 1024
	maxSnapshotBytes  = 64 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
	maxMetaRows       = 5000
)

var (
	exitCodeRe        = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?)\s*(-?\d+)\s*$`)
	wakeLineRe        = regexp.MustCompile(`^<wake\b[^>]*/>\s*$`)
	profileNameRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	windowsReservedRe = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$`)
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range minimaxRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func expandHomePath(home, path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		return home
	}
	if home != "" && (strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`)) {
		return filepath.Join(home, path[2:])
	}
	return path
}

func minimaxProfile(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	if !profileNameRe.MatchString(raw) || strings.Contains(raw, "..") || strings.HasSuffix(raw, ".") || windowsReservedRe.MatchString(raw) {
		return "", false
	}
	if raw == "default" {
		return "", true
	}
	return raw, true
}

func minimaxDataDirs() []string {
	home, _ := os.UserHomeDir()
	var out []string
	seen := map[string]bool{}
	add := func(dir string) {
		dir = filepath.Clean(strings.TrimSpace(dir))
		if dir == "" || dir == "." || seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, dir)
	}
	if configured := strings.TrimSpace(os.Getenv("MINIMAX_DATA_DIR")); configured != "" {
		add(expandHomePath(home, configured))
		return out
	}
	if configured := strings.TrimSpace(os.Getenv("MAVIS_DATA_DIR")); configured != "" {
		add(expandHomePath(home, configured))
		return out
	}
	if home == "" {
		return nil
	}
	addProfilePair := func(profile string, force bool) {
		suffix := ""
		if profile != "" {
			suffix = "-" + profile
		}
		primary := filepath.Join(home, ".minimax"+suffix)
		legacy := filepath.Join(home, ".mavis"+suffix)
		if realDir(primary) {
			add(primary)
			return
		}
		if realDir(legacy) {
			add(legacy)
			return
		}
		if force {
			add(primary)
		}
	}
	if configured := strings.TrimSpace(os.Getenv("MINIMAX_PROFILE")); configured != "" {
		if profile, ok := minimaxProfile(configured); ok {
			addProfilePair(profile, true)
			return out
		}
	}
	addProfilePair("", true)
	entries, _ := os.ReadDir(home)
	var legacyProfiles []string
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".minimax-") {
			profile := strings.TrimPrefix(name, ".minimax-")
			if p, ok := minimaxProfile(profile); ok && p != "" {
				path := filepath.Join(home, name)
				if realDir(filepath.Join(path, "v2", "sessions")) {
					add(path)
				}
			}
			continue
		}
		if strings.HasPrefix(name, ".mavis-") {
			legacyProfiles = append(legacyProfiles, name)
		}
	}
	for _, name := range legacyProfiles {
		profile := strings.TrimPrefix(name, ".mavis-")
		p, ok := minimaxProfile(profile)
		if !ok || p == "" {
			continue
		}
		if realDir(filepath.Join(home, ".minimax-"+p)) {
			continue
		}
		legacy := filepath.Join(home, name)
		if realDir(filepath.Join(legacy, "v2", "sessions")) {
			add(legacy)
		}
	}
	return out
}

func minimaxRoots() []string {
	var roots []string
	for _, dir := range minimaxDataDirs() {
		root := filepath.Join(dir, "v2", "sessions")
		if realDir(root) {
			roots = append(roots, root)
		}
	}
	return roots
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func artifactState(path string) (exists bool, safe bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, true
		}
		return true, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return true, false
	}
	return true, true
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range minimaxRoots() {
		if count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional MiniMax sessions skipped")
			break
		}
		dataDir := filepath.Dir(filepath.Dir(root))
		metaIndex := loadMetadataDB(dataDir, opts.Diagnostics)
		for _, dir := range discoverSessionDirs(root, opts.Diagnostics) {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional MiniMax sessions skipped")
				break
			}
			sess := parseSessionDir(dir, metaIndex, opts.Attribution, opts.Diagnostics)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			count++
			out = append(out, *sess)
		}
	}
	return out, nil
}

func discoverSessionDirs(root string, diag *sources.Diagnostics) []string {
	var dirs []string
	readSubdirs := func(path string) []string {
		entries, err := os.ReadDir(path)
		if err != nil {
			if !os.IsNotExist(err) && diag != nil {
				diag.AddCount("unreadable-directory", 1, "MiniMax session directory could not be read")
			}
			return nil
		}
		var names []string
		for _, entry := range entries {
			if entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				names = append(names, entry.Name())
			}
		}
		return names
	}
	for _, year := range readSubdirs(root) {
		for _, month := range readSubdirs(filepath.Join(root, year)) {
			for _, day := range readSubdirs(filepath.Join(root, year, month)) {
				for _, name := range readSubdirs(filepath.Join(root, year, month, day)) {
					dir := filepath.Join(root, year, month, day, name)
					if regularFile(filepath.Join(dir, "manifest.json")) {
						dirs = append(dirs, dir)
					}
				}
			}
		}
	}
	return dirs
}

// ── metadata DB ─────────────────────────────────────────────────────

type sessionMeta struct {
	parentID       string
	effectiveModel string
	sessionKind    string
	sessionType    string
}

func applyRecordMeta(meta *sessionMeta, record map[string]any) {
	if meta == nil || record == nil {
		return
	}
	if meta.parentID == "" {
		meta.parentID = strings.TrimSpace(firstString(record, "parentSessionId", "parent_session_id"))
	}
	if meta.effectiveModel == "" {
		meta.effectiveModel = strings.TrimSpace(firstString(record, "effectiveModel", "model"))
	}
	if meta.sessionKind == "" {
		meta.sessionKind = strings.TrimSpace(sources.Str(record, "sessionKind"))
	}
	if meta.sessionType == "" {
		meta.sessionType = strings.TrimSpace(sources.Str(record, "sessionType"))
	}
}

func loadMetadataDB(dataDir string, diag *sources.Diagnostics) map[string]sessionMeta {
	dbPath := filepath.Join(dataDir, "v2", "sqlite", "runtime-state.sqlite")
	if !regularFile(dbPath) {
		return nil
	}
	if info, err := os.Lstat(dbPath); err != nil || info.Size() <= 0 {
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		if diag != nil {
			diag.AddCount("sqlite-open-failed", 1, "MiniMax runtime-state.sqlite could not be opened")
		}
		return nil
	}
	defer cleanup()
	cols, err := sqliteTableColumns(db, "local_runtime_sessions")
	if err != nil || !cols["session_id"] {
		return nil
	}
	selected := []string{"session_id"}
	for _, col := range []string{"parent_session_id", "session_kind", "session_type", "record_json", "extra_data_json"} {
		if cols[col] {
			selected = append(selected, col)
		}
	}
	query := fmt.Sprintf("SELECT %s FROM local_runtime_sessions LIMIT %d", strings.Join(selected, ", "), maxMetaRows)
	rows, err := db.Query(query)
	if err != nil {
		if diag != nil {
			diag.AddCount("sqlite-query-failed", 1, "MiniMax session metadata query failed")
		}
		return nil
	}
	defer rows.Close()
	out := map[string]sessionMeta{}
	for rows.Next() {
		values := make([]any, len(selected))
		dest := make([]any, len(selected))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			continue
		}
		row := map[string]any{}
		for i, col := range selected {
			row[col] = values[i]
		}
		id := strings.TrimSpace(anyString(row["session_id"]))
		if id == "" {
			continue
		}
		meta := sessionMeta{
			parentID:    strings.TrimSpace(anyString(row["parent_session_id"])),
			sessionKind: strings.TrimSpace(anyString(row["session_kind"])),
			sessionType: strings.TrimSpace(anyString(row["session_type"])),
		}
		for _, key := range []string{"record_json", "extra_data_json"} {
			raw := strings.TrimSpace(anyString(row[key]))
			if raw == "" {
				continue
			}
			var doc map[string]any
			if json.Unmarshal([]byte(raw), &doc) == nil {
				applyRecordMeta(&meta, doc)
			}
		}
		out[id] = meta
	}
	return out
}

func sqliteTableColumns(db *sql.DB, table string) (map[string]bool, error) {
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

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return ""
	}
}

// ── session parsing ─────────────────────────────────────────────────

type historyItem struct {
	msg        map[string]any
	msgID      string
	turnID     string
	sourcePath string
	ts         time.Time
	hasTS      bool
	index      int
}

type legacyMessage struct {
	msg        map[string]any
	sourcePath string
	fallbackMS int64
}

type ledgerEvent struct {
	seq       int64
	eventID   string
	kind      string
	turnID    string
	record    map[string]any
	messages  []legacyMessage
	createdMS int64
}

func parseSessionDir(dir string, metaIndex map[string]sessionMeta, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	manifestPath := filepath.Join(dir, "manifest.json")
	if !regularFile(manifestPath) {
		return nil
	}
	data, err := sources.ReadFileBounded(manifestPath, maxManifestBytes)
	if err != nil {
		diag.AddCount("unreadable-session-manifest", 1, "MiniMax session manifest could not be read")
		return nil
	}
	var manifest map[string]any
	if err := json.Unmarshal(data, &manifest); err != nil || manifest == nil {
		diag.AddCount("malformed-session-manifest", 1, "MiniMax session manifest JSON is malformed")
		return nil
	}
	extID := strings.TrimSpace(sources.Str(manifest, "sessionId"))
	if extID == "" {
		diag.AddCount("malformed-session-manifest", 1, "MiniMax session manifest identity missing")
		return nil
	}
	createdAt, _ := parseTimeValue(manifest["createdAtMs"])
	updatedAt, _ := parseTimeValue(manifest["updatedAtMs"])
	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(manifestPath); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}

	meta := sessionMeta{}
	if m, ok := metaIndex[extID]; ok {
		meta = m
	}
	messagesPath := filepath.Join(dir, "messages.jsonl")
	snapshotPath := filepath.Join(dir, "snapshot.json")
	ledgerPath := filepath.Join(dir, "ledger.jsonl")

	var items []historyItem
	var legacyRecord map[string]any
	legacyUsed := false
	hasMessages, safeMessages := artifactState(messagesPath)
	if !safeMessages {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax history artifact refused")
		return nil
	}
	if hasMessages {
		items = parseCanonicalFile(messagesPath, diag)
		if len(items) == 0 {
			if info, err := os.Lstat(messagesPath); err == nil && info.Size() == 0 {
				items, legacyRecord, legacyUsed = loadLegacyHistory(snapshotPath, ledgerPath, extID, diag)
			}
		}
	} else {
		items, legacyRecord, legacyUsed = loadLegacyHistory(snapshotPath, ledgerPath, extID, diag)
	}
	if legacyRecord != nil {
		applyRecordMeta(&meta, legacyRecord)
	}
	if !legacyUsed && (meta.parentID == "" || meta.effectiveModel == "" || meta.sessionKind == "" || meta.sessionType == "") {
		if record, _ := scanLedgerMetadata(ledgerPath, extID, diag); record != nil {
			applyRecordMeta(&meta, record)
		}
	}
	if len(items) == 0 {
		return nil
	}
	return buildSession(extID, meta, items, createdAt, updatedAt, fileTm, attr, diag)
}

func parseCanonicalFile(path string, diag *sources.Diagnostics) []historyItem {
	var items []historyItem
	malformed := 0
	_ = sources.EachLineWithDiagnostics(path, diag, func(m map[string]any) bool {
		if len(items) >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional MiniMax messages skipped")
			return false
		}
		item, ok := historyItemFromMap(m, len(items), path, 0)
		if !ok {
			malformed++
			return true
		}
		items = append(items, item)
		return true
	})
	if malformed > 0 {
		diag.AddCount("malformed-history-record", malformed, "malformed MiniMax history records skipped")
	}
	return items
}

func historyItemFromMap(m map[string]any, index int, sourcePath string, fallbackMS int64) (historyItem, bool) {
	if m == nil {
		return historyItem{}, false
	}
	if env := sources.Sub(m, "message"); env != nil && (sources.Str(m, "message_id") != "" || sources.Str(m, "turn_id") != "") {
		if strings.TrimSpace(sources.Str(env, "role")) == "" {
			return historyItem{}, false
		}
		msgID := strings.TrimSpace(sources.Str(m, "message_id"))
		if msgID == "" {
			msgID = fmt.Sprintf("msg-line-%d", index)
		}
		turnID := strings.TrimSpace(sources.Str(m, "turn_id"))
		if turnID == "" {
			turnID = msgID
		}
		ts, hasTS := messageTime(env)
		if !hasTS && fallbackMS > 0 {
			ts, hasTS = timeFromMS(float64(fallbackMS))
		}
		return historyItem{msg: env, msgID: msgID, turnID: turnID, sourcePath: sourcePath, ts: ts, hasTS: hasTS, index: index}, true
	}
	if strings.TrimSpace(sources.Str(m, "role")) == "" {
		return historyItem{}, false
	}
	msgID := fmt.Sprintf("msg-legacy-%d", index)
	ts, hasTS := messageTime(m)
	if !hasTS && fallbackMS > 0 {
		ts, hasTS = timeFromMS(float64(fallbackMS))
	}
	return historyItem{msg: m, msgID: msgID, turnID: msgID, sourcePath: sourcePath, ts: ts, hasTS: hasTS, index: index}, true
}

func loadLegacyHistory(snapshotPath, ledgerPath, extID string, diag *sources.Diagnostics) ([]historyItem, map[string]any, bool) {
	var messages []legacyMessage
	var record map[string]any
	deleted := false

	if exists, safe := artifactState(snapshotPath); exists {
		if !safe {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax snapshot refused")
		} else if snapMsgs, snapRecord, snapDeleted, ok := parseLegacySnapshot(snapshotPath, extID, diag); ok {
			messages = snapMsgs
			record = snapRecord
			deleted = snapDeleted
		}
	}
	if exists, safe := artifactState(ledgerPath); exists {
		if !safe {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax ledger refused")
		} else if events, ok := parseLedger(ledgerPath, extID, true, diag); ok {
			record, deleted, messages = replayLegacy(record, deleted, messages, events)
		}
	}
	if deleted || len(messages) == 0 {
		return nil, record, true
	}
	items := make([]historyItem, 0, len(messages))
	for i, lm := range messages {
		if len(items) >= maxMessagesPerSes {
			diag.AddCount("message-limit-reached", 1, "additional MiniMax messages skipped")
			break
		}
		item, ok := historyItemFromMap(lm.msg, i, lm.sourcePath, lm.fallbackMS)
		if !ok {
			continue
		}
		items = append(items, item)
	}
	return items, record, true
}

func parseLegacySnapshot(path, extID string, diag *sources.Diagnostics) ([]legacyMessage, map[string]any, bool, bool) {
	data, err := sources.ReadFileBounded(path, maxSnapshotBytes)
	if err != nil {
		diag.AddCount("unreadable-session-snapshot", 1, "MiniMax legacy snapshot could not be read")
		return nil, nil, false, false
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-snapshot-json", 1, "MiniMax legacy snapshot JSON is malformed")
		return nil, nil, false, false
	}
	sid := strings.TrimSpace(sources.Str(doc, "sessionId"))
	if sid == "" || sid != extID {
		diag.AddCount("malformed-snapshot-identity", 1, "MiniMax legacy snapshot identity mismatch")
		return nil, nil, false, false
	}
	rawMessages, ok := doc["piHistory"].([]any)
	if !ok {
		if _, present := doc["piHistory"]; present {
			diag.AddCount("malformed-snapshot-json", 1, "MiniMax legacy snapshot piHistory is malformed")
			return nil, nil, false, false
		}
		rawMessages = nil
	}
	messages := make([]legacyMessage, 0, len(rawMessages))
	fallbackMS := int64FromAny(doc["createdAtMs"])
	for _, raw := range rawMessages {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		messages = append(messages, legacyMessage{msg: msg, sourcePath: path, fallbackMS: fallbackMS})
	}
	deleted, _ := doc["deleted"].(bool)
	return messages, sources.Sub(doc, "record"), deleted, true
}

func parseLedger(path, extID string, collectMessages bool, diag *sources.Diagnostics) ([]ledgerEvent, bool) {
	var events []ledgerEvent
	malformed := 0
	limitHit := false
	_ = sources.EachLineWithDiagnostics(path, diag, func(m map[string]any) bool {
		if len(events) >= maxLedgerEvents {
			limitHit = true
			diag.AddCount("ledger-limit-reached", 1, "additional MiniMax ledger events skipped")
			return false
		}
		if m == nil {
			malformed++
			return true
		}
		sid := strings.TrimSpace(sources.Str(m, "sessionId"))
		if sid == "" || sid != extID {
			malformed++
			return true
		}
		kind := strings.TrimSpace(sources.Str(m, "kind"))
		seq, ok := int64FromAnyOK(m["seq"])
		if kind == "" || !ok {
			malformed++
			return true
		}
		event := ledgerEvent{
			seq:       seq,
			eventID:   strings.TrimSpace(sources.Str(m, "eventId")),
			kind:      kind,
			turnID:    strings.TrimSpace(sources.Str(m, "turnId")),
			createdMS: int64FromAny(m["createdAtMs"]),
		}
		if event.eventID == "" {
			event.eventID = "seq:" + strconv.FormatInt(seq, 10)
		}
		if record := sources.Sub(m, "record"); record != nil {
			event.record = record
		}
		if collectMessages {
			if rawMessages, ok := m["messages"].([]any); ok {
				event.messages = make([]legacyMessage, 0, len(rawMessages))
				for _, raw := range rawMessages {
					msg, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					event.messages = append(event.messages, legacyMessage{
						msg: msg, sourcePath: path, fallbackMS: event.createdMS,
					})
				}
			}
		}
		events = append(events, event)
		return true
	})
	_ = limitHit
	if malformed > 0 {
		diag.AddCount("malformed-ledger-record", malformed, "malformed MiniMax ledger events skipped")
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].seq != events[j].seq {
			return events[i].seq < events[j].seq
		}
		return events[i].eventID < events[j].eventID
	})
	seen := map[string]bool{}
	deduped := events[:0]
	for _, ev := range events {
		if ev.eventID != "" && seen[ev.eventID] {
			continue
		}
		if ev.eventID != "" {
			seen[ev.eventID] = true
		}
		deduped = append(deduped, ev)
	}
	return deduped, true
}

func scanLedgerMetadata(path, extID string, diag *sources.Diagnostics) (map[string]any, bool) {
	if exists, safe := artifactState(path); !exists || !safe {
		if exists && !safe {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax ledger refused")
		}
		return nil, false
	}
	events, ok := parseLedger(path, extID, false, diag)
	if !ok {
		return nil, false
	}
	var record map[string]any
	deleted := false
	for _, ev := range events {
		switch ev.kind {
		case "session.created", "session.metadata_updated":
			if ev.record != nil {
				record = ev.record
				deleted = false
			}
		case "session.deleted":
			record = nil
			deleted = true
		}
	}
	_ = deleted
	return record, true
}

func replayLegacy(record map[string]any, deleted bool, messages []legacyMessage, events []ledgerEvent) (map[string]any, bool, []legacyMessage) {
	for _, ev := range events {
		switch ev.kind {
		case "session.created", "session.metadata_updated":
			if ev.record != nil {
				record = ev.record
				deleted = false
			}
		case "session.deleted":
			record = nil
			deleted = true
			messages = nil
		case "message.pi_history_appended":
			messages = append(messages, ev.messages...)
		case "message.pi_history_replaced", "message.turn_retracted":
			messages = append([]legacyMessage(nil), ev.messages...)
		case "message.state_deleted":
			messages = nil
		}
	}
	return record, deleted, messages
}

// ── normalization ───────────────────────────────────────────────────

type callMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	sourcePath string
	ts         time.Time
}

type rawResult struct {
	callID     string
	output     string
	sourcePath string
	isError    bool
	exit       *int
	ts         time.Time
	duration   *int64
}

type actionBuilder struct {
	sessionID  string
	subAgentID string
	startedAt  string
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	seenCalls  map[string]bool
	resultSeen map[string]bool
	pending    map[string]rawResult
	seq        int
	callSeq    int
	toolCalls  int
}

func newActionBuilder(sessionID, subAgentID, startedAt string) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		subAgentID: subAgentID,
		startedAt:  startedAt,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]rawResult{},
	}
}

func buildSession(extID string, meta sessionMeta, items []historyItem, manifestCreated, manifestUpdated, fileTm time.Time, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	var earliest, latest time.Time
	for _, item := range items {
		if item.ts.IsZero() {
			continue
		}
		if earliest.IsZero() || item.ts.Before(earliest) {
			earliest = item.ts
		}
		if latest.IsZero() || item.ts.After(latest) {
			latest = item.ts
		}
	}
	started := manifestCreated
	if started.IsZero() {
		started = earliest
	}
	if started.IsZero() {
		started = fileTm
	}
	if started.IsZero() {
		diag.AddCount("malformed-session-header", 1, "MiniMax session timestamp missing")
		return nil
	}
	ended := manifestUpdated
	if ended.IsZero() || ended.Before(started) {
		ended = latest
	}
	if ended.IsZero() || ended.Before(started) {
		ended = started
	}
	if latest.After(ended) {
		ended = latest
	}
	startedAt := formatTS(started)
	endedAt := formatTS(ended)

	sessionID := sources.SessionID(slug, extID)
	subAgentID := ""
	if meta.parentID != "" && meta.parentID != extID && (strings.EqualFold(meta.sessionKind, "task") || strings.EqualFold(meta.sessionType, "task")) {
		subAgentID = extID
	}
	b := newActionBuilder(sessionID, subAgentID, startedAt)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	provider := "minimax"
	model := strings.TrimSpace(meta.effectiveModel)
	sawContent := false

	for _, item := range items {
		msg := item.msg
		if msg == nil {
			continue
		}
		ts := item.ts
		if ts.IsZero() {
			ts = started.Add(time.Duration(item.index) * time.Millisecond)
		}
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		switch role {
		case "user":
			if text := humanPromptText(msg); text != "" {
				prompts.ScanText(text)
				sawContent = true
			}
		case "assistant":
			if p := strings.TrimSpace(sources.Str(msg, "provider")); p != "" {
				provider = p
			}
			if m := strings.TrimSpace(sources.Str(msg, "responseModel")); m != "" {
				model = m
			} else if m := strings.TrimSpace(sources.Str(msg, "model")); m != "" {
				model = m
			}
			msgCalls := 0
			switch content := msg["content"].(type) {
			case string:
				if strings.TrimSpace(content) != "" {
					sawContent = true
				}
			case []any:
				for _, rawBlock := range content {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
					case "text":
						if strings.TrimSpace(sources.Str(block, "text")) != "" {
							sawContent = true
						}
					case "toolcall":
						name := strings.TrimSpace(sources.Str(block, "name"))
						if name == "" {
							continue
						}
						sawContent = true
						if b.addCall(name, sources.Str(block, "id"), minimaxArgsInput(block["arguments"]), ts, item.sourcePath) {
							msgCalls++
						}
					}
				}
			}
			if usage := sources.Sub(msg, "usage"); usage != nil {
				counts, ok := parseUsage(usage)
				if ok && len(turns) < maxTurns {
					turnID := strings.TrimSpace(item.msgID)
					if turnID == "" {
						turnID = strings.TrimSpace(item.turnID)
					}
					if turnID == "" {
						turnID = fmt.Sprintf("turn_%d", len(turns))
					}
					turn := contract.Turn{
						TurnID:           redact.Cap(turnID, 200),
						TS:               formatTS(ts),
						ModelProvider:    redact.Cap(redact.Text(provider), 200),
						ModelSlug:        redact.Cap(redact.Text(model), 200),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					}
					if msgCalls > 0 {
						tc := msgCalls
						turn.ToolCallCount = &tc
					}
					turns = append(turns, turn)
					sawContent = true
				}
			}
		case "toolresult":
			sawContent = true
			callID := strings.TrimSpace(sources.Str(msg, "toolCallId"))
			if callID == "" {
				callID = strings.TrimSpace(sources.Str(msg, "tool_call_id"))
			}
			if callID == "" {
				continue
			}
			exit := toolResultExitCode(msg)
			isError, _ := msg["isError"].(bool)
			b.addResult(rawResult{
				callID:     callID,
				output:     sources.ContentText(msg["content"]),
				sourcePath: item.sourcePath,
				isError:    isError,
				exit:       exit,
				ts:         ts,
			})
		case "bashexecution":
			command := strings.TrimSpace(sources.Str(msg, "command"))
			if command == "" {
				continue
			}
			sawContent = true
			callID := strings.TrimSpace(item.msgID)
			if b.addCall("bash", callID, command, ts, item.sourcePath) {
				var exit *int
				if code, ok := intValue(msg["exitCode"]); ok {
					v := code
					exit = &v
				}
				cancelled, _ := msg["cancelled"].(bool)
				b.addResult(rawResult{
					callID:     callID,
					sourcePath: item.sourcePath,
					isError:    cancelled,
					exit:       exit,
					ts:         ts,
				})
			}
		}
	}

	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(turns) == 0 {
		if !sawContent && len(actions) == 0 {
			return nil
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(provider), 200),
			ModelSlug:     redact.Cap(redact.Text(model), 200),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(extID, 200),
		Attribution:       attr,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
	if meta.parentID != "" && meta.parentID != extID {
		sess.ParentSessionID = sources.SessionID(slug, meta.parentID)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func humanPromptText(msg map[string]any) string {
	if _, ok := msg["archonCompaction"]; ok {
		return ""
	}
	if host := sources.Sub(msg, "hostMetadata"); host != nil {
		if _, ok := host["backgroundTaskOrigin"]; ok {
			return ""
		}
	}
	if raw, exists := msg["genuineUserQueryText"]; exists {
		text, ok := raw.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return ""
		}
		return text
	}
	text := sources.ContentText(msg["content"])
	if strings.TrimSpace(text) == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if wakeLineRe.MatchString(strings.TrimSpace(line)) {
			continue
		}
		kept = append(kept, line)
	}
	text = strings.Join(kept, "\n")
	text = stripLeadingHostReminders(text)
	if strings.TrimSpace(text) == "" {
		return ""
	}
	if strings.Contains(text, "<questionnaire-response") ||
		strings.Contains(text, "<permission-response") ||
		strings.Contains(text, "<task-report>") {
		return ""
	}
	return text
}

func stripLeadingHostReminders(text string) string {
	for {
		trimmed := strings.TrimLeft(text, " \t\r\n")
		if !strings.HasPrefix(trimmed, "<system-reminder>") {
			return trimmed
		}
		end := strings.Index(trimmed, "</system-reminder>")
		if end < 0 {
			return trimmed
		}
		text = trimmed[end+len("</system-reminder>"):]
	}
}

func (b *actionBuilder) addCall(name, callID, rawInput string, ts time.Time, sourcePath string) bool {
	if b == nil {
		return false
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	b.callSeq++
	if strings.TrimSpace(callID) == "" {
		callID = "minimax:call:" + strconv.Itoa(b.callSeq)
	}
	callID = strings.TrimSpace(callID)
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	if len(b.actions) >= maxActions {
		return false
	}
	kind, class, input, signals := sources.Classify(name, rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          formatTimeOr(ts, b.startedAt),
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
		SourceType:  "artifact",
		SourceRef:   minimaxSourceRef(sourcePath),
		Confidence:  "high",
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, a)
	b.seq++
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, sourcePath: sourcePath, ts: ts}
	b.calls[key] = meta
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return true
}

func (b *actionBuilder) addResult(rr rawResult) {
	callID := strings.TrimSpace(rr.callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen[key] {
		return
	}
	meta, ok := b.calls[key]
	if !ok {
		if _, exists := b.pending[key]; !exists {
			b.pending[key] = rr
		}
		return
	}
	b.emitResult(meta, key, rr)
}

func (b *actionBuilder) emitResult(meta callMeta, key string, rr rawResult) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		return
	}
	exit := rr.exit
	if exit == nil {
		if code, ok := exitCodeFromOutput(rr.output); ok {
			v := code
			exit = &v
		}
	}
	duration := rr.duration
	if duration == nil && !meta.ts.IsZero() && !rr.ts.IsZero() {
		if ms := rr.ts.Sub(meta.ts).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	sourcePath := rr.sourcePath
	if sourcePath == "" {
		sourcePath = meta.sourcePath
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         formatTimeOr(rr.ts, b.startedAt),
		ToolName:   redact.Cap(meta.tool, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		SourceRef:  minimaxSourceRef(sourcePath),
		Confidence: "high",
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func minimaxSourceRef(path string) *contract.SourceRef {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(path, 1024)}
}

func minimaxArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			switch p := parsed.(type) {
			case map[string]any:
				return minimaxArgsInput(p)
			case string:
				return strings.TrimSpace(p)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandline", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := minimaxCommandValue(val); s != "" {
					return s
				}
			}
		}
		if s := strings.TrimSpace(sources.PrimaryInput(t)); s != "" {
			return s
		}
		for _, key := range []string{"file_path", "filePath", "path", "paths", "notebook_path", "url", "query", "pattern", "description"} {
			if s, ok := t[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func minimaxCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, raw := range c {
			item, ok := raw.(string)
			if !ok {
				return ""
			}
			parts = append(parts, item)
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

type usageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func parseUsage(usage map[string]any) (usageCounts, bool) {
	readNum := func(keys ...string) (int64, bool) {
		for _, key := range keys {
			if v, ok := usage[key]; ok {
				if n, ok := uintValue(v); ok {
					return n, true
				}
			}
		}
		return 0, false
	}
	input, _ := readNum("input", "input_tokens", "prompt_tokens")
	output, _ := readNum("output", "output_tokens", "completion_tokens")
	cacheRead, _ := readNum("cacheRead", "cache_read")
	cacheWrite, _ := readNum("cacheWrite", "cache_write")
	if cache := sources.Sub(usage, "cache"); cache != nil {
		if cacheRead == 0 {
			if v, ok := uintValue(cache["read"]); ok {
				cacheRead = v
			}
		}
		if cacheWrite == 0 {
			if v, ok := uintValue(cache["write"]); ok {
				cacheWrite = v
			}
		}
	}
	total, _ := readNum("totalTokens", "total_tokens")
	var in, out int64
	if input > 0 || output > 0 {
		in, out = input, output
	} else {
		in, out = total, 0
	}
	if in == 0 && out == 0 && cacheRead == 0 && cacheWrite == 0 {
		return usageCounts{}, false
	}
	return usageCounts{input: in, output: out, cacheRead: cacheRead, cacheWrite: cacheWrite}, true
}

func toolResultExitCode(msg map[string]any) *int {
	if details := sources.Sub(msg, "details"); details != nil {
		if code, ok := intValue(details["exitCode"]); ok {
			v := code
			return &v
		}
		if proc := sources.Sub(details, "processOutput"); proc != nil {
			if code, ok := intValue(proc["exitCode"]); ok {
				v := code
				return &v
			}
		}
		if exec := sources.Sub(details, "execution"); exec != nil {
			if code, ok := intValue(exec["exitCode"]); ok {
				v := code
				return &v
			}
		}
	}
	if code, ok := intValue(msg["exitCode"]); ok {
		v := code
		return &v
	}
	return nil
}

func exitCodeFromOutput(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	m := exitCodeRe.FindStringSubmatch(strings.TrimSpace(text))
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < -2147483648 || code > 2147483647 {
		return 0, false
	}
	return code, true
}

// ── scalar, time, and file helpers ──────────────────────────────────

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if s := sources.Str(m, key); strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func messageTime(msg map[string]any) (time.Time, bool) {
	for _, key := range []string{"timestamp", "created_at", "createdAtMs"} {
		if v, ok := msg[key]; ok {
			if tm, ok := parseTimeValue(v); ok {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func parseTimeValue(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return timeFromMS(f)
		}
	case float64:
		return timeFromMS(t)
	case int64:
		return timeFromMS(float64(t))
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return timeFromMS(f)
		}
	}
	return time.Time{}, false
}

func timeFromMS(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}, false
	}
	if v < 1e11 {
		return time.Unix(int64(math.Round(v)), 0).UTC(), true
	}
	return time.UnixMilli(int64(math.Round(v))).UTC(), true
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func formatTimeOr(t time.Time, fallback string) string {
	if ts := formatTS(t); ts != "" {
		return ts
	}
	return fallback
}

func uintValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < 0 {
			return 0, false
		}
		return i, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return uintValue(f)
	}
	return 0, false
}

func intValue(v any) (int, bool) {
	n, ok := int64FromAnyOK(v)
	if !ok || n < -2147483648 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

func int64FromAny(v any) int64 {
	n, _ := int64FromAnyOK(v)
	return n
}

func int64FromAnyOK(v any) (int64, bool) {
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
			return int64FromAnyOK(f)
		}
	}
	return 0, false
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
