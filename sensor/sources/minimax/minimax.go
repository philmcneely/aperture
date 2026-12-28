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
	maxDiscoveredDirs = 20_000
	maxMessagesPerSes = 10_000
	maxLedgerEvents   = 20_000
	maxTurns          = 2000
	maxActions        = 5000
	maxManifestBytes  = 64 * 1024
	maxSnapshotBytes  = 64 * 1024 * 1024
	maxMessagesBytes  = 64 * 1024 * 1024
	maxLedgerBytes    = 64 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
	maxMetaRows       = 5000
	maxResultText     = 256 * 1024
)

var (
	exitCodeRe        = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Command exited with status|Exit code is|Exit status is|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	wakeLineRe        = regexp.MustCompile(`^<wake\b[^>]*/>\s*$`)
	profileNameRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	windowsReservedRe = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$`)
	patchFileRe       = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	minimaxReminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "memory", "memories", "memories_applied",
		"relevant_memories", "context", "summary", "conversation_summary",
		"agent_skills", "custom_subagents", "mcp", "repository_info",
		"project_layout", "files", "folders", "external_links", "skill", "skills",
		"timestamp", "user_rules", "workspace_layout", "active_file", "current_file",
		"cascade_rules", "cursor_rules", "additional_data", "ide_state",
		"open_files", "workspace", "warnings", "task-notification",
	}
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
		if info, err := os.Lstat(dir); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				continue
			}
		}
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
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, dataDir := range minimaxDataDirs() {
		if dinfo, derr := os.Lstat(dataDir); derr == nil {
			if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax data root refused")
				continue
			}
		} else if !os.IsNotExist(derr) {
			diag.AddCount("unreadable-file", 1, "MiniMax data root could not be inspected")
			continue
		}
		root := filepath.Join(dataDir, "v2", "sessions")
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "MiniMax sessions root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax sessions root refused")
			continue
		}
		if count >= maxSessions {
			diag.AddCount("parse-limit-reached", 1, "additional MiniMax sessions skipped")
			break
		}
		metaIndex := loadMetadataDB(dataDir, diag)
		for _, dir := range discoverSessionDirs(root, diag) {
			if count >= maxSessions {
				diag.AddCount("parse-limit-reached", 1, "additional MiniMax sessions skipped")
				break
			}
			sess := parseSessionDir(dir, metaIndex, opts.Attribution, diag)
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
	visited := 0
	limitHit := false
	reportLimit := func() {
		if limitHit || diag == nil {
			return
		}
		limitHit = true
		diag.AddCount("parse-limit-reached", 1, "additional MiniMax session directories skipped")
	}
	readSubdirs := func(path string) []string {
		if limitHit {
			return nil
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			if !os.IsNotExist(err) && diag != nil {
				diag.AddCount("unreadable-file", 1, "MiniMax session directory could not be read")
			}
			return nil
		}
		var names []string
		for _, entry := range entries {
			visited++
			if visited > maxDiscoveredDirs {
				reportLimit()
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if diag != nil {
					diag.AddCount("unsafe-session-artifact", 1, "symlinked MiniMax session directory refused")
				}
				continue
			}
			if entry.IsDir() {
				names = append(names, entry.Name())
				continue
			}
			if !entry.Type().IsRegular() && diag != nil {
				diag.AddCount("unsafe-session-artifact", 1, "non-regular MiniMax session artifact refused")
			}
		}
		return names
	}
	for _, year := range readSubdirs(root) {
		if limitHit {
			break
		}
		for _, month := range readSubdirs(filepath.Join(root, year)) {
			if limitHit {
				break
			}
			for _, day := range readSubdirs(filepath.Join(root, year, month)) {
				if limitHit {
					break
				}
				for _, name := range readSubdirs(filepath.Join(root, year, month, day)) {
					if limitHit {
						break
					}
					dir := filepath.Join(root, year, month, day, name)
					manifestPath := filepath.Join(dir, "manifest.json")
					minfo, err := os.Lstat(manifestPath)
					if err != nil {
						if !os.IsNotExist(err) && diag != nil {
							diag.AddCount("unreadable-file", 1, "MiniMax session manifest could not be inspected")
						}
						continue
					}
					if minfo.Mode()&os.ModeSymlink != 0 || !minfo.Mode().IsRegular() {
						if diag != nil {
							diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax session manifest refused")
						}
						continue
					}
					dirs = append(dirs, dir)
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
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) && diag != nil {
			diag.AddCount("unreadable-file", 1, "MiniMax runtime-state.sqlite could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		if diag != nil {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax runtime-state.sqlite refused")
		}
		return nil
	}
	if info.Size() <= 0 {
		return nil
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		side, serr := os.Lstat(dbPath + suffix)
		if serr == nil {
			if side.Mode()&os.ModeSymlink != 0 || !side.Mode().IsRegular() {
				if diag != nil {
					diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax SQLite sidecar refused")
				}
				return nil
			}
		} else if !os.IsNotExist(serr) {
			if diag != nil {
				diag.AddCount("unreadable-file", 1, "MiniMax SQLite sidecar could not be inspected")
			}
			return nil
		}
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
	envelope   map[string]any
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
	minfo, err := os.Lstat(manifestPath)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "MiniMax session manifest could not be inspected")
		return nil
	}
	if minfo.Mode()&os.ModeSymlink != 0 || !minfo.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiniMax session manifest refused")
		return nil
	}
	if minfo.Size() > maxManifestBytes {
		diag.AddCount("parse-limit-reached", 1, "MiniMax session manifest exceeds size limit")
		return nil
	}
	data, err := sources.ReadFileBounded(manifestPath, maxManifestBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "MiniMax session manifest could not be read")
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
		if minfo, err := os.Lstat(messagesPath); err == nil && minfo.Size() > maxMessagesBytes {
			diag.AddCount("parse-limit-reached", 1, "MiniMax history file exceeds size limit")
			return nil
		}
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
			diag.AddCount("parse-limit-reached", 1, "additional MiniMax messages skipped")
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
		return historyItem{msg: env, envelope: m, msgID: msgID, turnID: turnID, sourcePath: sourcePath, ts: ts, hasTS: hasTS, index: index}, true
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
			diag.AddCount("parse-limit-reached", 1, "additional MiniMax messages skipped")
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
	if info, err := os.Lstat(path); err == nil && info.Size() > maxSnapshotBytes {
		diag.AddCount("parse-limit-reached", 1, "MiniMax legacy snapshot exceeds size limit")
		return nil, nil, false, false
	}
	data, err := sources.ReadFileBounded(path, maxSnapshotBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "MiniMax legacy snapshot could not be read")
		return nil, nil, false, false
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount("malformed-snapshot-json", 1, "MiniMax legacy snapshot JSON is malformed")
		return nil, nil, false, false
	}
	sid := strings.TrimSpace(sources.Str(doc, "sessionId"))
	if sid == "" || sid != extID {
		diag.AddCount("malformed-snapshot-json", 1, "MiniMax legacy snapshot identity mismatch")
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
	if info, err := os.Lstat(path); err == nil && info.Size() > maxLedgerBytes {
		diag.AddCount("parse-limit-reached", 1, "MiniMax ledger exceeds size limit")
		return nil, false
	}
	var events []ledgerEvent
	malformed := 0
	limitHit := false
	_ = sources.EachLineWithDiagnostics(path, diag, func(m map[string]any) bool {
		if len(events) >= maxLedgerEvents {
			limitHit = true
			diag.AddCount("parse-limit-reached", 1, "additional MiniMax ledger events skipped")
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
		diag.AddCount("malformed-history-record", malformed, "malformed MiniMax ledger events skipped")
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
	turnID     string
	sourcePath string
	ts         time.Time
}

type minimaxResultInfo struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	success          bool
	text             string
}

type rawResult struct {
	callID     string
	outcome    minimaxResultInfo
	sourcePath string
	ts         time.Time
}

type actionBuilder struct {
	sessionID     string
	subAgentID    string
	startedAt     string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	seenCalls     map[string]bool
	resultSeen    map[string]bool
	pending       map[string]rawResult
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
}

func newActionBuilder(sessionID, subAgentID, startedAt string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		subAgentID: subAgentID,
		startedAt:  startedAt,
		diag:       diag,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]rawResult{},
	}
}

func (b *actionBuilder) reportLimit() {
	if b == nil || b.limitReported {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional MiniMax actions skipped")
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
	if started.IsZero() || (!earliest.IsZero() && earliest.Before(started)) {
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
	if ended.IsZero() || (!latest.IsZero() && latest.After(ended)) {
		ended = latest
	}
	if ended.IsZero() || ended.Before(started) {
		ended = started
	}
	startedAt := formatTS(started)
	endedAt := formatTS(ended)

	sessionID := sources.SessionID(slug, extID)
	subAgentID := ""
	if meta.parentID != "" && meta.parentID != extID && (strings.EqualFold(meta.sessionKind, "task") || strings.EqualFold(meta.sessionType, "task")) {
		subAgentID = extID
	}
	scanPrompt := subAgentID == ""
	b := newActionBuilder(sessionID, subAgentID, startedAt, diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	provider := "minimax"
	model := strings.TrimSpace(meta.effectiveModel)
	sawContent := false
	turnLimitHit := false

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
			if scanPrompt && (item.envelope == nil || minimaxEnvelopeEligible(item.envelope)) {
				for _, text := range minimaxPromptTexts(msg) {
					prompts.ScanText(text)
					sawContent = true
				}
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
					case "toolcall", "tool_call", "tool_use":
						name := strings.TrimSpace(firstNonEmptyTrim(sources.Str(block, "name"), sources.Str(block, "toolName"), sources.Str(block, "tool_name")))
						if name == "" {
							continue
						}
						sawContent = true
						args := block["arguments"]
						if args == nil {
							args = block["input"]
						}
						if b.addCall(name, firstNonEmptyTrim(sources.Str(block, "id"), sources.Str(block, "toolCallId"), sources.Str(block, "tool_call_id")), minimaxToolInput(name, args), ts, item.sourcePath, item.msgID) {
							msgCalls++
						}
					}
				}
			}
			if usage := sources.Sub(msg, "usage"); usage != nil {
				counts, ok := parseUsage(usage)
				if ok {
					if len(turns) >= maxTurns {
						if !turnLimitHit {
							turnLimitHit = true
							diag.AddCount("parse-limit-reached", 1, "additional MiniMax usage turns skipped")
						}
					} else {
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
			}
		case "toolresult":
			sawContent = true
			callID := firstNonEmptyTrim(
				sources.Str(msg, "toolCallId"),
				sources.Str(msg, "tool_call_id"),
				sources.Str(msg, "toolUseId"),
				sources.Str(msg, "tool_use_id"),
				sources.Str(msg, "callId"),
				sources.Str(msg, "call_id"),
				sources.Str(msg, "commandId"),
				sources.Str(msg, "command_id"),
			)
			if callID == "" {
				continue
			}
			b.addResult(rawResult{
				callID:     callID,
				outcome:    inspectMinimaxResult(msg, minimaxResultText(msg)),
				sourcePath: item.sourcePath,
				ts:         ts,
			})
		case "bashexecution":
			command := strings.TrimSpace(sources.Str(msg, "command"))
			if command == "" {
				continue
			}
			sawContent = true
			callID := strings.TrimSpace(item.msgID)
			if b.addCall("bash", callID, command, ts, item.sourcePath, item.msgID) {
				b.addResult(rawResult{
					callID:     callID,
					outcome:    inspectMinimaxBashExecution(msg),
					sourcePath: item.sourcePath,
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
	texts := minimaxPromptTexts(msg)
	if len(texts) == 0 {
		return ""
	}
	return texts[0]
}

func stripLeadingHostReminders(text string) string {
	return minimaxStripReminderBlocks(text)
}

func minimaxPromptTexts(msg map[string]any) []string {
	if msg == nil || !minimaxPromptEligible(msg) {
		return nil
	}
	var rawTexts []string
	if raw, exists := msg["genuineUserQueryText"]; exists {
		text, ok := raw.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil
		}
		rawTexts = append(rawTexts, text)
	} else {
		switch content := msg["content"].(type) {
		case string:
			if strings.TrimSpace(content) != "" {
				rawTexts = append(rawTexts, content)
			}
		case []any:
			for _, raw := range content {
				switch item := raw.(type) {
				case string:
					if strings.TrimSpace(item) != "" {
						rawTexts = append(rawTexts, item)
					}
				case map[string]any:
					if minimaxHiddenFlags(item) {
						continue
					}
					typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
					if typ != "" && typ != "text" && typ != "input_text" {
						continue
					}
					if text := sources.Str(item, "text"); strings.TrimSpace(text) != "" {
						rawTexts = append(rawTexts, text)
					}
				}
			}
		case map[string]any:
			if !minimaxHiddenFlags(content) {
				typ := strings.ToLower(strings.TrimSpace(sources.Str(content, "type")))
				if typ == "" || typ == "text" || typ == "input_text" {
					if text := sources.Str(content, "text"); strings.TrimSpace(text) != "" {
						rawTexts = append(rawTexts, text)
					}
				}
			}
		}
	}
	var out []string
	for _, raw := range rawTexts {
		lowerRaw := strings.ToLower(raw)
		if strings.Contains(lowerRaw, "<questionnaire-response") ||
			strings.Contains(lowerRaw, "<permission-response") ||
			strings.Contains(lowerRaw, "<task-report") {
			continue
		}
		cleaned := minimaxStripReminderBlocks(minimaxStripWakeLines(raw))
		cleaned = strings.TrimSpace(cleaned)
		if cleaned == "" || strings.HasPrefix(cleaned, "<") || minimaxLooksRawJSON(cleaned) {
			continue
		}
		out = append(out, cleaned)
	}
	return out
}

func minimaxPromptEligible(msg map[string]any) bool {
	if msg == nil {
		return false
	}
	if _, ok := msg["archonCompaction"]; ok {
		return false
	}
	if host := sources.Sub(msg, "hostMetadata"); host != nil {
		if _, ok := host["backgroundTaskOrigin"]; ok {
			return false
		}
		if minimaxHiddenFlags(host) {
			return false
		}
	}
	return minimaxRecordGate(msg)
}

func minimaxEnvelopeEligible(env map[string]any) bool {
	if env == nil {
		return true
	}
	if _, ok := env["archonCompaction"]; ok {
		return false
	}
	if host := sources.Sub(env, "hostMetadata"); host != nil {
		if _, ok := host["backgroundTaskOrigin"]; ok {
			return false
		}
	}
	return minimaxRecordGate(env)
}

func minimaxRecordGate(m map[string]any) bool {
	if m == nil {
		return false
	}
	if minimaxHiddenFlags(m) {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "customType")) != "" ||
		strings.TrimSpace(sources.Str(m, "custom_type")) != "" {
		return false
	}
	if v, exists := m["sender"]; exists && v != nil {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "hookEventName")) != "" ||
		strings.TrimSpace(sources.Str(m, "hookStatus")) != "" ||
		strings.TrimSpace(sources.Str(m, "hookEvent")) != "" ||
		truthyMinimax(m["hook"]) {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "context", "rules", "wiki",
			"readiness", "injected", "task", "memory", "compaction", "summary":
			return false
		}
	}
	for _, key := range []string{"userType", "user_type"} {
		if ut := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); ut != "" {
			switch ut {
			case "external", "human", "user", "web", "desktop", "cli", "local":
			default:
				return false
			}
		}
	}
	for _, key := range []string{"isSubagent", "is_subagent", "subagent", "isInterAgent", "is_inter_agent"} {
		if truthyMinimax(m[key]) {
			return false
		}
	}
	return true
}

func minimaxHiddenFlags(m map[string]any) bool {
	if m == nil {
		return false
	}
	if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
		return true
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "is_auto_generated",
	} {
		if truthyMinimax(m[key]) {
			return true
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyMinimax(v) {
			return true
		}
	}
	return false
}

func minimaxStripWakeLines(text string) string {
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if wakeLineRe.MatchString(strings.TrimSpace(line)) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func minimaxStripReminderBlocks(text string) string {
	s := text
	for steps := 0; steps < 32; steps++ {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "<wake") {
			gt := strings.Index(low, ">")
			if gt < 0 {
				return ""
			}
			s = s[gt+1:]
			continue
		}
		bestIdx := -1
		bestName := ""
		for _, name := range minimaxReminderBlocks {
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

func minimaxLooksRawJSON(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var parsed any
	return json.Unmarshal([]byte(t), &parsed) == nil
}

func (b *actionBuilder) addCall(name, callID, rawInput string, ts time.Time, sourcePath, turnID string) bool {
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
	kind, class, input, signals := sources.Classify(minimaxClassifyName(name), rawInput)
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, sourcePath: sourcePath, ts: ts}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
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
	}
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
		b.reportLimit()
		return
	}
	exit, decision := finalizeMinimaxOutcome(meta.kind, rr.outcome)
	duration := rr.outcome.explicitDuration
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
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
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
		Decision:   decision,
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

func minimaxClassifyName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") {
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
	case "execute", "script", "bash", "shell", "terminal", "run", "run_command", "run_shell_command",
		"run_terminal_cmd", "shell_command", "exec":
		return "bash"
	case "create", "write", "write_file", "write_to_file", "create_file":
		return "write"
	case "applypatch", "apply_patch", "patch":
		return "apply_patch"
	case "edit", "multiedit", "multi_edit", "str_replace", "strreplace", "edit_file", "delete", "replace":
		return "edit"
	case "ls", "glob", "list", "list_dir", "list_directory", "list_files", "find",
		"grep", "search", "search_file_content", "sourcegraph":
		return "search"
	case "websearch", "web_search", "web_search_tool", "x_search", "xsearch":
		return "fetch"
	case "fetchurl", "fetch_url", "fetch", "web_fetch", "webfetch", "webfetch_tool",
		"http_request", "read_url_content", "read_url":
		return "fetch"
	case "read", "read_file", "read_many_files", "view", "readlints", "read_lints":
		return "read"
	case "task", "agent", "subagent", "delegate", "spawn_agent", "create_agent":
		return "agent"
	case "askuser", "ask_user", "question", "ask_question":
		return "askuser"
	}
	return trimmed
}

var minimaxSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "search_term", "searchTerm", "pattern", "patterns", "regex",
	"include", "glob", "filePattern", "description", "name", "title", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "server", "serverName",
	"tool", "tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"mode", "operation", "task_id", "taskId", "session_id", "shell_id", "artifact_id",
	"questionnaire", "question", "questions",
}

var minimaxMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill",
}

func minimaxArgsMap(v any) (map[string]any, string) {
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

func minimaxScalarValue(v any) string {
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
	case map[string]any:
		return firstNonEmptyTrim(sources.Str(x, "question"), sources.Str(x, "text"), sources.Str(x, "value"))
	case []any:
		for _, item := range x {
			if s := minimaxScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func minimaxScalarList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var parts []string
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil
		}
		parts = append(parts, s)
	}
	return parts
}

func minimaxJoinCommandParts(parts []string) string {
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

func minimaxCommandValue(v any) string {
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
				if s := firstNonEmptyTrim(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
					parts = append(parts, s)
				} else {
					return ""
				}
			default:
				return ""
			}
		}
		return minimaxJoinCommandParts(parts)
	case map[string]any:
		return minimaxCommandFromArgs(c)
	}
	return ""
}

func minimaxCommandFromArgs(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
		raw, ok := args[key]
		if !ok {
			continue
		}
		base := minimaxCommandValue(raw)
		if base == "" {
			continue
		}
		if extra := minimaxScalarList(args["args"]); len(extra) > 0 {
			parts := append([]string{base}, extra...)
			return minimaxJoinCommandParts(parts)
		}
		if extra := minimaxScalarList(args["argv"]); len(extra) > 0 {
			parts := append([]string{base}, extra...)
			return minimaxJoinCommandParts(parts)
		}
		return base
	}
	for _, key := range []string{"argv", "script", "code"} {
		if raw, ok := args[key]; ok {
			if s := minimaxCommandValue(raw); s != "" {
				return s
			}
		}
	}
	return ""
}

func minimaxPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func minimaxToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	cls := strings.ToLower(minimaxClassifyName(name))
	args, rawString := minimaxArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || cls == "apply_patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := minimaxScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := minimaxPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return minimaxPatchHeaderPath(rawString)
	}
	if cls == "bash" {
		if args != nil {
			return minimaxCommandFromArgs(args)
		}
		return strings.TrimSpace(rawString)
	}
	if args == nil {
		if rawString == "" || cls == "" {
			return ""
		}
		switch cls {
		case "read", "search", "fetch":
			return strings.TrimSpace(rawString)
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := minimaxScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch {
	case lower == "ls" || lower == "list" || lower == "list_dir" || lower == "list_directory" || lower == "list_files":
		return get("path", "directory", "dir")
	case lower == "glob" || lower == "find":
		return get("pattern", "glob", "path", "directory")
	case lower == "grep" || lower == "search" || lower == "sourcegraph" || lower == "search_file_content":
		return get("patterns", "pattern", "query", "regex", "path", "glob", "include", "directory")
	case lower == "websearch" || lower == "web_search" || lower == "web_search_tool" || lower == "x_search" || lower == "xsearch" ||
		strings.Contains(lower, "search") && cls == "fetch":
		return get("query", "queries", "search_term", "searchTerm", "url", "uri")
	case cls == "read" || cls == "write" || cls == "edit":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath", "uri", "url")
	case cls == "fetch":
		return get("url", "uri", "query", "queries")
	case cls == "agent":
		return get("description", "name", "title", "subagent_type", "subagentType", "agent_type", "agentType")
	case cls == "askuser" || strings.Contains(lower, "question") || strings.Contains(lower, "ask"):
		return get("questionnaire", "question", "questions", "title", "name")
	case lower == "skill":
		return get("skill", "name", "skill_name", "title")
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp:") || strings.Contains(lower, "mcptool") || cls == "mcp" {
		for _, key := range minimaxMCPSafeKeys {
			if s := minimaxScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input", "mcp_tool_arguments", "mcpToolArguments", "tool_arguments", "toolArguments"} {
			if nested, _ := minimaxArgsMap(args[container]); nested != nil {
				for _, key := range minimaxMCPSafeKeys {
					if s := minimaxScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range minimaxSafeInputKeys {
		if s := minimaxScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

// minimaxArgsInput retains the bounded scalar extractor for compatibility.
func minimaxArgsInput(v any) string {
	return minimaxToolInput("", v)
}

// ── outcomes ────────────────────────────────────────────────────────

func firstNonEmptyTrim(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truthyMinimax(v any) bool {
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

func minimaxMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func minimaxInt64Value(v any) (int64, bool) {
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
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil {
			return minimaxInt64Value(f)
		}
	}
	return 0, false
}

func minimaxFloatValue(v any) (float64, bool) {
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

func clampInt32Minimax(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func minimaxStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstNonEmptyTrim(
			sources.Str(x, "status"), sources.Str(x, "state"), sources.Str(x, "value"),
			sources.Str(x, "name"), sources.Str(x, "type"),
		)
	}
	return ""
}

func applyMinimaxStatus(info *minimaxResultInfo, raw string) {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || info == nil {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		info.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		info.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		info.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		info.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		info.hasError = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"),
		strings.Contains(l, "acknowledg"):
		info.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		info.success = true
	}
}

func applyMinimaxAcknowledgement(info *minimaxResultInfo, raw string) {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" || info == nil {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		info.denied = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		info.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		info.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		info.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		info.hasError = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"), strings.Contains(l, "finished"):
		info.success = true
	default:
		info.inProgress = true
	}
}

func scanMinimaxOutcome(v any, info *minimaxResultInfo, depth int, nodes *int) {
	if v == nil || info == nil || depth > 8 || *nodes > 4000 {
		return
	}
	*nodes++
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lk := strings.ToLower(strings.TrimSpace(key))
			if lk == "messages" || lk == "pihistory" {
				continue
			}
			raw := t[key]
			switch lk {
			case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
				if n, ok := intValue(raw); ok && info.explicitExit == nil {
					cv := n
					info.explicitExit = &cv
				}
			case "durationms", "duration_ms", "elapsedms", "elapsed_ms", "totaldurationms", "total_duration_ms", "walltimems", "wall_time_ms":
				if n, ok := minimaxInt64Value(raw); ok && n >= 0 && n <= maxDurationMS && info.explicitDuration == nil {
					dv := n
					info.explicitDuration = &dv
				}
			case "durationseconds", "duration_seconds", "duration_s", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
				if f, ok := minimaxFloatValue(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS && info.explicitDuration == nil {
						dv := ms
						info.explicitDuration = &dv
					}
				}
			case "iserror", "is_error", "haserror", "has_error":
				if truthyMinimax(raw) {
					info.hasError = true
				}
			case "error", "failure", "spawnerror", "spawn_error":
				if truthyMinimax(raw) || minimaxMapValue(raw) != nil {
					info.hasError = true
				}
			case "success":
				if b, ok := raw.(bool); ok {
					if !b {
						info.hasError = true
					} else {
						info.success = true
					}
				}
			case "userrejected", "user_rejected", "denied", "rejected", "permissiondenied", "permission_denied", "declined":
				if truthyMinimax(raw) || minimaxMapValue(raw) != nil {
					info.denied = true
				}
			case "decision", "permissiondecision", "permission_decision":
				l := strings.ToLower(minimaxStatusString(raw))
				if strings.Contains(l, "deny") || strings.Contains(l, "denied") || strings.Contains(l, "reject") || strings.Contains(l, "decline") {
					info.denied = true
				}
			case "cancelled", "canceled", "aborted", "interrupted":
				if truthyMinimax(raw) || minimaxMapValue(raw) != nil {
					info.cancelled = true
				}
			case "timedout", "timed_out", "timeout":
				if truthyMinimax(raw) || minimaxMapValue(raw) != nil {
					info.timedOut = true
				}
			case "background", "isbackground", "is_background", "runinbackground", "run_in_background", "backgrounded":
				if truthyMinimax(raw) || minimaxMapValue(raw) != nil {
					info.background = true
				}
			case "status", "outcome", "state":
				if s := minimaxStatusString(raw); s != "" {
					applyMinimaxStatus(info, s)
				}
			case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
				if s := minimaxStatusString(raw); s != "" {
					applyMinimaxAcknowledgement(info, s)
				}
			}
			switch raw.(type) {
			case map[string]any, []any:
				scanMinimaxOutcome(raw, info, depth+1, nodes)
			}
		}
	case []any:
		for _, item := range t {
			scanMinimaxOutcome(item, info, depth+1, nodes)
		}
	}
}

func minimaxAppendText(b *strings.Builder, v any, depth int) {
	if b == nil || v == nil || depth > 6 || b.Len() >= maxResultText {
		return
	}
	switch x := v.(type) {
	case string:
		remaining := maxResultText - b.Len()
		if remaining <= 0 {
			return
		}
		if len(x) > remaining {
			x = x[:remaining]
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(x)
	case []any:
		for _, item := range x {
			minimaxAppendText(b, item, depth+1)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "resultDisplay", "output", "message", "error", "stdout", "stderr", "result"} {
			if raw, ok := x[key]; ok {
				minimaxAppendText(b, raw, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
}

func minimaxResultText(msg map[string]any) string {
	if msg == nil {
		return ""
	}
	var b strings.Builder
	minimaxAppendText(&b, msg["content"], 0)
	for _, key := range []string{"output", "error", "stderr", "stdout", "message", "resultDisplay"} {
		minimaxAppendText(&b, msg[key], 0)
	}
	if details := sources.Sub(msg, "details"); details != nil {
		for _, key := range []string{"output", "error", "stderr", "stdout", "resultDisplay"} {
			minimaxAppendText(&b, details[key], 0)
		}
		if proc := sources.Sub(details, "processOutput"); proc != nil {
			for _, key := range []string{"output", "error", "stderr", "stdout", "resultDisplay"} {
				minimaxAppendText(&b, proc[key], 0)
			}
		}
	}
	if tur := sources.Sub(msg, "toolUseResult"); tur != nil {
		for _, key := range []string{"output", "error", "stderr", "stdout", "resultDisplay"} {
			minimaxAppendText(&b, tur[key], 0)
		}
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func applyMinimaxTextMarkers(info *minimaxResultInfo, text string) {
	if info == nil {
		return
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lower, marker) {
			info.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lower, marker) {
			info.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lower, marker) {
			info.cancelled = true
			break
		}
	}
	for _, marker := range []string{
		"background shell started", "command running in background", "moved to background",
		"running in background", "backgrounded", "still running",
	} {
		if strings.Contains(lower, marker) {
			info.background = true
			break
		}
	}
}

func inspectMinimaxResult(msg map[string]any, text string) minimaxResultInfo {
	info := minimaxResultInfo{text: text}
	nodes := 0
	scanMinimaxOutcome(msg, &info, 0, &nodes)
	applyMinimaxTextMarkers(&info, text)
	return info
}

func inspectMinimaxBashExecution(msg map[string]any) minimaxResultInfo {
	info := minimaxResultInfo{}
	nodes := 0
	scanMinimaxOutcome(msg, &info, 0, &nodes)
	var b strings.Builder
	minimaxAppendText(&b, msg["output"], 0)
	info.text = b.String()
	if info.text != "" && len(info.text) > maxResultText {
		info.text = info.text[:maxResultText]
	}
	applyMinimaxTextMarkers(&info, info.text)
	if info.cancelled || info.timedOut || info.background || info.inProgress {
		info.explicitExit = nil
	}
	return info
}

func minimaxLastExitCode(text string) (int, bool) {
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

func minimaxNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"in progress", "still running", "acknowledgement", "acknowledgment", "killed",
		"terminated without an exit code", "exit code: <undefined",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func finalizeMinimaxOutcome(kind string, info minimaxResultInfo) (*int, string) {
	decision := ""
	if info.denied {
		decision = "deny"
	}
	var exit *int
	if info.explicitExit != nil {
		exit = clampInt32Minimax(*info.explicitExit)
	}
	if exit == nil {
		if info.denied {
			v := 1
			exit = &v
		} else if info.timedOut || info.cancelled || info.background || info.inProgress {
			exit = nil
		} else if kind == "bash" {
			if code, ok := minimaxLastExitCode(info.text); ok {
				exit = clampInt32Minimax(code)
			} else if minimaxNoExitAcknowledgement(strings.ToLower(info.text)) {
				exit = nil
			} else if info.hasError {
				v := 1
				exit = &v
			} else {
				v := 0
				exit = &v
			}
		} else if info.hasError {
			v := 1
			exit = &v
		}
	}
	return exit, decision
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
	info := minimaxResultInfo{}
	nodes := 0
	scanMinimaxOutcome(msg, &info, 0, &nodes)
	if info.explicitExit != nil {
		return clampInt32Minimax(*info.explicitExit)
	}
	return nil
}

func exitCodeFromOutput(text string) (int, bool) {
	return minimaxLastExitCode(text)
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
		sec := int64(math.Floor(v))
		us := int64(math.Round((v - float64(sec)) * 1e6))
		if us >= 1e6 {
			sec++
			us -= 1e6
		}
		if us < 0 {
			us = 0
		}
		return time.Unix(sec, us*1000).UTC(), true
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
