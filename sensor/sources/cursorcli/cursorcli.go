// Package cursorcli reads Cursor CLI / background-agent chat stores.
//
// Configuration root resolution follows Cursor CLI: an absolute
// CURSOR_CONFIG_DIR wins; otherwise Unix uses $XDG_CONFIG_HOME/cursor when that
// directory exists and falls back to ~/.cursor; Windows uses ~/.cursor. Stores
// live under chats/<workspace-md5>/<chat-id>/store.db and
// acp-sessions/<session-id>/store.db, with an optional sibling meta.json.
//
// store.db is a content-addressed SQLite store: meta(key, value) key "0" is
// hex-encoded JSON metadata (agentId, latestRootBlobId, createdAt,
// lastUsedModel, subagentInfo, ...), and blobs(id, data) maps SHA-256 ids to
// protobuf conversation roots/turns/steps, JSON prompt/tool messages, or raw
// file bytes. The root DAG is walked from latestRootBlobId (model prompt
// messages field 1, compaction summary archives field 13/11, UI turns field 8,
// older protobuf turn structures) instead of scanning dead/stale blobs; legacy
// flat JSON message stores remain readable when no root id is recorded.
//
// Prompt-secret scanning is limited to visible human user text in root
// sessions: typed <user_query> blocks (or plain non-context legacy user text)
// with Cursor-injected context wrappers, summaries, subagent stores, system/
// assistant text, reasoning, tool arguments, tool results, and raw blob JSON
// excluded.
//
// Assistant prompt-message JSON parts become zero-token model turns with
// model/provider inference and per-message tool-call counts; tool-call parts
// become classified actions with native call ids and safe scalar inputs only
// (commands, paths, patterns, URLs/queries, descriptions, safe MCP scalars;
// never file contents, replacement strings, prompts, or outputs), paired with
// role=tool tool-result messages by toolCallId using structured high-level
// outputs, exit-code text fallback, shell success 0, errors/denied 1,
// cancelled/timeout/background without invented exits, explicit durations, and
// child-action SubAgentId.
//
// Stores are opened through bounded WAL-safe sqlitesafe snapshots; symlinked/
// non-regular artifacts are refused, traversal and blob counts are bounded,
// and failures emit content-free diagnostics.
package cursorcli

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "cursor-cli"

const (
	maxSessions        = 2000
	maxStores          = 4000
	maxBlobs           = 10_000
	maxBlobBytes       = 32 * 1024 * 1024
	maxMessages        = 20_000
	maxActions         = 5000
	maxTurns           = 2000
	maxResultText      = 256 * 1024
	maxDurationMS      = 31_536_000_000
	maxSidecarBytes    = 1024 * 1024
	maxProtoDepth      = 8
	maxLegacyScanBytes = 32 * 1024 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	timestampRe = regexp.MustCompile(`(?s)<timestamp>([^<]*)</timestamp>`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
	stampTextRe = regexp.MustCompile(`(?i)^(?:[A-Za-z]+,\s*)?([A-Za-z]{3,9})\s+(\d{1,2}),\s*(\d{4}),\s*(\d{1,2}):(\d{2})\s*(AM|PM)(?:\s*\(UTC([+-]\d{1,2})?(?::(\d{2}))?\))?$`)
	contextTags = []string{
		"user_info", "system_reminder", "system_notification", "rules", "git_status",
		"attached_files", "environment_details", "conversation_summary", "summary",
		"agent_skills", "custom_subagents", "mcp_servers", "mcp", "repository_info",
		"project_layout", "cursor_rules", "terminals", "code_selections", "past_chats",
		"pull_requests", "browsers", "documents", "skills", "files", "folders",
		"external_links", "timestamp",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range cursorConfigRoots() {
		if info, err := os.Lstat(root); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			continue
		}
		if isRealDir(filepath.Join(root, "chats")) || isRealDir(filepath.Join(root, "acp-sessions")) {
			return true
		}
	}
	return false
}

func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func cursorConfigRoots() []string {
	if configured := strings.TrimSpace(os.Getenv("CURSOR_CONFIG_DIR")); configured != "" && filepath.IsAbs(configured) {
		return []string{filepath.Clean(configured)}
	}
	if paths.CurrentOS() != paths.Win32 {
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
			candidate := filepath.Join(filepath.Clean(xdg), "cursor")
			if info, err := os.Lstat(candidate); err == nil {
				if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					// Hand symlinked candidates to Scan so they are refused with
					// an unsafe-artifact diagnostic instead of silently ignored.
					return []string{candidate}
				}
			}
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return nil
	}
	return []string{filepath.Join(home, ".cursor")}
}

type storeRef struct {
	path    string
	chatID  string
	sidecar string
	mtimeMS int64
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	var stores []storeRef
	seenStores := map[string]bool{}
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, root := range cursorConfigRoots() {
		if info, err := os.Lstat(root); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI config directory refused")
				continue
			}
		} else if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI config directory could not be inspected")
			continue
		}
		discoverChats(filepath.Join(root, "chats"), &stores, seenStores, diag, reportLimit)
		discoverACP(filepath.Join(root, "acp-sessions"), &stores, seenStores, diag, reportLimit)
	}
	sort.SliceStable(stores, func(i, j int) bool {
		if stores[i].mtimeMS != stores[j].mtimeMS {
			return stores[i].mtimeMS > stores[j].mtimeMS
		}
		return stores[i].path < stores[j].path
	})
	var out []contract.Session
	seenSessions := map[string]bool{}
	for _, ref := range stores {
		if len(out) >= maxSessions {
			reportLimit("additional Cursor CLI sessions skipped")
			break
		}
		if ref.mtimeMS < opts.SinceMillis {
			// Continue: sidecar/meta timestamps may be newer than store mtime.
		}
		sess := parseStoreRef(ref, opts.Attribution, diag)
		if sess == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(sess.ExternalSessionID))
		if key != "" && seenSessions[key] {
			continue
		}
		if beforeSince(sess, opts.SinceMillis) {
			continue
		}
		if key != "" {
			seenSessions[key] = true
		}
		out = append(out, *sess)
	}
	return out, nil
}

func discoverChats(root string, stores *[]storeRef, seen map[string]bool, diag *sources.Diagnostics, reportLimit func(string)) {
	if root == "" {
		return
	}
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI chats root could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI chats root refused")
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Cursor CLI chats directory could not be read")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, hashEntry := range entries {
		if strings.HasPrefix(hashEntry.Name(), ".") {
			continue
		}
		hashDir := filepath.Join(root, hashEntry.Name())
		hashInfo, err := os.Lstat(hashDir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Cursor CLI workspace entry could not be inspected")
			continue
		}
		if hashInfo.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-cursor-artifact", 1, "symlinked Cursor CLI workspace entry refused")
			continue
		}
		if !hashInfo.IsDir() {
			continue
		}
		chats, err := os.ReadDir(hashDir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Cursor CLI workspace directory could not be read")
			continue
		}
		sort.Slice(chats, func(i, j int) bool { return chats[i].Name() < chats[j].Name() })
		for _, chat := range chats {
			name := chat.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			chatDir := filepath.Join(hashDir, name)
			chatInfo, err := os.Lstat(chatDir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Cursor CLI chat entry could not be inspected")
				continue
			}
			if chatInfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-cursor-artifact", 1, "symlinked Cursor CLI chat entry refused")
				continue
			}
			if !chatInfo.IsDir() {
				continue
			}
			addStore(filepath.Join(chatDir, "store.db"), name, filepath.Join(chatDir, "meta.json"), stores, seen, diag, reportLimit)
		}
	}
}

func discoverACP(root string, stores *[]storeRef, seen map[string]bool, diag *sources.Diagnostics, reportLimit func(string)) {
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI ACP sessions root could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI ACP sessions root refused")
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Cursor CLI ACP sessions directory could not be read")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		dir := filepath.Join(root, name)
		dirInfo, err := os.Lstat(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Cursor CLI ACP session entry could not be inspected")
			continue
		}
		if dirInfo.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-cursor-artifact", 1, "symlinked Cursor CLI ACP session entry refused")
			continue
		}
		if !dirInfo.IsDir() {
			continue
		}
		addStore(filepath.Join(dir, "store.db"), name, filepath.Join(dir, "meta.json"), stores, seen, diag, reportLimit)
	}
}

func addStore(storePath, chatID, sidecar string, stores *[]storeRef, seen map[string]bool, diag *sources.Diagnostics, reportLimit func(string)) {
	info, err := os.Lstat(storePath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI chat store could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI chat store refused")
		return
	}
	if len(*stores) >= maxStores {
		reportLimit("additional Cursor CLI chat stores skipped")
		return
	}
	clean := filepath.Clean(storePath)
	if seen[clean] {
		return
	}
	seen[clean] = true
	*stores = append(*stores, storeRef{
		path: clean, chatID: chatID, sidecar: sidecar, mtimeMS: info.ModTime().UnixMilli(),
	})
}

// Legacy package-level helper kept for compatibility.
func parseStore(store, chatID string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	return parseStoreRef(storeRef{
		path: store, chatID: chatID, sidecar: filepath.Join(filepath.Dir(store), "meta.json"),
		mtimeMS: sources.FileMTimeMS(store),
	}, attr, diag)
}

// ── store parsing ───────────────────────────────────────────────────

type storeMeta struct {
	agentID          string
	latestRootID     string
	hasRootField     bool
	model            string
	createdMS        int64
	updatedMS        int64
	parentAgentID    string
	rootParentID     string
	subagentTypeName string
	hasSubagentInfo  bool
}

type sidecarMeta struct {
	createdMS  int64
	updatedMS  int64
	isSubagent bool
	hasIsSub   bool
	schema     any
}

type storeReader struct {
	db            *sql.DB
	hasBlobID     bool
	diag          *sources.Diagnostics
	cache         map[string][]byte
	missing       map[string]bool
	oversized     map[string]bool
	loaded        int
	seen          map[string]bool
	messagesSeen  int
	limitReported bool
}

func (r *storeReader) reportLimit(msg string) {
	if r.limitReported {
		return
	}
	r.limitReported = true
	r.diag.AddCount("parse-limit-reached", 1, msg)
}

func (r *storeReader) loadBlob(id string) ([]byte, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return nil, false
	}
	if data, ok := r.cache[id]; ok {
		return data, true
	}
	if r.missing[id] || r.oversized[id] {
		return nil, false
	}
	if !r.hasBlobID {
		return nil, false
	}
	if r.loaded >= maxBlobs {
		r.reportLimit("additional Cursor CLI blobs skipped")
		return nil, false
	}
	var data []byte
	var size int64
	err := r.db.QueryRow(
		`SELECT CASE WHEN length(data) <= ? THEN data ELSE NULL END, COALESCE(length(data), 0) FROM blobs WHERE id = ? LIMIT 1`,
		maxBlobBytes, id,
	).Scan(&data, &size)
	if err != nil {
		if err == sql.ErrNoRows {
			r.missing[id] = true
		} else {
			r.diag.AddCount("unreadable-cursor-store", 1, "Cursor CLI blob could not be read")
		}
		return nil, false
	}
	if size > maxBlobBytes {
		r.oversized[id] = true
		r.reportLimit("oversized Cursor CLI blob skipped")
		return nil, false
	}
	r.loaded++
	r.cache[id] = data
	return data, true
}

func parseStoreRef(ref storeRef, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	info, err := os.Lstat(ref.path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI chat store could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI chat store refused")
		return nil
	}
	storeMtimeMS := info.ModTime().UnixMilli()
	sidecar, sidecarMtime := readSidecar(ref.sidecar, diag)
	db, cleanup, err := sqlitesafe.Open(ref.path, sqlitesafe.DefaultOptions())
	if err != nil {
		diag.AddCount("chat-store-open-failed", 1, "cursor chat store unavailable")
		return nil
	}
	defer cleanup()

	metaCols, err := tableColumns(db, "meta")
	if err != nil || len(metaCols) == 0 {
		diag.AddCount("missing-cursor-schema", 1, "cursor chat store has no meta table")
		return nil
	}
	blobCols, err := tableColumns(db, "blobs")
	if err != nil || len(blobCols) == 0 || !blobCols["data"] {
		diag.AddCount("missing-cursor-schema", 1, "cursor chat store has no blobs table")
		return nil
	}
	meta, ok := readStoreMeta(db, diag)
	if !ok {
		return nil
	}
	agentID := firstNonEmpty(meta.agentID, ref.chatID)
	if agentID == "" {
		return nil
	}
	fallbackMS := storeMtimeMS
	if fallbackMS <= 0 {
		fallbackMS = time.Now().UTC().UnixMilli()
	}
	startMS := firstPos(meta.createdMS, sidecar.createdMS, fallbackMS)
	updateBounds := func(t int64) {
		if t <= 0 {
			return
		}
		if startMS == 0 || t < startMS {
			startMS = t
		}
		if fallbackMS < t {
			fallbackMS = t
		}
	}
	if meta.createdMS > 0 {
		updateBounds(meta.createdMS)
	}
	if sidecar.createdMS > 0 {
		updateBounds(sidecar.createdMS)
	}
	isChild := meta.hasSubagentInfo || strings.TrimSpace(meta.parentAgentID) != "" ||
		strings.TrimSpace(meta.rootParentID) != "" || (sidecar.hasIsSub && sidecar.isSubagent)
	subAgentID := ""
	if isChild {
		subAgentID = agentID
	}
	sessionID := sources.SessionID(slug, agentID)
	b := newCursorBuilder(sessionID, agentID, ref.path, diag, !isChild, subAgentID, meta.model, fallbackMS)

	var messages []cursorMessage
	if meta.hasRootField && strings.TrimSpace(meta.latestRootID) != "" {
		if !blobCols["id"] {
			diag.AddCount("missing-cursor-schema", 1, "cursor chat blobs table missing id")
			return nil
		}
		reader := &storeReader{
			db: db, hasBlobID: true, diag: diag, cache: map[string][]byte{},
			missing: map[string]bool{}, oversized: map[string]bool{}, seen: map[string]bool{},
		}
		rootData, ok := reader.loadBlob(meta.latestRootID)
		if !ok {
			if reader.oversized[strings.ToLower(meta.latestRootID)] {
				return nil
			}
			diag.AddCount("missing-cursor-root", 1, "Cursor CLI root blob missing")
			return nil
		}
		messages, ok = reader.resolveRoot(rootData)
		if !ok {
			diag.AddCount("malformed-cursor-root", 1, "Cursor CLI root blob malformed")
			return nil
		}
		b.reader = reader
	} else if meta.hasRootField && strings.TrimSpace(meta.latestRootID) == "" {
		// A store with an explicit empty root has no checkpointed conversation.
		return nil
	} else {
		// Legacy flat store (or store without a root pointer): bounded row scan.
		messages = readLegacyMessages(db, blobCols, diag)
	}
	if len(messages) == 0 {
		return nil
	}
	scanMessages(messages, b)
	// Include prompt timestamps in the session bounds.
	for _, ts := range b.observedMS {
		updateBounds(ts)
	}
	endedMS := fallbackMS
	if sidecar.updatedMS > endedMS {
		endedMS = sidecar.updatedMS
	}
	if sidecarMtime > endedMS {
		endedMS = sidecarMtime
	}
	if storeMtimeMS > endedMS {
		endedMS = storeMtimeMS
	}
	if meta.updatedMS > endedMS {
		endedMS = meta.updatedMS
	}
	if endedMS < startMS {
		endedMS = startMS
	}
	actions := b.finalizeActions()
	prompts := b.promptSecrets()
	turns := b.usageTurns()
	if len(turns) == 0 {
		totalCalls := b.toolCalls
		turn := contract.Turn{
			TurnID:        "session_rollup",
			TS:            msToTS(endedMS),
			ModelProvider: redact.Cap(redact.Text(inferProvider(meta.model)), 200),
			ModelSlug:     redact.Cap(redact.Text(meta.model), 200),
			ToolCallCount: &totalCalls,
		}
		turns = []contract.Turn{turn}
	}
	if !b.sawMessage && len(actions) == 0 && len(prompts) == 0 {
		return nil
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(agentID, 200),
		Attribution:       attr,
		StartedAt:         msToTS(startMS),
		EndedAt:           msToTS(endedMS),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts,
	}
	if isChild {
		parent := firstNonEmpty(meta.parentAgentID, meta.rootParentID)
		if parent != "" && parent != agentID {
			sess.ParentSessionID = sources.SessionID(slug, parent)
		}
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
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

func readStoreMeta(db *sql.DB, diag *sources.Diagnostics) (storeMeta, bool) {
	var out storeMeta
	var raw string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = '0'`).Scan(&raw)
	if err == sql.ErrNoRows {
		return out, true
	}
	if err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "Cursor CLI metadata could not be read")
		return out, false
	}
	trimmed := strings.TrimSpace(raw)
	decoded := make([]byte, 0)
	if data, err := hex.DecodeString(trimmed); err == nil && len(data) > 0 {
		decoded = data
	} else {
		diag.AddCount("malformed-cursor-meta", 1, "Cursor CLI metadata is not valid hex JSON")
		return out, false
	}
	var obj map[string]any
	if err := json.Unmarshal(decoded, &obj); err != nil || obj == nil {
		diag.AddCount("malformed-cursor-meta", 1, "Cursor CLI metadata JSON skipped")
		return out, false
	}
	out.agentID = firstNonEmpty(strField(obj, "agentId"), strField(obj, "agentID"))
	if v, exists := obj["latestRootBlobId"]; exists {
		out.hasRootField = true
		out.latestRootID = strings.TrimSpace(strField(obj, "latestRootBlobId"))
		if out.latestRootID == "" {
			_ = v
		}
	}
	out.model = firstNonEmpty(strField(obj, "lastUsedModel"), strField(obj, "model"))
	if v, exists := obj["createdAt"]; exists {
		out.createdMS = epochMS(v)
	}
	if out.createdMS == 0 {
		out.createdMS = epochMS(obj["createdAtMs"])
	}
	if v, exists := obj["updatedAt"]; exists {
		out.updatedMS = epochMS(v)
	}
	if out.updatedMS == 0 {
		out.updatedMS = epochMS(obj["updatedAtMs"])
	}
	if sub := mapValue(obj["subagentInfo"]); sub != nil {
		out.hasSubagentInfo = true
		out.parentAgentID = firstNonEmpty(strField(sub, "parentAgentId"), strField(sub, "parent_agent_id"))
		out.rootParentID = firstNonEmpty(strField(sub, "rootParentAgentId"), strField(sub, "root_parent_agent_id"))
		out.subagentTypeName = firstNonEmpty(strField(sub, "typeName"), strField(sub, "type_name"))
	}
	return out, true
}

func readSidecar(path string, diag *sources.Diagnostics) (sidecarMeta, int64) {
	var out sidecarMeta
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Cursor CLI chat metadata sidecar could not be inspected")
		}
		return out, 0
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-cursor-artifact", 1, "symlinked or non-regular Cursor CLI metadata sidecar refused")
		return out, 0
	}
	if info.Size() > maxSidecarBytes {
		diag.AddCount("parse-limit-reached", 1, "Cursor CLI metadata sidecar exceeds size limit")
		return out, 0
	}
	data, err := sources.ReadFileBounded(path, maxSidecarBytes)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Cursor CLI chat metadata sidecar unreadable")
		return out, 0
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		diag.AddCount("malformed-cursor-meta-json", 1, "Cursor CLI metadata sidecar JSON skipped")
		return out, info.ModTime().UnixMilli()
	}
	out.createdMS = epochMS(obj["createdAtMs"])
	if out.createdMS == 0 {
		out.createdMS = epochMS(obj["createdAt"])
	}
	out.updatedMS = epochMS(obj["updatedAtMs"])
	if out.updatedMS == 0 {
		out.updatedMS = epochMS(obj["updatedAt"])
	}
	if v, ok := boolValue(obj, "isSubagent"); ok {
		out.hasIsSub = true
		out.isSubagent = v
	}
	out.schema = obj["schemaVersion"]
	return out, info.ModTime().UnixMilli()
}

// ── blob graph resolution ───────────────────────────────────────────

type cursorMessage struct {
	role      string
	id        string
	content   any
	raw       map[string]any
	summary   bool
	context   bool
	protoUser bool
	protoSim  bool
	modelName string
	parts     []cursorPart
}

type cursorPart struct {
	typ                 string
	text                string
	data                string
	toolCallID          string
	toolName            string
	args                any
	result              any
	experimentalContent any
	modelName           string
	highLevel           map[string]any
	raw                 map[string]any
}

func (r *storeReader) resolveRoot(rootData []byte) ([]cursorMessage, bool) {
	if len(bytes.TrimSpace(rootData)) == 0 {
		return nil, true // valid empty protobuf checkpoint
	}
	if msg, ok := decodeCursorMessage(r.rootDataMap(rootData)); ok {
		return []cursorMessage{msg}, true
	}
	fields, ok := parseProtoFields(rootData)
	if !ok {
		return nil, false
	}
	var directRefs []string
	var turnRefs []string
	var archiveRefs []string
	var allRefs []string
	for _, f := range fields {
		if f.wire != 2 || len(f.bytes) != 32 {
			continue
		}
		id := hex.EncodeToString(f.bytes)
		switch f.num {
		case 1:
			directRefs = append(directRefs, id)
		case 8:
			turnRefs = append(turnRefs, id)
		case 11, 13:
			archiveRefs = append(archiveRefs, id)
		}
		if f.num == 1 || f.num == 8 {
			allRefs = append(allRefs, id)
		}
	}
	var archived []cursorMessage
	for _, archiveID := range archiveRefs {
		adata, ok := r.loadBlob(archiveID)
		if !ok {
			if !r.oversized[strings.ToLower(strings.TrimSpace(archiveID))] {
				r.diag.AddCount("missing-cursor-blob", 1, "Cursor CLI referenced blob missing")
			}
			continue
		}
		afields, ok := parseProtoFields(adata)
		if !ok {
			continue
		}
		var summarized []string
		for _, af := range afields {
			if af.num == 1 && af.wire == 2 && len(af.bytes) == 32 {
				summarized = append(summarized, hex.EncodeToString(af.bytes))
			}
		}
		if len(summarized) > 0 {
			archived = append(archived, r.resolveRefs(summarized, 0)...)
		}
	}
	if len(directRefs) > 0 {
		current := r.resolveRefs(directRefs, 0)
		combined := append(archived, current...)
		if len(combined) > 0 {
			return combined, true
		}
	}
	if len(archived) > 0 {
		return archived, true
	}
	if len(turnRefs) > 0 {
		if msgs := r.resolveOldTurns(turnRefs); len(msgs) > 0 {
			return msgs, true
		}
	}
	for _, f := range fields {
		if f.wire != 2 || len(f.bytes) == 0 {
			continue
		}
		if len(f.bytes) == 32 {
			id := hex.EncodeToString(f.bytes)
			if r.hasBlob(id) && !containsString(allRefs, id) {
				allRefs = append(allRefs, id)
			}
		}
	}
	if len(allRefs) > 0 {
		if msgs := r.resolveRefs(allRefs, 0); len(msgs) > 0 {
			return msgs, true
		}
	}
	// Root with no referenced messages is a valid empty checkpoint.
	return nil, true
}

func (r *storeReader) rootDataMap(data []byte) map[string]any {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) != nil {
		return nil
	}
	return obj
}

func (r *storeReader) hasBlob(id string) bool {
	if r.hasBlobID == false {
		return false
	}
	var exists int
	if err := r.db.QueryRow(`SELECT 1 FROM blobs WHERE id = ? LIMIT 1`, strings.ToLower(strings.TrimSpace(id))).Scan(&exists); err != nil {
		return false
	}
	return exists == 1
}

func (r *storeReader) resolveRefs(ids []string, depth int) []cursorMessage {
	if depth > maxProtoDepth {
		return nil
	}
	var out []cursorMessage
	for _, id := range ids {
		if r.messagesSeen >= maxMessages {
			r.reportLimit("additional Cursor CLI messages skipped")
			break
		}
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || r.seen[id] {
			continue
		}
		r.seen[id] = true
		data, ok := r.loadBlob(id)
		if !ok {
			if !r.oversized[id] {
				r.diag.AddCount("missing-cursor-blob", 1, "Cursor CLI referenced blob missing")
			}
			continue
		}
		if msg, ok := decodeCursorMessage(r.rootDataMap(data)); ok {
			r.messagesSeen++
			out = append(out, msg)
			continue
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && trimmed[0] == '{' && r.rootDataMap(data) == nil {
			r.diag.AddCount("malformed-cursor-blob", 1, "Cursor CLI JSON blob skipped")
			continue
		}
		fields, ok := parseProtoFields(data)
		if !ok {
			continue
		}
		var childIDs []string
		for _, f := range fields {
			if f.wire != 2 {
				continue
			}
			if len(f.bytes) == 32 {
				childIDs = append(childIDs, hex.EncodeToString(f.bytes))
			} else if len(f.bytes) > 0 && looksProto(f.bytes) {
				msgs := r.resolveNestedProto(f.bytes, depth+1)
				for _, m := range msgs {
					if r.messagesSeen >= maxMessages {
						break
					}
					r.messagesSeen++
					out = append(out, m)
				}
			}
		}
		if len(childIDs) > 0 {
			out = append(out, r.resolveRefs(childIDs, depth+1)...)
		}
	}
	return out
}

func (r *storeReader) resolveNestedProto(data []byte, depth int) []cursorMessage {
	if depth > maxProtoDepth {
		return nil
	}
	fields, ok := parseProtoFields(data)
	if !ok {
		return nil
	}
	var ids []string
	for _, f := range fields {
		if f.wire != 2 || len(f.bytes) != 32 {
			continue
		}
		ids = append(ids, hex.EncodeToString(f.bytes))
	}
	if len(ids) == 0 {
		return nil
	}
	return r.resolveRefs(ids, depth+1)
}

func (r *storeReader) resolveOldTurns(turnIDs []string) []cursorMessage {
	if len(turnIDs) == 0 {
		return nil
	}
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	var out []cursorMessage
	for _, turnID := range turnIDs {
		if r.messagesSeen >= maxMessages {
			r.reportLimit("additional Cursor CLI messages skipped")
			break
		}
		turnID = strings.ToLower(strings.TrimSpace(turnID))
		if turnID == "" || r.seen["turn:"+turnID] {
			continue
		}
		r.seen["turn:"+turnID] = true
		data, ok := r.loadBlob(turnID)
		if !ok {
			continue
		}
		fields, ok := parseProtoFields(data)
		if !ok {
			continue
		}
		var nested [][]byte
		for _, f := range fields {
			// Field 1 is agent_conversation_turn; field 2 is direct shell-mode
			// turns, which are never agent prompts.
			if f.num == 1 && f.wire == 2 && len(f.bytes) > 0 {
				nested = append(nested, f.bytes)
			}
		}
		for _, blob := range nested {
			nfields, ok := parseProtoFields(blob)
			if !ok {
				continue
			}
			var userID string
			var stepIDs []string
			for _, f := range nfields {
				if f.wire != 2 || len(f.bytes) != 32 {
					continue
				}
				switch f.num {
				case 1:
					if userID == "" {
						userID = hex.EncodeToString(f.bytes)
					}
				case 2:
					stepIDs = append(stepIDs, hex.EncodeToString(f.bytes))
				}
			}
			if userID != "" && !r.seen["msg:"+userID] {
				r.seen["msg:"+userID] = true
				if m, ok := r.decodeProtoUser(userID); ok {
					r.messagesSeen++
					out = append(out, m)
				}
			}
			for _, sid := range stepIDs {
				if r.messagesSeen >= maxMessages {
					r.reportLimit("additional Cursor CLI messages skipped")
					break
				}
				if r.seen["msg:"+sid] {
					continue
				}
				r.seen["msg:"+sid] = true
				if m, ok := r.decodeProtoStep(sid); ok {
					r.messagesSeen++
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func (r *storeReader) decodeProtoUser(id string) (cursorMessage, bool) {
	data, ok := r.loadBlob(id)
	if !ok {
		return cursorMessage{}, false
	}
	fields, ok := parseProtoFields(data)
	if !ok {
		return cursorMessage{}, false
	}
	var text string
	simulated := false
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.wire == 2 && utf8.Valid(f.bytes) {
				text = string(f.bytes)
			}
		case 5:
			if f.wire == 0 && f.varint != 0 {
				simulated = true
			}
		}
	}
	if strings.TrimSpace(text) == "" {
		return cursorMessage{}, false
	}
	return cursorMessage{role: "user", content: text, protoUser: true, protoSim: simulated}, true
}

func (r *storeReader) decodeProtoStep(id string) (cursorMessage, bool) {
	data, ok := r.loadBlob(id)
	if !ok {
		return cursorMessage{}, false
	}
	fields, ok := parseProtoFields(data)
	if !ok {
		return cursorMessage{}, false
	}
	for _, f := range fields {
		if f.num != 1 || f.wire != 2 {
			continue
		}
		inner, ok := parseProtoFields(f.bytes)
		if !ok {
			continue
		}
		var text string
		for _, g := range inner {
			if g.num == 1 && g.wire == 2 && utf8.Valid(g.bytes) {
				text = string(g.bytes)
				break
			}
		}
		if strings.TrimSpace(text) != "" {
			return cursorMessage{role: "assistant", content: text}, true
		}
	}
	return cursorMessage{}, false
}

func decodeCursorMessage(obj map[string]any) (cursorMessage, bool) {
	if obj == nil {
		return cursorMessage{}, false
	}
	role := strings.ToLower(strings.TrimSpace(strField(obj, "role")))
	if role == "" {
		return cursorMessage{}, false
	}
	msg := cursorMessage{
		role: role, id: strField(obj, "id"), content: obj["content"], raw: obj,
	}
	if providerOptions := mapValue(obj["providerOptions"]); providerOptions != nil {
		if cursorOpts := mapValue(providerOptions["cursor"]); cursorOpts != nil {
			if boolTruthy(cursorOpts["isSummary"]) {
				msg.summary = true
			}
			if _, exists := cursorOpts["requestContextCompleteness"]; exists {
				msg.context = true
			}
			msg.modelName = firstNonEmpty(strField(cursorOpts, "modelName"), strField(cursorOpts, "model_name"))
		}
	}
	msg.parts = extractCursorParts(msg.content)
	return msg, true
}

func extractCursorParts(content any) []cursorPart {
	switch v := content.(type) {
	case []any:
		out := make([]cursorPart, 0, len(v))
		for _, raw := range v {
			if m, ok := raw.(map[string]any); ok {
				out = append(out, parseCursorPart(m))
			}
		}
		return out
	case map[string]any:
		return []cursorPart{parseCursorPart(v)}
	case string:
		return []cursorPart{{typ: "text", text: v}}
	}
	return nil
}

func parseCursorPart(m map[string]any) cursorPart {
	exp := m["experimental_content"]
	if exp == nil {
		exp = m["experimentalContent"]
	}
	args := m["args"]
	if args == nil {
		args = m["input"]
	}
	result := m["result"]
	if result == nil {
		result = m["output"]
	}
	p := cursorPart{
		typ:  strings.ToLower(strings.TrimSpace(strField(m, "type"))),
		text: strField(m, "text"), data: strField(m, "data"),
		toolCallID: firstNonEmpty(strField(m, "toolCallId"), strField(m, "tool_call_id")),
		toolName:   firstNonEmpty(strField(m, "toolName"), strField(m, "tool_name"), strField(m, "name")),
		args:       args, result: result, experimentalContent: exp,
		raw: m,
	}
	if provider := mapValue(m["providerOptions"]); provider != nil {
		if cursorOpts := mapValue(provider["cursor"]); cursorOpts != nil {
			p.modelName = firstNonEmpty(strField(cursorOpts, "modelName"), strField(cursorOpts, "model_name"))
			p.highLevel = mapValue(cursorOpts["highLevelToolCallResult"])
			if p.highLevel == nil {
				p.highLevel = mapValue(cursorOpts["high_level_tool_call_result"])
			}
		}
	}
	return p
}

func readLegacyMessages(db *sql.DB, blobCols map[string]bool, diag *sources.Diagnostics) []cursorMessage {
	query := `SELECT CASE WHEN length(data) <= ? THEN data ELSE NULL END FROM blobs ORDER BY rowid LIMIT ?`
	rows, err := db.Query(query, maxLegacyScanBytes, maxMessages+1)
	if err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "cursor chat blobs could not be queried")
		return nil
	}
	defer rows.Close()
	var out []cursorMessage
	for rows.Next() {
		if len(out) >= maxMessages {
			diag.AddCount("parse-limit-reached", 1, "additional Cursor CLI messages skipped")
			break
		}
		var data []byte
		if err := rows.Scan(&data); err != nil {
			diag.AddCount("unreadable-cursor-store", 1, "cursor chat blob row could not be scanned")
			continue
		}
		if len(data) == 0 {
			diag.AddCount("parse-limit-reached", 1, "oversized Cursor CLI blob skipped")
			continue
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue // protobuf/raw-file blob in a legacy store
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
			diag.AddCount("malformed-cursor-blob", 1, "Cursor CLI JSON blob skipped")
			continue
		}
		if msg, ok := decodeCursorMessage(obj); ok {
			out = append(out, msg)
		}
	}
	if err := rows.Err(); err != nil {
		diag.AddCount("unreadable-cursor-store", 1, "cursor chat blob scan ended early")
	}
	return out
}

// ── message/action/turn builder ─────────────────────────────────────

type cursorCall struct {
	id       string
	rawName  string
	kind     string
	class    string
	turnID   string
	callTSMS int64
}

type cursorBuilder struct {
	sessionID         string
	externalID        string
	sourcePath        string
	diag              *sources.Diagnostics
	root              bool
	subAgentID        string
	fallbackModel     string
	fallbackMS        int64
	reader            *storeReader
	scanner           *sources.PromptScanner
	actions           []contract.ActionEvent
	calls             map[string]*cursorCall
	seenCalls         map[string]bool
	seenResults       map[string]bool
	seenTurnIDs       map[string]bool
	observedMS        []int64
	turns             []contract.Turn
	toolCalls         int
	sawMessage        bool
	assistantIndex    int
	currentPromptMS   int64
	actionLimitReport bool
	turnLimitReported bool
}

func newCursorBuilder(sessionID, externalID, sourcePath string, diag *sources.Diagnostics, root bool, subAgentID, model string, fallbackMS int64) *cursorBuilder {
	return &cursorBuilder{
		sessionID: sessionID, externalID: externalID, sourcePath: sourcePath, diag: diag,
		root: root, subAgentID: subAgentID, fallbackModel: model, fallbackMS: fallbackMS,
		scanner: sources.NewPromptScanner(),
		calls:   map[string]*cursorCall{}, seenCalls: map[string]bool{}, seenResults: map[string]bool{},
		seenTurnIDs: map[string]bool{},
	}
}

func (b *cursorBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *cursorBuilder) uniqueTurnID(base string) string {
	base = redact.Cap(redact.Text(strings.TrimSpace(base)), 200)
	if base == "" {
		base = "assistant:" + strconv.Itoa(b.assistantIndex)
	}
	id := base
	for n := 2; b.seenTurnIDs[id]; n++ {
		suffix := ":" + strconv.Itoa(n)
		trimmed := base
		if max := 200 - len(suffix); len(trimmed) > max {
			trimmed = trimmed[:max]
		}
		id = trimmed + suffix
	}
	b.seenTurnIDs[id] = true
	return id
}

func (b *cursorBuilder) currentTS() int64 {
	if b.currentPromptMS > 0 {
		return b.currentPromptMS
	}
	if b.fallbackMS > 0 {
		return b.fallbackMS
	}
	return time.Now().UTC().UnixMilli()
}

func scanMessages(messages []cursorMessage, b *cursorBuilder) {
	for _, msg := range messages {
		switch msg.role {
		case "user":
			texts := cursorMessageTexts(msg)
			prompt := humanPromptText(texts, msg)
			if prompt == "" {
				continue
			}
			b.sawMessage = true
			for _, text := range texts {
				if ts := parsePromptTimestamp(text); ts > 0 {
					b.currentPromptMS = ts
					b.observedMS = append(b.observedMS, ts)
				}
			}
			if b.root {
				b.scanner.ScanText(prompt)
			}
		case "assistant":
			assistantIndex := b.assistantIndex
			b.assistantIndex++
			baseTurnID := strings.TrimSpace(msg.id)
			if baseTurnID == "" {
				baseTurnID = "assistant:" + strconv.Itoa(assistantIndex)
			}
			turnID := b.uniqueTurnID(baseTurnID)
			turnTS := b.currentTS()
			toolCount := 0
			modelName := b.fallbackModel
			if msg.modelName != "" {
				modelName = msg.modelName
			}
			for _, part := range msg.parts {
				if part.modelName != "" {
					modelName = part.modelName
				}
				if part.typ == "tool-call" {
					if strings.TrimSpace(part.toolName) == "" {
						continue
					}
					callID := firstNonEmpty(part.toolCallID, "cursor:call:"+b.externalID+":"+strconv.Itoa(assistantIndex)+":"+strconv.Itoa(toolCount))
					if b.handleToolCall(part, callID, turnTS, turnID) {
						toolCount++
					}
				}
			}
			if len(msg.parts) == 0 && strings.TrimSpace(stringFromAny(msg.content)) == "" && toolCount == 0 {
				continue
			}
			if len(b.turns) >= maxTurns {
				if !b.turnLimitReported {
					b.turnLimitReported = true
					b.diag.AddCount("parse-limit-reached", 1, "additional Cursor CLI turns skipped")
				}
				if toolCount > 0 {
					b.sawMessage = true
				}
				continue
			}
			tc := toolCount
			b.turns = append(b.turns, contract.Turn{
				TurnID:        turnID,
				TS:            msToTS(turnTS),
				ModelProvider: redact.Cap(redact.Text(inferProvider(modelName)), 200),
				ModelSlug:     redact.Cap(redact.Text(modelName), 200),
				ToolCallCount: &tc,
			})
			b.sawMessage = true
		case "tool":
			if b.handleToolResult(msg) {
				b.sawMessage = true
			}
		case "system":
			// Never prompt-scanned or emitted.
		}
	}
}

func cursorMessageTexts(msg cursorMessage) []string {
	var out []string
	if s, ok := msg.content.(string); ok {
		return []string{s}
	}
	for _, part := range msg.parts {
		if part.typ != "text" || strings.TrimSpace(part.text) == "" {
			continue
		}
		out = append(out, part.text)
	}
	return out
}

func humanPromptText(texts []string, msg cursorMessage) string {
	if len(texts) == 0 || msg.summary || msg.context || msg.protoSim {
		return ""
	}
	joined := strings.Join(texts, "\n")
	if strings.Contains(joined, "<user_query>") {
		var chunks []string
		rest := joined
		for {
			start := strings.Index(rest, "<user_query>")
			if start < 0 {
				break
			}
			start += len("<user_query>")
			end := strings.Index(rest[start:], "</user_query>")
			if end < 0 {
				chunk := strings.TrimSpace(rest[start:])
				if chunk != "" {
					chunks = append(chunks, chunk)
				}
				break
			}
			chunk := strings.TrimSpace(rest[start : start+end])
			if chunk != "" {
				chunks = append(chunks, chunk)
			}
			rest = rest[start+end+len("</user_query>"):]
		}
		return strings.Join(chunks, "\n")
	}
	cleaned := timestampRe.ReplaceAllString(joined, "")
	cleaned = stripContextBlocks(cleaned)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return ""
	}
	return cleaned
}

// stripContextBlocks removes Cursor-injected <tag>...</tag> context wrappers
// (user_info, rules, git_status, attached_files, ...) from plain user
// messages so only human-typed text remains eligible for prompt scanning.
func stripContextBlocks(text string) string {
	for steps := 0; steps < 64 && text != ""; steps++ {
		lower := strings.ToLower(text)
		bestIdx := -1
		bestName := ""
		for _, name := range contextTags {
			needle := "<" + name
			search := 0
			for {
				rel := strings.Index(lower[search:], needle)
				if rel < 0 {
					break
				}
				idx := search + rel
				after := idx + len(needle)
				if after < len(lower) {
					c := lower[after]
					if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
						if bestIdx < 0 || idx < bestIdx {
							bestIdx = idx
							bestName = name
						}
						break
					}
				}
				search = idx + 1
			}
		}
		if bestIdx < 0 {
			break
		}
		lower = strings.ToLower(text)
		after := bestIdx + 1 + len(bestName)
		gt := strings.Index(lower[after:], ">")
		if gt < 0 {
			text = text[:bestIdx]
			break
		}
		bodyStart := after + gt + 1
		end := len(text)
		closeNeedle := "</" + bestName
		if closeRel := strings.Index(lower[bodyStart:], closeNeedle); closeRel >= 0 {
			closeAbs := bodyStart + closeRel + len(closeNeedle)
			if gt2 := strings.Index(lower[closeAbs:], ">"); gt2 >= 0 {
				end = closeAbs + gt2 + 1
			}
		}
		text = text[:bestIdx] + " " + text[end:]
	}
	return strings.TrimSpace(text)
}

func parsePromptTimestamp(text string) int64 {
	m := timestampRe.FindStringSubmatch(text)
	if len(m) != 2 {
		return 0
	}
	return parseCursorTimestampText(m[1])
}

func parseCursorTimestampText(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	m := stampTextRe.FindStringSubmatch(s)
	if len(m) != 9 {
		return 0
	}
	month, ok := cursorMonth(m[1])
	if !ok {
		return 0
	}
	day, _ := strconv.Atoi(m[2])
	year, _ := strconv.Atoi(m[3])
	hour, _ := strconv.Atoi(m[4])
	minute, _ := strconv.Atoi(m[5])
	if day < 1 || day > 31 || hour < 1 || hour > 12 || minute < 0 || minute > 59 {
		return 0
	}
	if strings.EqualFold(m[6], "AM") {
		if hour == 12 {
			hour = 0
		}
	} else if hour != 12 {
		hour += 12
	}
	offsetMin := 0
	if m[7] != "" {
		sign := 1
		hPart := m[7]
		if strings.HasPrefix(hPart, "-") {
			sign = -1
			hPart = hPart[1:]
		} else if strings.HasPrefix(hPart, "+") {
			hPart = hPart[1:]
		}
		oh, _ := strconv.Atoi(hPart)
		om := 0
		if m[8] != "" {
			om, _ = strconv.Atoi(m[8])
		}
		if oh > 23 || om > 59 {
			return 0
		}
		offsetMin = sign * (oh*60 + om)
	}
	loc := time.FixedZone("", offsetMin*60)
	tm := time.Date(year, month, day, hour, minute, 0, 0, loc)
	return tm.UTC().UnixMilli()
}

func cursorMonth(name string) (time.Month, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if len(key) < 3 {
		return 0, false
	}
	for i, full := range []string{"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"} {
		if key == full || strings.HasPrefix(full, key) {
			return time.Month(i + 1), true
		}
	}
	return 0, false
}

func (b *cursorBuilder) handleToolCall(part cursorPart, callID string, tsMS int64, turnID string) bool {
	if strings.TrimSpace(part.toolName) == "" {
		return false
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return false
	}
	if len(b.actions) >= maxActions {
		if !b.actionLimitReport {
			b.actionLimitReport = true
			b.diag.AddCount("parse-limit-reached", 1, "additional Cursor CLI actions skipped")
		}
		return false
	}
	normName := normalizeCursorToolName(part.toolName)
	rawInput := cursorToolInput(part.toolName, part.args)
	kindName, class, safeInput, signals := sources.Classify(normName, rawInput)
	safeCallID := redact.Cap(redact.Text(callID), 200)
	callAction := contract.ActionEvent{
		EventID:     "pending",
		SessionID:   b.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		TS:          msToTS(tsMS),
		ToolName:    redact.Cap(redact.Text(part.toolName), 200),
		Kind:        kindName,
		ToolClass:   class,
		Input:       safeInput,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kindName),
		ToolCallID:  safeCallID,
		SubAgentID:  redact.Cap(b.subAgentID, 200),
		SourceType:  "artifact",
		Confidence:  "high",
		SourceRef:   b.sourceRef(),
	}
	if kindName == "fetch" {
		callAction.TargetHost = sources.TargetHost(safeInput)
	}
	if kindName == "read" || kindName == "edit" || kindName == "write" {
		callAction.TargetPath = sources.TargetPath(safeInput)
	}
	b.actions = append(b.actions, callAction)
	b.seenCalls[key] = true
	b.calls[key] = &cursorCall{id: callID, rawName: part.toolName, kind: kindName, class: class, turnID: turnID, callTSMS: tsMS}
	b.toolCalls++
	return true
}

func (b *cursorBuilder) handleToolResult(msg cursorMessage) bool {
	type resultRef struct {
		callID   string
		toolName string
		part     cursorPart
	}
	var refs []resultRef
	for _, part := range msg.parts {
		if part.typ != "tool-result" {
			continue
		}
		callID := firstNonEmpty(part.toolCallID, msg.id)
		if callID == "" {
			continue
		}
		refs = append(refs, resultRef{callID: callID, toolName: part.toolName, part: part})
	}
	if len(refs) == 0 {
		return false
	}
	highLevel := mapValue(mapValue(mapValue(mapValue(msg.raw)["providerOptions"])["cursor"])["highLevelToolCallResult"])
	if highLevel == nil {
		highLevel = mapValue(mapValue(mapValue(mapValue(msg.raw)["providerOptions"])["cursor"])["high_level_tool_call_result"])
	}
	emitted := false
	for _, ref := range refs {
		key := strings.ToLower(ref.callID)
		if b.seenResults[key] {
			continue
		}
		call := b.calls[key]
		if call == nil {
			continue
		}
		if len(b.actions) >= maxActions {
			if !b.actionLimitReport {
				b.actionLimitReport = true
				b.diag.AddCount("parse-limit-reached", 1, "additional Cursor CLI actions skipped")
			}
			return emitted
		}
		hl := ref.part.highLevel
		if hl == nil {
			hl = highLevel
		}
		outcome := inspectCursorToolResult(ref.part, hl)
		resultTS := b.currentTS()
		exitCode := computeCursorExit(call.kind, outcome)
		var duration *int64
		if outcome.explicitDuration != nil && *outcome.explicitDuration >= 0 && *outcome.explicitDuration <= maxDurationMS {
			v := *outcome.explicitDuration
			duration = &v
		}
		resultType := "tool.result"
		if call.kind == "bash" {
			resultType = "command.result"
		}
		res := contract.ActionEvent{
			EventID:    "pending",
			SessionID:  b.sessionID,
			TurnID:     redact.Cap(redact.Text(call.turnID), 200),
			TS:         msToTS(resultTS),
			ToolName:   redact.Cap(redact.Text(call.rawName), 200),
			Kind:       call.kind,
			ToolClass:  call.class,
			EventType:  resultType,
			ToolCallID: redact.Cap(redact.Text(call.id), 200),
			SubAgentID: redact.Cap(b.subAgentID, 200),
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  b.sourceRef(),
		}
		if exitCode != nil {
			v := *exitCode
			res.ExitCode = &v
		}
		if duration != nil {
			v := *duration
			res.DurationMS = &v
		}
		b.actions = append(b.actions, res)
		b.seenResults[key] = true
		emitted = true
	}
	return emitted
}

func (b *cursorBuilder) finalizeActions() []contract.ActionEvent {
	if len(b.actions) > maxActions {
		b.actions = b.actions[:maxActions]
	}
	actions := make([]contract.ActionEvent, 0, len(b.actions))
	for i, a := range b.actions {
		a.SessionID = b.sessionID
		a.Seq = i
		a.EventID = sources.EventID(b.sessionID, "messages", i)
		if strings.TrimSpace(a.TS) == "" {
			a.TS = msToTS(b.currentTS())
		}
		actions = append(actions, a)
	}
	return actions
}

func (b *cursorBuilder) usageTurns() []contract.Turn {
	if len(b.turns) == 0 {
		return nil
	}
	out := make([]contract.Turn, len(b.turns))
	copy(out, b.turns)
	return out
}

func (b *cursorBuilder) promptSecrets() []contract.PromptSecretHit {
	if !b.root {
		return nil
	}
	return b.scanner.Hits()
}

// ── tool normalization and safe inputs ──────────────────────────────

func normalizeCursorToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools") ||
		strings.HasPrefix(lower, "listmcp") || strings.HasPrefix(lower, "readmcp") {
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
	case "shell", "bash", "terminal", "run_terminal_cmd", "exec":
		return "bash"
	case "read", "view", "read_file", "read_file_v2":
		return "read"
	case "write", "write_file", "create":
		return "write"
	case "strreplace", "str_replace", "edit", "edit_file", "editnotebook", "edit_notebook", "delete", "apply_patch", "applypatch", "patch":
		if lower == "apply_patch" || lower == "applypatch" || lower == "patch" {
			return "apply_patch"
		}
		return "edit"
	case "grep", "semanticsearch", "semantic_search", "search":
		return "grep"
	case "glob", "ls", "list_dir", "list_files":
		return "glob"
	case "readlints", "read_lints":
		return "read"
	case "webfetch", "web_fetch", "fetch":
		return "FetchURL"
	case "websearch", "web_search", "x_search", "xsearch":
		return "web_fetch"
	case "task", "agent", "subagent", "createagent", "send_to_agent", "sendtoagent":
		return "subagent_actor"
	}
	return trimmed
}

var cursorSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "search_term", "searchTerm", "pattern", "regex", "include",
	"glob", "glob_pattern", "globPattern", "filePattern", "description", "name",
	"title", "id", "target", "agent_type", "agentType", "subagent_type",
	"subagentType", "server", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "skill", "mode", "operation", "offset", "limit",
	"task_id", "taskId", "session_id", "shell_id", "artifact_id",
}

var cursorMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "regex", "glob", "description", "name",
	"id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "question",
}

func cursorToolInput(toolName string, rawArgs any) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	args, rawString := cursorArgsMap(rawArgs)
	if lower == "apply_patch" || lower == "applypatch" || lower == "patch" || strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := scalarString(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchText", "input", "diff"} {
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
		if lower == "shell" || lower == "bash" || lower == "terminal" {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "shell", "bash", "terminal", "run_terminal_cmd", "exec":
		if val, ok := args["command"]; ok {
			if s := commandValue(val); s != "" {
				return s
			}
		}
		return get("cmd", "script", "commandLine")
	case "read", "read_file", "read_file_v2", "write", "write_file", "create", "strreplace", "str_replace",
		"edit", "edit_file", "editnotebook", "edit_notebook", "delete", "readlints", "read_lints":
		return get("path", "file_path", "filePath", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath")
	case "grep", "semanticsearch", "semantic_search", "search":
		return get("pattern", "query", "regex", "path", "directory", "target_directory", "targetDirectory")
	case "glob", "ls", "list_dir", "list_files":
		return get("glob_pattern", "globPattern", "pattern", "glob", "path", "directory", "target_directory", "targetDirectory")
	case "webfetch", "web_fetch", "fetch":
		return get("url", "uri", "query")
	case "websearch", "web_search", "x_search", "xsearch":
		return get("search_term", "searchTerm", "query", "queries", "url", "uri")
	case "task", "agent", "subagent", "createagent", "send_to_agent", "sendtoagent":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	case "askquestion", "ask_question":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(strField(q, "question"), strField(q, "title")); s != "" {
						return s
					}
				}
			}
		}
		return get("question", "title")
	}
	if strings.HasPrefix(lower, "mcp") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(lower, "listmcp") || strings.HasPrefix(lower, "readmcp") {
		for _, key := range cursorMCPSafeKeys {
			if s := scalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "input"} {
			if nested, _ := cursorArgsMap(args[container]); nested != nil {
				for _, key := range cursorMCPSafeKeys {
					if s := scalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range cursorSafeInputKeys {
		if s := scalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func cursorArgsMap(v any) (map[string]any, string) {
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

func commandValue(v any) string {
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
				if s := firstNonEmpty(scalarString(item["value"]), scalarString(item["text"])); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.TrimSpace(strings.Join(parts, " "))
	}
	return scalarString(v)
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

// ── tool result outcome parsing ─────────────────────────────────────

type cursorOutcome struct {
	hasError         bool
	denied           bool
	cancelled        bool
	timedOut         bool
	background       bool
	explicitExit     *int
	explicitDuration *int64
	text             string
}

func inspectCursorToolResult(part cursorPart, highLevel map[string]any) cursorOutcome {
	var out cursorOutcome
	if highLevel != nil {
		hl := highLevel
		inspectCursorOutput(hl, &out, 0)
		if rawErrs, ok := hl["rawErrorMessages"].([]any); ok {
			collectOutputTextValue(rawErrs, &out.text, 0)
		} else if s, ok := hl["rawErrorMessages"].(string); ok {
			collectOutputText(s, &out.text, 0)
		}
	}
	if part.result != nil {
		switch rv := part.result.(type) {
		case string:
			collectOutputText(rv, &out.text, 0)
		case map[string]any:
			inspectCursorOutput(rv, &out, 0)
		default:
			collectOutputTextValue(rv, &out.text, 0)
		}
	}
	if part.experimentalContent != nil {
		collectOutputTextValue(part.experimentalContent, &out.text, 0)
	}
	if len(out.text) > 0 {
		lower := strings.ToLower(out.text)
		for _, marker := range []string{
			"the user has declined", "user declined", "declined by user", "declined by the user",
			"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
			"permission denied", "denied by user", "denied by the user", "user denied",
			"request was rejected",
		} {
			if strings.Contains(lower, marker) {
				out.denied = true
				break
			}
		}
	}
	return out
}

func flagEnabled(raw any) bool {
	switch x := raw.(type) {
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
		return x != 0 && !math.IsNaN(x)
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

func durationMSValue(v any) (int64, bool) {
	if n, ok := signedInt(v); ok && n >= 0 && n <= maxDurationMS {
		return n, true
	}
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "ms"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "ms"))
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ns") && !strings.HasSuffix(s, "us"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "s"))
		mult = 1000
	default:
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	ms := int64(math.Round(f * float64(mult)))
	if ms < 0 || ms > maxDurationMS {
		return 0, false
	}
	return ms, true
}

func inspectCursorOutput(v any, out *cursorOutcome, depth int) {
	if v == nil || depth > 8 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			raw := t[key]
			lower := strings.ToLower(key)
			switch lower {
			case "exitcode", "exit_code", "exitstatus", "exit_status", "returncode":
				if n, ok := signedInt(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					cv := int(n)
					out.explicitExit = &cv
				}
			case "durationms", "duration_ms", "elapsedms", "elapsed_ms", "duration":
				if n, ok := durationMSValue(raw); ok {
					dv := n
					out.explicitDuration = &dv
				}
			case "timedout", "timed_out":
				if flagEnabled(raw) {
					out.timedOut = true
				}
			case "timeout":
				if mapValue(raw) != nil || flagEnabled(raw) {
					out.timedOut = true
				}
			case "isbackground", "is_background", "background", "backgrounded":
				if flagEnabled(raw) {
					out.background = true
				}
			case "cancelled", "canceled", "aborted":
				if flagEnabled(raw) {
					out.cancelled = true
				}
			case "rejected", "permissiondenied", "permission_denied", "denied":
				if flagEnabled(raw) || mapValue(raw) != nil {
					out.denied = true
				}
			case "error", "failure", "spawnerror", "spawn_error", "iserror", "is_error":
				if flagEnabled(raw) || mapValue(raw) != nil {
					out.hasError = true
				}
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					collectOutputText(s, &out.text, 0)
				}
			case "success":
				if b, ok := raw.(bool); ok && !b {
					out.hasError = true
				}
			case "stdout", "stderr", "message", "output", "result":
				collectOutputTextValue(raw, &out.text, 0)
			}
			inspectCursorOutput(raw, out, depth+1)
		}
	case []any:
		for _, item := range t {
			inspectCursorOutput(item, out, depth+1)
		}
	case string:
		// Text already collected for result/experimental content; raw errors
		// wrapper strings are collected by callers.
	}
}

func computeCursorExit(kind string, out cursorOutcome) *int {
	if out.explicitExit != nil {
		v := *out.explicitExit
		return &v
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.background || out.cancelled {
		return nil
	}
	if code, ok := lastExitCode(out.text); ok {
		v := code
		return &v
	}
	if noExitAcknowledgement(strings.ToLower(out.text)) {
		return nil
	}
	if out.hasError {
		v := 1
		return &v
	}
	if kind == "bash" {
		v := 0
		return &v
	}
	return nil
}

func collectOutputText(text string, dst *string, depth int) {
	if text == "" || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	if len(*dst) > 0 {
		*dst += "\n"
	}
	remaining := maxResultText - len(*dst)
	if len(text) > remaining {
		text = text[:remaining]
	}
	*dst += text
}

func collectOutputTextValue(v any, dst *string, depth int) {
	if v == nil || depth > 8 || len(*dst) >= maxResultText {
		return
	}
	switch t := v.(type) {
	case string:
		collectOutputText(t, dst, depth+1)
	case json.Number:
		collectOutputText(t.String(), dst, depth+1)
	case []any:
		for _, item := range t {
			collectOutputTextValue(item, dst, depth+1)
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(strField(t, "type")))
		if typ == "image" || typ == "audio" || typ == "document" || typ == "resource" || typ == "resource_link" || typ == "blob" {
			return
		}
		for _, key := range []string{"text", "value", "content", "output", "stdout", "stderr", "message", "error", "errorMessage", "error_message", "result", "response", "body"} {
			if inner, exists := t[key]; exists && inner != nil {
				collectOutputTextValue(inner, dst, depth+1)
			}
		}
	}
}

func noExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "process terminated by signal",
		"command was interrupted", "interrupted", "canceled", "cancelled",
		"killed", "aborted", "context canceled", "deadline exceeded",
		"exit code: <undefined", "exit code is undefined", "exit status is unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func lastExitCode(text string) (int, bool) {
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

func inferProvider(model string) string {
	name := strings.TrimSpace(model)
	if name == "" {
		return "cursor"
	}
	lower := strings.ToLower(name)
	if idx := strings.Index(lower, "/"); idx > 0 {
		prefix := strings.TrimSpace(lower[:idx])
		if prefix != "" && prefix != "cursor" {
			return prefix
		}
		if prefix == "cursor" {
			lower = lower[idx+1:]
		}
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
	}
	return "cursor"
}

// ── protobuf and small helpers ──────────────────────────────────────

type protoField struct {
	num    int
	wire   int
	varint uint64
	bytes  []byte
}

func parseProtoFields(data []byte) ([]protoField, bool) {
	if len(data) == 0 {
		return nil, false
	}
	var fields []protoField
	pos := 0
	for pos < len(data) {
		key, n := readVarint(data[pos:])
		if n <= 0 {
			return nil, false
		}
		pos += n
		if key == 0 {
			return nil, false
		}
		f := protoField{num: int(key >> 3), wire: int(key & 7)}
		if f.num <= 0 {
			return nil, false
		}
		switch f.wire {
		case 0:
			v, n := readVarint(data[pos:])
			if n <= 0 {
				return nil, false
			}
			f.varint = v
			pos += n
		case 1:
			if pos+8 > len(data) {
				return nil, false
			}
			pos += 8
		case 2:
			ln, n := readVarint(data[pos:])
			if n <= 0 || ln > uint64(len(data)-pos-n) {
				return nil, false
			}
			pos += n
			f.bytes = data[pos : pos+int(ln)]
			pos += int(ln)
		case 5:
			if pos+4 > len(data) {
				return nil, false
			}
			pos += 4
		default:
			return nil, false
		}
		fields = append(fields, f)
	}
	return fields, pos == len(data)
}

func readVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

func looksProto(data []byte) bool {
	if len(data) < 2 || len(data) > 1024 {
		return false
	}
	if _, ok := parseProtoFields(data); !ok {
		return false
	}
	// Avoid treating printable text as nested protobuf.
	allPrintable := true
	for _, b := range data {
		if b < 0x20 || b > 0x7e {
			if b != '\n' && b != '\r' && b != '\t' {
				allPrintable = false
				break
			}
		}
	}
	return !allPrintable
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func boolTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	}
	return false
}

func boolValue(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case float64:
		return x != 0, true
	case int:
		return x != 0, true
	case int64:
		return x != 0, true
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n != 0, true
		}
	}
	return false, false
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

func signedInt(v any) (int64, bool) {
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

func epochMS(v any) int64 {
	switch x := v.(type) {
	case float64:
		return normalizeEpochMS(int64(math.Round(x)))
	case int:
		return normalizeEpochMS(int64(x))
	case int64:
		return normalizeEpochMS(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return normalizeEpochMS(n)
		}
		if f, err := x.Float64(); err == nil {
			return normalizeEpochMS(int64(math.Round(f)))
		}
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return normalizeEpochMS(n)
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UTC().UnixMilli()
		}
	}
	return 0
}

func normalizeEpochMS(n int64) int64 {
	if n <= 0 {
		return 0
	}
	switch {
	case n >= 1_000_000_000_000_000_000:
		return n / 1_000_000
	case n >= 1_000_000_000_000_000:
		return n / 1_000
	case n >= 10_000_000_000:
		return n
	default:
		return n * 1000
	}
}

func firstPos(values ...int64) int64 {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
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
