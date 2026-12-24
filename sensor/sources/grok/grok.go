// Package grok reads Grok Build session stores under ~/.grok (or GROK_HOME):
//
//   - sessions/<encoded-cwd>/<session-id>/{summary.json,chat_history.jsonl,
//     usage.json,subagents/<child-id>/meta.json}: JSONL transcript plus
//     sidecar metadata, per-turn usage, and parent-owned subagent links; and
//   - agent-host/sessions/<uuid>/{meta.json,session.sqlite}: unified Grok
//     Build 2.x agent-host sessions stored as SQLite ItemTable/cursorDiskKV
//     blobs with a minimal protobuf message-order root.
//
// chat_history.jsonl is the compact transcript projection of the much larger
// updates.jsonl ACP update journal; the parser reads chat_history. Native
// transcript records: system, user (human prompts carry prompt_index and no
// synthetic_reason; legacy <user_query> wrappers are unwrapped), assistant
// (text plus tool_calls with JSON-string arguments), tool_result, reasoning
// (never emitted), and backend_tool_call (server-side tools). Per-turn token
// counters come from usage.json. Unified sessions decode message blobs from
// SQLite through WAL-safe bounded snapshots.
package grok

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "grok"

const (
	maxSessions          = 2000
	maxActions           = 5000
	maxTurns             = 2000
	maxMetaBytes         = 4 * 1024 * 1024
	maxUsageBytes        = 16 * 1024 * 1024
	maxUnifiedMetaBytes  = 64 * 1024
	maxUnifiedBlobBytes  = 8 * 1024 * 1024
	maxUnifiedTotalBytes = 32 * 1024 * 1024
	maxUnifiedMessages   = 16_384
	rootBlobIDKey        = "agentKv:blob:"
	manifestItemKey      = "agentHost:sessionManifest"
	listingProjectionKey = "agentHost:listingProjection"
	turnModelKey         = "agentHost:turnModel"
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	return paths.Resolve("grok.agent-host") != "" || paths.Resolve("grok.sessions") != ""
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	// Unified agent-host stores take precedence over a duplicate native session id.
	for _, root := range paths.ResolveAll("grok.agent-host") {
		scanUnifiedRoot(root, opts, seen, &out, &count)
	}
	for _, root := range paths.ResolveAll("grok.sessions") {
		scanNativeRoot(root, opts, seen, &out, &count)
	}
	return out, nil
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// ── native JSONL sessions ───────────────────────────────────────────

type subagentLink struct {
	parentID string
}

func scanNativeRoot(root string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	buckets, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, bucket := range buckets {
		if !bucket.Type().IsDir() {
			continue
		}
		bucketDir := filepath.Join(root, bucket.Name())
		entries, err := os.ReadDir(bucketDir)
		if err != nil {
			continue
		}
		links := loadSubagentLinks(bucketDir, entries, opts.Diagnostics)
		for _, entry := range entries {
			if !entry.Type().IsDir() {
				continue
			}
			externalID := strings.TrimSpace(entry.Name())
			if externalID == "" {
				continue
			}
			if *count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional grok sessions skipped")
				return
			}
			*count++
			sessionDir := filepath.Join(bucketDir, externalID)
			summaryPath := filepath.Join(sessionDir, "summary.json")
			transcriptPath := filepath.Join(sessionDir, "chat_history.jsonl")
			if !regularFile(summaryPath) || !regularFile(transcriptPath) {
				continue
			}
			sess := parseNativeSession(sessionDir, externalID, summaryPath, transcriptPath, links, opts)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if seen[key] || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			seen[key] = true
			*out = append(*out, *sess)
		}
	}
}

func loadSubagentLinks(bucketDir string, entries []os.DirEntry, diag *sources.Diagnostics) map[string]subagentLink {
	links := map[string]subagentLink{}
	for _, entry := range entries {
		if !entry.Type().IsDir() {
			continue
		}
		parentID := strings.TrimSpace(entry.Name())
		subDir := filepath.Join(bucketDir, parentID, "subagents")
		if !realDir(subDir) {
			continue
		}
		children, err := os.ReadDir(subDir)
		if err != nil {
			continue
		}
		for _, child := range children {
			if !child.Type().IsDir() {
				continue
			}
			childID := strings.TrimSpace(child.Name())
			metaPath := filepath.Join(subDir, childID, "meta.json")
			if !regularFile(metaPath) {
				continue
			}
			raw, err := readJSONFile(metaPath, maxMetaBytes)
			if err != nil {
				diag.AddCount("malformed-session-meta", 1, "grok subagent meta could not be read")
				continue
			}
			parent := strings.TrimSpace(sources.Str(raw, "parent_session_id"))
			if parent == "" {
				parent = parentID
			}
			if recorded := strings.TrimSpace(sources.Str(raw, "child_session_id")); recorded != "" {
				childID = recorded
			}
			if childID == "" || parent == "" {
				continue
			}
			links[childID] = subagentLink{parentID: parent}
		}
	}
	return links
}

func parseNativeSession(sessionDir, externalID, summaryPath, transcriptPath string, links map[string]subagentLink, opts sources.ScanOpts) *contract.Session {
	fileTS := tsFromMillis(sources.FileMTimeMS(transcriptPath))
	if fileTS == "" {
		fileTS = tsFromMillis(sources.FileMTimeMS(summaryPath))
	}
	summary, err := readJSONFile(summaryPath, maxMetaBytes)
	if err != nil {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok session summary could not be read")
		summary = nil
	}
	created := tsFromAny(summary["created_at"])
	updated := tsFromAny(summary["updated_at"])
	lastActive := tsFromAny(summary["last_active_at"])
	currentModel := strings.TrimSpace(sources.Str(summary, "current_model_id"))
	summaryParent := strings.TrimSpace(sources.Str(summary, "parent_session_id"))
	sessionKind := strings.ToLower(strings.TrimSpace(sources.Str(summary, "session_kind")))
	headBranch := strings.TrimSpace(sources.Str(summary, "head_branch"))
	repoRemote := firstStringValue(summary["git_remotes"])

	started := firstNonEmpty(created, updated, lastActive, fileTS)
	ended := maxTS(updated, lastActive)
	if ended == "" {
		ended = started
	}
	if started == "" {
		started = ended
	}
	if started == "" {
		opts.Diagnostics.AddCount("malformed-session-header", 1, "grok session timestamp missing")
		return nil
	}

	link, hasLink := links[externalID]
	isSubagent := hasLink || strings.HasPrefix(sessionKind, "subagent")
	subAgentID := ""
	if isSubagent {
		subAgentID = externalID
	}
	parent := firstNonEmpty(summaryParent, link.parentID)
	sessionID := sources.SessionID(slug, externalID)
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionID, started, subAgentID, !isSubagent)

	_ = sources.EachLineWithDiagnostics(transcriptPath, opts.Diagnostics, func(rec map[string]any) bool {
		consumeNativeRecord(b, rec)
		return true
	})

	usageTurns, usageModel, hasUsage := readUsageFile(
		filepath.Join(sessionDir, "usage.json"), opts.Diagnostics, ended, currentModel,
	)
	for _, t := range usageTurns {
		ended = maxTS(ended, t.TS)
	}
	var turns []contract.Turn
	if len(usageTurns) > 0 {
		turns = usageTurns
	} else {
		model := firstNonEmpty(currentModel, b.assistantModel, usageModel)
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: providerForModel(model),
			ModelSlug:     cleanModel(model),
		}
		if b.toolCalls > 0 {
			tc := b.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if !b.sawContent && !(hasUsage && len(usageTurns) > 0) {
		return nil
	}
	if ended < started {
		ended = started
	}
	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(headBranch, 250),
		RepoRemote:        redact.Cap(repoRemote, 500),
		Turns:             turns,
		Actions:           nonNilActions(b.actions),
		PromptSecrets:     b.prompts.Hits(),
	}
	if parent != "" && parent != externalID {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func consumeNativeRecord(b *sessionBuilder, rec map[string]any) {
	typ := strings.TrimSpace(sources.Str(rec, "type"))
	if typ == "" {
		return
	}
	if model := strings.TrimSpace(sources.Str(rec, "model_id")); model != "" {
		b.assistantModel = model
	}
	switch typ {
	case "user":
		text, genuine := nativePromptText(rec)
		if !genuine {
			return
		}
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		b.sawContent = true
		if b.scanPrompts && !isSystemText(text) {
			b.prompts.ScanText(text)
		}
	case "assistant":
		if strings.TrimSpace(sources.Str(rec, "content")) != "" {
			b.sawContent = true
		}
		raw, exists := rec["tool_calls"]
		if !exists || raw == nil {
			return
		}
		calls, ok := raw.([]any)
		if !ok {
			b.diag.AddCount("malformed-tool-calls", 1, "grok tool_calls field is not an array")
			return
		}
		for _, item := range calls {
			call, ok := item.(map[string]any)
			if !ok {
				b.diag.AddCount("malformed-tool-calls", 1, "grok tool call entry is not an object")
				continue
			}
			name := strings.TrimSpace(sources.Str(call, "name"))
			if name == "" {
				b.diag.AddCount("malformed-tool-calls", 1, "grok tool call missing name")
				continue
			}
			callID := strings.TrimSpace(sources.Str(call, "id"))
			b.addCall(name, callID, grokArgsInput(call["arguments"]), true)
		}
	case "tool_result":
		b.addResult(strings.TrimSpace(sources.Str(rec, "tool_call_id")), "")
	case "backend_tool_call":
		kind := sources.Sub(rec, "kind")
		if kind == nil {
			kind = rec
		}
		name := firstNonEmpty(
			strings.TrimSpace(sources.Str(kind, "tool_type")),
			strings.TrimSpace(sources.Str(rec, "tool_type")),
			"backend_tool",
		)
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(kind, "id")),
			strings.TrimSpace(sources.Str(kind, "call_id")),
		)
		b.addCall(name, callID, backendToolInput(kind), false)
	}
}

func nativePromptText(rec map[string]any) (string, bool) {
	if reason, ok := rec["synthetic_reason"]; ok && reason != nil {
		s, isString := reason.(string)
		if !isString || !strings.EqualFold(strings.TrimSpace(s), "human") {
			return "", false
		}
	}
	text := strings.TrimSpace(sources.ContentText(rec["content"]))
	if _, ok := nonNegNumeric(rec["prompt_index"]); ok {
		return text, true
	}
	if q := tagContent(text, "<user_query>", "</user_query>"); q != "" {
		return q, true
	}
	return "", false
}

func tagContent(text, open, close string) string {
	start := strings.Index(text, open)
	if start < 0 {
		return ""
	}
	rest := text[start+len(open):]
	if end := strings.Index(rest, close); end >= 0 {
		return strings.TrimSpace(rest[:end])
	}
	return strings.TrimSpace(rest)
}

func backendToolInput(kind map[string]any) string {
	if kind == nil {
		return ""
	}
	if action, ok := kind["action"]; ok && action != nil {
		if s := grokArgsInput(action); s != "" {
			return s
		}
	}
	for _, key := range []string{"input", "code", "query", "url", "pattern", "name"} {
		if v, ok := kind[key]; ok {
			if s := grokScalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

// ── usage.json ──────────────────────────────────────────────────────

func readUsageFile(path string, diag *sources.Diagnostics, fallbackTS, fallbackModel string) ([]contract.Turn, string, bool) {
	if !regularFile(path) {
		return nil, "", false
	}
	raw, err := readJSONFile(path, maxUsageBytes)
	if err != nil {
		diag.AddCount("malformed-usage-json", 1, "grok usage metadata could not be read")
		return nil, "", false
	}
	sessionMap := sources.Sub(raw, "session")
	sessionModel := modelFromUsageMap(sessionMap, fallbackModel)
	var turns []contract.Turn
	seenTurnIDs := map[string]bool{}
	if rawTurns, ok := raw["turns"].([]any); ok {
		for i, item := range rawTurns {
			if len(turns) >= maxTurns {
				break
			}
			tm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			turnNumber := firstNum(tm, "turnNumber", "turn_number")
			turnID := fmt.Sprintf("turn_%d", turnNumber)
			if turnNumber <= 0 {
				turnID = fmt.Sprintf("turn_%d", i+1)
			}
			if seenTurnIDs[turnID] {
				turnID = fmt.Sprintf("%s_%d", turnID, i+1)
			}
			seenTurnIDs[turnID] = true
			ts := firstNonEmpty(
				tsFromAny(tm["endedAt"]), tsFromAny(tm["ended_at"]), fallbackTS,
			)
			model := modelFromUsageMap(tm, sessionModel)
			input, output, cacheRead, cacheWrite := usageTokens(tm)
			turns = append(turns, contract.Turn{
				TurnID:           redact.Cap(turnID, 200),
				TS:               ts,
				ModelProvider:    providerForModel(model),
				ModelSlug:        cleanModel(model),
				InputTokens:      input,
				OutputTokens:     output,
				CacheReadTokens:  cacheRead,
				CacheWriteTokens: cacheWrite,
			})
		}
	}
	if len(turns) > 0 {
		return turns, sessionModel, true
	}
	if sessionMap != nil {
		input, output, cacheRead, cacheWrite := usageTokens(sessionMap)
		if input > 0 || output > 0 || cacheRead > 0 || cacheWrite > 0 || sessionModel != "" {
			ts := firstNonEmpty(
				tsFromAny(raw["updatedAt"]), tsFromAny(raw["updated_at"]), fallbackTS,
			)
			return []contract.Turn{{
				TurnID:           "session_rollup",
				TS:               ts,
				ModelProvider:    providerForModel(sessionModel),
				ModelSlug:        cleanModel(sessionModel),
				InputTokens:      input,
				OutputTokens:     output,
				CacheReadTokens:  cacheRead,
				CacheWriteTokens: cacheWrite,
			}}, sessionModel, true
		}
	}
	return nil, "", false
}

func usageTokens(m map[string]any) (input, output, cacheRead, cacheWrite int64) {
	if m == nil {
		return 0, 0, 0, 0
	}
	fullInput := firstNum(m, "inputTokens", "input_tokens")
	output = firstNum(m, "outputTokens", "output_tokens")
	cacheRead = firstNum(m, "cachedReadTokens", "cached_read_tokens")
	cacheWrite = firstNum(m, "cacheCreationTokens", "cache_creation_tokens")
	// Grok prompt tokens are the FULL prompt size (uncached + cache reads +
	// cache writes); split out the cache buckets for Aperture's canonical shape.
	input = fullInput
	if input >= cacheRead {
		input -= cacheRead
	} else {
		input = 0
	}
	if input >= cacheWrite {
		input -= cacheWrite
	} else {
		input = 0
	}
	return input, output, cacheRead, cacheWrite
}

func firstNum(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch n := v.(type) {
		case float64:
			if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 9_007_199_254_740_991 {
				continue
			}
			return int64(n)
		case int64:
			if n >= 0 {
				return n
			}
		case int:
			if n >= 0 {
				return int64(n)
			}
		case json.Number:
			if i, err := n.Int64(); err == nil && i >= 0 {
				return i
			}
		}
	}
	return 0
}

func modelFromUsageMap(m map[string]any, fallback string) string {
	if m == nil {
		return fallback
	}
	for _, key := range []string{"primaryModelId", "primary_model_id"} {
		if model := strings.TrimSpace(sources.Str(m, key)); model != "" {
			return model
		}
	}
	for _, key := range []string{"modelUsage", "model_usage"} {
		mu := sources.Sub(m, key)
		if len(mu) == 0 {
			continue
		}
		if len(mu) == 1 {
			for model := range mu {
				return model
			}
		}
		models := make([]string, 0, len(mu))
		for model := range mu {
			models = append(models, model)
		}
		sort.Strings(models)
		best := models[0]
		var bestScore int64 = -1
		for _, model := range models {
			row := sources.Sub(mu, model)
			score := firstNum(row, "inputTokens", "input_tokens") +
				firstNum(row, "outputTokens", "output_tokens")
			if score > bestScore {
				bestScore = score
				best = model
			}
		}
		if best != "" {
			return best
		}
	}
	return fallback
}

// ── unified SQLite agent-host sessions ──────────────────────────────

func scanUnifiedRoot(root string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsDir() {
			continue
		}
		dirID := strings.TrimSpace(entry.Name())
		if dirID == "" {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional grok sessions skipped")
			return
		}
		*count++
		dir := filepath.Join(root, dirID)
		metaPath := filepath.Join(dir, "meta.json")
		dbPath := filepath.Join(dir, "session.sqlite")
		if !regularFile(metaPath) || !regularFile(dbPath) {
			continue
		}
		sess := parseUnifiedSession(metaPath, dbPath, dirID, opts)
		if sess == nil {
			continue
		}
		key := strings.ToLower(sess.ExternalSessionID)
		if seen[key] || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		seen[key] = true
		*out = append(*out, *sess)
	}
}

func parseUnifiedSession(metaPath, dbPath, dirID string, opts sources.ScanOpts) *contract.Session {
	meta, err := readJSONFile(metaPath, maxUnifiedMetaBytes)
	if err != nil {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session meta could not be read")
		return nil
	}
	if !numberEqualsOne(meta["schemaVersion"]) {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session schema version unsupported")
		return nil
	}
	sessionID := strings.TrimSpace(sources.Str(meta, "sessionId"))
	if !isUUID(sessionID) {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session id invalid")
		return nil
	}
	if isUUID(dirID) && !strings.EqualFold(dirID, sessionID) {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session directory id mismatch")
		return nil
	}

	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "grok unified session database could not be opened")
		return nil
	}
	defer cleanup()

	manifestRaw, ok := queryKV(db, "ItemTable", manifestItemKey, maxUnifiedMetaBytes)
	if !ok {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session manifest unavailable")
		return nil
	}
	manifest, ok := decodeJSONObject(manifestRaw)
	if !ok || !numberEqualsOne(manifest["manifestVersion"]) ||
		!sameUUID(sources.Str(manifest, "sessionId"), sessionID) {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session manifest invalid")
		return nil
	}
	rootID := strings.TrimSpace(sources.Str(manifest, "latestRootBlobIdHex"))
	if !validBlobID(rootID) {
		opts.Diagnostics.AddCount("malformed-session-meta", 1, "grok unified session root blob id invalid")
		return nil
	}

	var listing map[string]any
	if raw, ok := queryKV(db, "ItemTable", listingProjectionKey, maxUnifiedMetaBytes); ok {
		listing, _ = decodeJSONObject(raw)
	}
	var turnModel map[string]any
	if raw, ok := queryKV(db, "ItemTable", turnModelKey, maxUnifiedMetaBytes); ok {
		turnModel, _ = decodeJSONObject(raw)
	}

	rootRaw, ok := queryKV(db, "cursorDiskKV", rootBlobIDKey+rootID, maxUnifiedBlobBytes)
	if !ok {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "grok unified root blob unavailable")
		return nil
	}
	messageIDs, err := protoField1Bytes(rootRaw)
	if err != nil || len(messageIDs) == 0 || len(messageIDs) > maxUnifiedMessages {
		opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified transcript root is malformed")
		return nil
	}
	for _, id := range messageIDs {
		if len(id) != 32 {
			opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified transcript message id invalid")
			return nil
		}
	}

	fileTS := tsFromMillis(sources.FileMTimeMS(dbPath))
	created := firstNonEmpty(
		tsFromMillis(msFromAny(meta["createdAtMs"])),
		tsFromMillis(msFromAny(manifest["createdAtMs"])),
		fileTS,
	)
	updated := firstNonEmpty(
		tsFromMillis(msFromAny(listing["updatedAtMs"])),
		tsFromMillis(msFromAny(meta["updatedAtMs"])),
		created,
	)
	if created == "" {
		created = updated
	}
	if updated == "" {
		updated = created
	}
	if created == "" {
		opts.Diagnostics.AddCount("malformed-session-header", 1, "grok unified timestamp missing")
		return nil
	}
	model := firstNonEmpty(strings.TrimSpace(sources.Str(turnModel, "modelId")), strings.TrimSpace(sources.Str(meta, "modelId")))
	sessionIDForEvents := sources.SessionID(slug, sessionID)
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionIDForEvents, created, "", true)

	totalBytes := len(rootRaw)
	for _, id := range messageIDs {
		blob, ok := queryKV(db, "cursorDiskKV", rootBlobIDKey+hex.EncodeToString(id), maxUnifiedBlobBytes)
		if !ok {
			opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified message blob unavailable")
			return nil
		}
		if totalBytes+len(blob) > maxUnifiedTotalBytes {
			opts.Diagnostics.AddCount("transcript-too-large", 1, "grok unified transcript exceeded parser limit")
			return nil
		}
		totalBytes += len(blob)
		msg, ok := decodeJSONObject(blob)
		if !ok {
			opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified message JSON is malformed")
			return nil
		}
		role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
		if role == "" {
			opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified message role missing")
			return nil
		}
		if role == "system" || role == "developer" {
			continue
		}
		if role == "user" && isInjectedUnifiedUser(msg) {
			continue
		}
		blocks, ok := unifiedContentBlocks(msg["content"])
		if !ok {
			continue
		}
		for _, item := range blocks {
			block, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch strings.TrimSpace(sources.Str(block, "type")) {
			case "reasoning":
				continue
			case "text":
				text := strings.TrimSpace(sources.Str(block, "text"))
				if text == "" {
					continue
				}
				if role == "user" {
					b.sawContent = true
					if !isSystemText(text) {
						b.prompts.ScanText(text)
					}
				} else if role == "assistant" {
					b.sawContent = true
				}
			case "tool-call":
				if role != "assistant" {
					continue
				}
				name := strings.TrimSpace(sources.Str(block, "toolName"))
				if name == "" {
					continue
				}
				callID := strings.TrimSpace(sources.Str(block, "toolCallId"))
				b.addCall(name, callID, grokArgsInput(block["args"]), true)
			case "tool-result":
				if role != "tool" {
					continue
				}
				name := strings.TrimSpace(sources.Str(block, "toolName"))
				callID := strings.TrimSpace(sources.Str(block, "toolCallId"))
				if name == "" && callID == "" {
					continue
				}
				b.addResult(callID, name)
			}
		}
	}
	if !b.sawContent {
		return nil
	}
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            updated,
		ModelProvider: providerForModel(model),
		ModelSlug:     cleanModel(model),
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	return &contract.Session{
		SessionID:         sessionIDForEvents,
		ExternalSessionID: redact.Cap(sessionID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         created,
		EndedAt:           updated,
		Turns:             []contract.Turn{rollup},
		Actions:           nonNilActions(b.actions),
		PromptSecrets:     b.prompts.Hits(),
	}
}

func isInjectedUnifiedUser(msg map[string]any) bool {
	po := sources.Sub(msg, "providerOptions")
	if po == nil {
		return false
	}
	cursor := sources.Sub(po, "cursor")
	if cursor == nil {
		return false
	}
	_, ok := cursor["userInfoRenderedWorkspaceFolders"]
	return ok
}

func unifiedContentBlocks(content any) ([]any, bool) {
	switch v := content.(type) {
	case string:
		return []any{map[string]any{"type": "text", "text": v}}, true
	case []any:
		return v, true
	default:
		return nil, false
	}
}

func queryKV(db *sql.DB, table, key string, maxBytes int64) ([]byte, bool) {
	row := db.QueryRow("SELECT value FROM "+table+" WHERE key = ? AND length(value) <= ?", key, maxBytes)
	var data []byte
	if err := row.Scan(&data); err != nil {
		return nil, false
	}
	return data, true
}

func protoField1Bytes(data []byte) ([][]byte, error) {
	var out [][]byte
	offset := 0
	nodes := 0
	for offset < len(data) {
		nodes++
		if nodes > 65_536 {
			return nil, fmt.Errorf("too many protobuf fields")
		}
		key, n, err := readProtoVarint(data[offset:])
		if err != nil {
			return nil, err
		}
		offset += n
		field := key >> 3
		if field == 0 {
			return nil, fmt.Errorf("invalid protobuf field")
		}
		switch key & 7 {
		case 0:
			_, n, err := readProtoVarint(data[offset:])
			if err != nil {
				return nil, err
			}
			offset += n
		case 1:
			if len(data)-offset < 8 {
				return nil, fmt.Errorf("truncated fixed64")
			}
			offset += 8
		case 2:
			length, n, err := readProtoVarint(data[offset:])
			if err != nil {
				return nil, err
			}
			offset += n
			if length > uint64(len(data)-offset) {
				return nil, fmt.Errorf("truncated bytes field")
			}
			end := offset + int(length)
			if field == 1 {
				out = append(out, data[offset:end])
			}
			offset = end
		case 5:
			if len(data)-offset < 4 {
				return nil, fmt.Errorf("truncated fixed32")
			}
			offset += 4
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type")
		}
	}
	return out, nil
}

func readProtoVarint(data []byte) (uint64, int, error) {
	var value uint64
	for i := 0; i < 10; i++ {
		if i >= len(data) {
			return 0, 0, fmt.Errorf("truncated varint")
		}
		b := data[i]
		if i == 9 && b > 1 {
			return 0, 0, fmt.Errorf("varint overflow")
		}
		value |= uint64(b&0x7f) << uint(7*i)
		if b&0x80 == 0 {
			return value, i + 1, nil
		}
	}
	return 0, 0, fmt.Errorf("varint too long")
}

func validBlobID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func sameUUID(a, b string) bool {
	return isUUID(a) && isUUID(b) && strings.EqualFold(a, b)
}

func numberEqualsOne(v any) bool {
	switch n := v.(type) {
	case float64:
		return !math.IsNaN(n) && !math.IsInf(n, 0) && n == 1
	case int:
		return n == 1
	case int64:
		return n == 1
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i == 1
		}
		if f, err := n.Float64(); err == nil {
			return f == 1
		}
	}
	return false
}

// ── shared transcript builder and helpers ───────────────────────────

type callMeta struct {
	name   string
	kind   string
	class  string
	callID string
}

type sessionBuilder struct {
	attr           contract.Attribution
	diag           *sources.Diagnostics
	sessionID      string
	eventTS        string
	subAgentID     string
	scanPrompts    bool
	prompts        *sources.PromptScanner
	actions        []contract.ActionEvent
	calls          map[string]callMeta
	lastCall       callMeta
	seq            int
	toolCalls      int
	sawContent     bool
	assistantModel string
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, sessionID, eventTS, subAgentID string, scanPrompts bool) *sessionBuilder {
	return &sessionBuilder{
		attr:        attr,
		diag:        diag,
		sessionID:   sessionID,
		eventTS:     eventTS,
		subAgentID:  subAgentID,
		scanPrompts: scanPrompts,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
	}
}

func (b *sessionBuilder) addCall(name, callID, rawInput string, store bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmt.Sprintf("grok:call:%d", b.seq)
	}
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	meta := callMeta{name: name, kind: kind, class: class, callID: callID}
	if store {
		b.calls[callID] = meta
		b.lastCall = meta
	}
	b.toolCalls++
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID:   b.sessionID,
		Seq:         b.seq,
		TS:          b.eventTS,
		ToolName:    redact.Cap(name, 200),
		Kind:        kind,
		ToolClass:   class,
		Input:       input,
		RiskSignals: signals,
		EventType:   contract.DefaultEventType(kind),
		ToolCallID:  redact.Cap(callID, 200),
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

func (b *sessionBuilder) addResult(callID, fallbackName string) {
	callID = strings.TrimSpace(callID)
	meta, ok := b.calls[callID]
	if !ok {
		if callID == "" && b.lastCall.name != "" {
			meta = b.lastCall
		} else {
			name := strings.TrimSpace(fallbackName)
			if name == "" {
				name = "tool"
			}
			kind, class, _, _ := sources.Classify(classifyToolName(name), "")
			meta = callMeta{name: name, kind: kind, class: class, callID: callID}
		}
	}
	b.sawContent = true
	if len(b.actions) >= maxActions {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:   sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID: b.sessionID,
		Seq:       b.seq,
		TS:        b.eventTS,
		ToolName:  redact.Cap(meta.name, 200),
		Kind:      meta.kind,
		ToolClass: meta.class,
		EventType: eventType,
	}
	if meta.callID != "" {
		a.ToolCallID = redact.Cap(meta.callID, 200)
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func nonNilActions(actions []contract.ActionEvent) []contract.ActionEvent {
	if actions == nil {
		return []contract.ActionEvent{}
	}
	return actions
}

func readJSONFile(path string, maxBytes int64) (map[string]any, error) {
	data, err := sources.ReadFileBounded(path, maxBytes)
	if err != nil {
		return nil, err
	}
	m, ok := decodeJSONObject(data)
	if !ok {
		return nil, fmt.Errorf("json object required")
	}
	return m, nil
}

func decodeJSONObject(data []byte) (map[string]any, bool) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func grokArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			return grokArgsInput(m)
		}
		var scalar string
		if json.Unmarshal([]byte(raw), &scalar) == nil {
			if s := strings.TrimSpace(scalar); s != "" {
				return s
			}
		}
		return raw
	case map[string]any:
		if len(t) == 0 {
			return ""
		}
		if primary := extractGrokArgs(t); primary != "" {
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

var (
	grokCommandKeys = []string{"command", "cmd", "commandline", "command_line", "script"}
	grokQueryKeys   = []string{"query", "searchquery", "search_query", "pattern", "regex", "regexpattern", "prompt", "description", "question"}
	grokFileKeys    = []string{
		"targetfile", "target_file", "filepath", "file_path", "path", "file",
		"absolutepath", "absolute_path", "directorypath", "directory_path", "dir",
	}
	grokURLKeys = []string{"url", "uri", "endpoint", "link"}
)

func extractGrokArgs(args map[string]any) string {
	normalized := make(map[string]any, len(args))
	for k, v := range args {
		normalized[normalizeArgKey(k)] = v
	}
	order := make([]string, 0, len(grokCommandKeys)+len(grokQueryKeys)+len(grokFileKeys)+len(grokURLKeys))
	order = append(order, grokCommandKeys...)
	order = append(order, grokQueryKeys...)
	order = append(order, grokFileKeys...)
	order = append(order, grokURLKeys...)
	for _, key := range order {
		if v, ok := normalized[key]; ok {
			if s := grokScalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func normalizeArgKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func grokScalarString(v any) string {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
			var decoded string
			if json.Unmarshal([]byte(s), &decoded) == nil {
				return strings.TrimSpace(decoded)
			}
		}
		return s
	case []any:
		var parts []string
		for _, item := range t {
			if s := grokScalarString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "mcp__") || l == "mcp" {
		return name
	}
	switch {
	case l == "run_terminal_cmd" || l == "run_command" || l == "bash" || l == "shell" ||
		l == "terminal" || l == "execute_command" || l == "exec" || l == "execute" || l == "run" ||
		strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case l == "web_search" || l == "x_search" || l == "open_page" || l == "browse_page" ||
		l == "browse" || l == "web_fetch" || l == "fetch_url" || l == "read_url_content":
		return "FetchURL"
	case l == "search_files" || l == "grep" || l == "grep_search" || strings.Contains(l, "grep"):
		return "Grep"
	case l == "list_dir" || l == "list_directory" || l == "list_files" || strings.Contains(l, "glob"):
		return "Glob"
	case strings.Contains(l, "write") || strings.Contains(l, "create_file") || strings.Contains(l, "save_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch"):
		return "Edit"
	case strings.Contains(l, "read") || strings.Contains(l, "view") || l == "cat":
		return "Read"
	case strings.Contains(l, "search") || strings.Contains(l, "query"):
		return "Grep"
	default:
		return name
	}
}

func providerForModel(model string) string {
	l := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(l, "grok"):
		return "xai"
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gemini"):
		return "google"
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai"
	default:
		return ""
	}
}

func cleanModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	return redact.Cap(redact.Text(model), 200)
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
		return tsFromMillis(t)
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

func tsFromMillis(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func msFromAny(v any) int64 {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || n > 9_007_199_254_740_991 {
			return 0
		}
		return int64(n)
	case int64:
		if n <= 0 {
			return 0
		}
		return n
	case int:
		if n <= 0 {
			return 0
		}
		return int64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil && i > 0 {
			return i
		}
	}
	return 0
}

func nonNegNumeric(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return 0, false
		}
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return float64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil && f >= 0 {
			return f, true
		}
	}
	return 0, false
}

func firstStringValue(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func maxTS(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if a >= b {
		return a
	}
	return b
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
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
