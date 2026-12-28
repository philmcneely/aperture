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

const slug = "grok"

const (
	maxSessions          = 2000
	maxActions           = 5000
	maxTurns             = 2000
	maxTranscriptRecords = 200_000
	maxTranscriptBytes   = 64 * 1024 * 1024
	maxMetaBytes         = 4 * 1024 * 1024
	maxUsageBytes        = 16 * 1024 * 1024
	maxUnifiedMetaBytes  = 64 * 1024
	maxUnifiedBlobBytes  = 8 * 1024 * 1024
	maxUnifiedTotalBytes = 32 * 1024 * 1024
	maxUnifiedMessages   = 16_384
	maxResultText        = 256 * 1024
	maxDurationMS        = 31_536_000_000
	rootBlobIDKey        = "agentKv:blob:"
	manifestItemKey      = "agentHost:sessionManifest"
	listingProjectionKey = "agentHost:listingProjection"
	turnModelKey         = "agentHost:turnModel"
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "environment_context", "user_info",
		"rules", "git_status", "attached_files", "memory", "memories", "context",
		"summary", "conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "timestamp", "user_rules", "workspace_layout", "active_file",
		"current_file", "additional_data", "ide_state", "open_files", "workspace", "warnings",
		"task-notification",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, slug := range []string{"grok.agent-host", "grok.sessions"} {
		for _, root := range paths.ResolveAll(slug) {
			if realDir(root) {
				return true
			}
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	// Unified agent-host stores take precedence over a duplicate native session id.
	for _, root := range paths.ResolveAll("grok.agent-host") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-directory", 1, "grok agent-host sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			opts.Diagnostics.AddCount("unsafe-grok-artifact", 1, "symlinked or non-regular grok agent-host sessions root refused")
			continue
		}
		scanUnifiedRoot(root, opts, seen, &out, &count)
	}
	for _, root := range paths.ResolveAll("grok.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-directory", 1, "grok sessions directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			opts.Diagnostics.AddCount("unsafe-grok-artifact", 1, "symlinked or non-regular grok sessions root refused")
			continue
		}
		scanNativeRoot(root, opts, seen, &out, &count)
	}
	return out, nil
}

func inspectRegularFile(path string, diag *sources.Diagnostics, missingOK bool) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false
		}
		diag.AddCount("unreadable-file", 1, "grok session artifact could not be inspected")
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-grok-artifact", 1, "symlinked or non-regular grok session artifact refused")
		return nil, false
	}
	return info, true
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
		opts.Diagnostics.AddCount("unreadable-directory", 1, "grok sessions directory could not be read")
		return
	}
	for _, bucket := range buckets {
		name := bucket.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		bucketDir := filepath.Join(root, name)
		binfo, err := os.Lstat(bucketDir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "grok sessions bucket could not be inspected")
			}
			continue
		}
		if binfo.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-grok-artifact", 1, "symlinked grok sessions bucket refused")
			continue
		}
		if !binfo.IsDir() {
			continue
		}
		entries, err := os.ReadDir(bucketDir)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "grok sessions bucket could not be read")
			continue
		}
		links := loadSubagentLinks(bucketDir, entries, opts.Diagnostics)
		for _, entry := range entries {
			externalID := strings.TrimSpace(entry.Name())
			if externalID == "" || strings.HasPrefix(externalID, ".") {
				continue
			}
			sessionDir := filepath.Join(bucketDir, externalID)
			sinfo, err := os.Lstat(sessionDir)
			if err != nil {
				if !os.IsNotExist(err) {
					opts.Diagnostics.AddCount("unreadable-file", 1, "grok session directory could not be inspected")
				}
				continue
			}
			if sinfo.Mode()&os.ModeSymlink != 0 {
				opts.Diagnostics.AddCount("unsafe-grok-artifact", 1, "symlinked grok session directory refused")
				continue
			}
			if !sinfo.IsDir() {
				continue
			}
			if *count >= maxSessions {
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional grok sessions skipped")
				return
			}
			*count++
			summaryPath := filepath.Join(sessionDir, "summary.json")
			transcriptPath := filepath.Join(sessionDir, "chat_history.jsonl")
			summaryInfo, summaryOK := inspectRegularFile(summaryPath, opts.Diagnostics, true)
			transcriptInfo, transcriptOK := inspectRegularFile(transcriptPath, opts.Diagnostics, true)
			if !summaryOK || !transcriptOK {
				continue
			}
			if summaryInfo.Size() > maxMetaBytes {
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok session summary exceeds size limit")
				continue
			}
			if transcriptInfo.Size() > maxTranscriptBytes {
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok transcript exceeds size limit")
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
		if parentID == "" || strings.HasPrefix(parentID, ".") {
			continue
		}
		subDir := filepath.Join(bucketDir, parentID, "subagents")
		subInfo, err := os.Lstat(subDir)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-file", 1, "grok subagents directory could not be inspected")
			}
			continue
		}
		if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
			diag.AddCount("unsafe-grok-artifact", 1, "symlinked or non-regular grok subagents directory refused")
			continue
		}
		children, err := os.ReadDir(subDir)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "grok subagents directory could not be read")
			continue
		}
		for _, child := range children {
			childID := strings.TrimSpace(child.Name())
			if childID == "" || strings.HasPrefix(childID, ".") {
				continue
			}
			childDir := filepath.Join(subDir, childID)
			cinfo, err := os.Lstat(childDir)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "grok subagent directory could not be inspected")
				}
				continue
			}
			if cinfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-grok-artifact", 1, "symlinked grok subagent directory refused")
				continue
			}
			if !cinfo.IsDir() {
				continue
			}
			metaPath := filepath.Join(childDir, "meta.json")
			metaInfo, ok := inspectRegularFile(metaPath, diag, true)
			if !ok {
				continue
			}
			if metaInfo.Size() > maxMetaBytes {
				diag.AddCount("parse-limit-reached", 1, "grok subagent meta exceeds size limit")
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
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionID, transcriptPath, started, subAgentID, !isSubagent)

	recordCount := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(transcriptPath, opts.Diagnostics, func(rec map[string]any) bool {
		if recordCount >= maxTranscriptRecords {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional grok transcript records skipped")
			}
			return false
		}
		recordCount++
		consumeNativeRecord(b, rec)
		return true
	})

	usageTurns, usageModel, hasUsage := readUsageFile(
		filepath.Join(sessionDir, "usage.json"), opts.Diagnostics, ended, currentModel,
	)
	for _, t := range usageTurns {
		ended = maxTS(ended, t.TS)
	}
	started, ended = combineBounds(started, ended, b)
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
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" {
		return
	}
	ts := firstNonEmpty(
		tsFromAny(rec["timestamp"]), tsFromAny(rec["ts"]), tsFromAny(rec["time"]),
		tsFromAny(rec["created_at"]), tsFromAny(rec["createdAt"]),
	)
	if ts != "" {
		b.observeTS(ts)
	}
	eventTS := firstNonEmpty(ts, b.eventTS)
	turnID := firstNonEmpty(
		strings.TrimSpace(sources.Str(rec, "id")),
		strings.TrimSpace(sources.Str(rec, "message_id")),
		strings.TrimSpace(sources.Str(rec, "messageId")),
		strings.TrimSpace(sources.Str(rec, "turn_id")),
		strings.TrimSpace(sources.Str(rec, "turnId")),
	)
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
		if promptEligibleGrok(rec) {
			b.scanPromptText(text)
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
			b.addCall(name, callID, grokToolInput(name, call["arguments"]), eventTS, turnID)
		}
	case "tool_result":
		callID := strings.TrimSpace(sources.Str(rec, "tool_call_id"))
		text := grokResultText(rec["content"])
		b.addResult(callID, "", []map[string]any{rec}, text, eventTS, turnID)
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
		b.addCall(name, callID, backendToolInput(name, kind), eventTS, turnID)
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
		if q := tagContent(text, "<user_query>", "</user_query>"); q != "" {
			return q, true
		}
		return text, true
	}
	if q := tagContent(text, "<user_query>", "</user_query>"); q != "" {
		return q, true
	}
	return "", false
}

func promptEligibleGrok(maps ...map[string]any) bool {
	for _, m := range maps {
		if m == nil {
			continue
		}
		if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
			return false
		}
		for _, key := range []string{
			"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
			"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
			"is_auto", "isAuto", "is_automated", "isAutomated",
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
		if v, exists := m["sender"]; exists && v != nil {
			return false
		}
		for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
		}
		for _, key := range []string{"userMessageSource", "user_message_source"} {
			if source := strings.ToLower(strings.TrimSpace(sources.Str(m, key))); source != "" {
				switch source {
				case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
					"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
				default:
					return false
				}
			}
		}
		if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
			switch source {
			case "system", "automation", "automated", "scheduled", "cron", "hook", "tool", "subagent",
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected":
				return false
			}
		}
	}
	return true
}

func stripGrokReminderBlocks(text string) string {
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

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(trimmed))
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

func backendToolInput(name string, kind map[string]any) string {
	if kind == nil {
		return ""
	}
	if action, ok := kind["action"]; ok && action != nil {
		if s := grokToolInput(name, action); s != "" {
			return s
		}
	}
	return grokToolInput(name, kind)
}

// ── usage.json ──────────────────────────────────────────────────────

func readUsageFile(path string, diag *sources.Diagnostics, fallbackTS, fallbackModel string) ([]contract.Turn, string, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("malformed-usage-json", 1, "grok usage metadata could not be inspected")
		}
		return nil, "", false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-grok-artifact", 1, "symlinked or non-regular grok usage metadata refused")
		return nil, "", false
	}
	if info.Size() > maxUsageBytes {
		diag.AddCount("parse-limit-reached", 1, "grok usage metadata exceeds size limit")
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
		limitReported := false
		for i, item := range rawTurns {
			if len(turns) >= maxTurns {
				if !limitReported {
					limitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional grok usage turns skipped")
				}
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
		opts.Diagnostics.AddCount("unreadable-directory", 1, "grok agent-host sessions directory could not be read")
		return
	}
	for _, entry := range entries {
		dirID := strings.TrimSpace(entry.Name())
		if dirID == "" || strings.HasPrefix(dirID, ".") {
			continue
		}
		dir := filepath.Join(root, dirID)
		info, err := os.Lstat(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "grok unified session directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-grok-artifact", 1, "symlinked grok unified session directory refused")
			continue
		}
		if !info.IsDir() {
			continue
		}
		if *count >= maxSessions {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional grok sessions skipped")
			return
		}
		*count++
		metaPath := filepath.Join(dir, "meta.json")
		dbPath := filepath.Join(dir, "session.sqlite")
		metaInfo, metaOK := inspectRegularFile(metaPath, opts.Diagnostics, true)
		dbInfo, dbOK := inspectRegularFile(dbPath, opts.Diagnostics, true)
		if !metaOK || !dbOK {
			continue
		}
		if metaInfo.Size() > maxUnifiedMetaBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok unified session meta exceeds size limit")
			continue
		}
		if dbInfo.Size() > maxUnifiedTotalBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok unified session database exceeds size limit")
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
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "grok unified session database could not be opened")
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
	if err != nil || len(messageIDs) == 0 {
		opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified transcript root is malformed")
		return nil
	}
	if len(messageIDs) > maxUnifiedMessages {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok unified transcript message limit reached")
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
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionIDForEvents, dbPath, created, "", true)

	totalBytes := len(rootRaw)
	for _, id := range messageIDs {
		blob, ok := queryKV(db, "cursorDiskKV", rootBlobIDKey+hex.EncodeToString(id), maxUnifiedBlobBytes)
		if !ok {
			opts.Diagnostics.AddCount("malformed-transcript-record", 1, "grok unified message blob unavailable")
			return nil
		}
		if totalBytes+len(blob) > maxUnifiedTotalBytes {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "grok unified transcript exceeded parser limit")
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
		msgTS := firstNonEmpty(
			tsFromAny(msg["timestamp"]), tsFromAny(msg["ts"]), tsFromAny(msg["time"]),
			tsFromAny(msg["created_at"]), tsFromAny(msg["createdAt"]),
		)
		if msgTS != "" {
			b.observeTS(msgTS)
		}
		eventTS := firstNonEmpty(msgTS, b.eventTS)
		turnID := firstNonEmpty(
			strings.TrimSpace(sources.Str(msg, "id")),
			strings.TrimSpace(sources.Str(msg, "messageId")),
			strings.TrimSpace(sources.Str(msg, "message_id")),
			strings.TrimSpace(sources.Str(msg, "turnId")),
			strings.TrimSpace(sources.Str(msg, "turn_id")),
		)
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
					if promptEligibleGrok(msg, block) {
						b.scanPromptText(text)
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
				b.addCall(name, callID, grokToolInput(name, block["args"]), eventTS, turnID)
			case "tool-result":
				if role != "tool" {
					continue
				}
				name := strings.TrimSpace(sources.Str(block, "toolName"))
				callID := strings.TrimSpace(sources.Str(block, "toolCallId"))
				if name == "" && callID == "" {
					continue
				}
				text := grokResultText(block["result"])
				if text == "" {
					text = grokResultText(block["content"])
				}
				b.addResult(callID, name, []map[string]any{msg, block}, text, eventTS, turnID)
			}
		}
	}
	if !b.sawContent {
		return nil
	}
	created, updated = combineBounds(created, updated, b)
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
	sess := &contract.Session{
		SessionID:         sessionIDForEvents,
		ExternalSessionID: redact.Cap(sessionID, 200),
		Attribution:       opts.Attribution,
		StartedAt:         created,
		EndedAt:           updated,
		Turns:             []contract.Turn{rollup},
		Actions:           nonNilActions(b.actions),
		PromptSecrets:     b.prompts.Hits(),
	}
	parent := firstNonEmpty(
		strings.TrimSpace(sources.Str(meta, "parentSessionId")),
		strings.TrimSpace(sources.Str(meta, "parent_session_id")),
		strings.TrimSpace(sources.Str(manifest, "parentSessionId")),
		strings.TrimSpace(sources.Str(manifest, "parent_session_id")),
	)
	if parent != "" && !strings.EqualFold(parent, sessionID) {
		sess.ParentSessionID = sources.SessionID(slug, parent)
	}
	return sess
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
	name      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type grokPendingResult struct {
	maps   []map[string]any
	text   string
	ts     string
	turnID string
}

type grokOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	decision         string
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledgement  bool
	hasError         bool
	completed        bool
	markerText       string
}

type sessionBuilder struct {
	attr           contract.Attribution
	diag           *sources.Diagnostics
	sessionID      string
	sourcePath     string
	eventTS        string
	subAgentID     string
	scanPrompts    bool
	prompts        *sources.PromptScanner
	actions        []contract.ActionEvent
	calls          map[string]callMeta
	pending        map[string]grokPendingResult
	seenCalls      map[string]bool
	seenResults    map[string]bool
	seq            int
	callSeq        int
	toolCalls      int
	actionLimit    bool
	sawContent     bool
	assistantModel string
	firstTS        time.Time
	lastTS         time.Time
	hasTS          bool
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, sessionID, sourcePath, eventTS, subAgentID string, scanPrompts bool) *sessionBuilder {
	return &sessionBuilder{
		attr:        attr,
		diag:        diag,
		sessionID:   sessionID,
		sourcePath:  sourcePath,
		eventTS:     eventTS,
		subAgentID:  subAgentID,
		scanPrompts: scanPrompts,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		pending:     map[string]grokPendingResult{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
	}
}

func (b *sessionBuilder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *sessionBuilder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.diag.AddCount("parse-limit-reached", 1, "additional grok actions skipped")
}

func (b *sessionBuilder) observeTS(ts string) {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return
	}
	t = t.UTC()
	if !b.hasTS || t.Before(b.firstTS) {
		b.firstTS = t
	}
	if !b.hasTS || t.After(b.lastTS) {
		b.lastTS = t
	}
	b.hasTS = true
}

func (b *sessionBuilder) scanPromptText(text string) {
	if !b.scanPrompts {
		return
	}
	cleaned := strings.TrimSpace(stripGrokReminderBlocks(text))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) || looksLikeRawJSON(cleaned) {
		return
	}
	b.prompts.ScanText(cleaned)
}

func (b *sessionBuilder) addCall(name, callID, rawInput, ts, turnID string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			b.callSeq++
			callID = fmt.Sprintf("grok:call:%d", b.callSeq)
			if !b.seenCalls[strings.ToLower(callID)] {
				break
			}
		}
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	b.sawContent = true
	if ts == "" {
		ts = b.eventTS
	}
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	started, _ := time.Parse(time.RFC3339Nano, ts)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: started.UTC(), hasStart: !started.IsZero(),
	}
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "transcript", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(name, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   b.sourceRef(),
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
}

func (b *sessionBuilder) addResult(callID, fallbackName string, maps []map[string]any, text, ts, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	p := grokPendingResult{maps: maps, text: text, ts: ts, turnID: turnID}
	if meta, ok := b.calls[key]; ok {
		b.emitResult(meta, key, p)
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = p
	}
}

func (b *sessionBuilder) emitResult(meta callMeta, key string, p grokPendingResult) {
	if b.seenResults[key] {
		return
	}
	b.seenResults[key] = true
	b.sawContent = true
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	out := inspectGrokOutcome(p.maps, p.text)
	text := p.text
	if out.markerText != "" {
		if text != "" {
			text += "\n" + out.markerText
		} else {
			text = out.markerText
		}
	}
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lower := strings.ToLower(text)
	if grokContainsAny(lower, []string{
		"the user has declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied",
		"request was rejected", "user denied permission",
	}) {
		out.denied = true
	}
	if grokContainsAny(lower, []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"}) {
		out.timedOut = true
	}
	if grokContainsAny(lower, []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	}) {
		out.cancelled = true
	}
	if grokContainsAny(lower, []string{"background shell started", "moved to background", "running in background", "backgrounded", "command running in background"}) {
		out.background = true
	}
	exit := computeGrokExit(meta.kind, out, text)
	decision := out.decision
	if out.denied {
		decision = "deny"
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := firstNonEmpty(p.ts, b.eventTS)
	turnID := firstNonEmpty(meta.turnID, p.turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "transcript", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(meta.name, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
		Decision:   decision,
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		a.DurationMS = &v
	} else if meta.hasStart {
		if ended, err := time.Parse(time.RFC3339Nano, p.ts); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				a.DurationMS = &v
			}
		}
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func computeGrokExit(kind string, out grokOutcome, text string) *int {
	if out.explicitExit != nil {
		if v := *out.explicitExit; v >= math.MinInt32 && v <= math.MaxInt32 {
			return &v
		}
	}
	if out.denied {
		v := 1
		return &v
	}
	if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledgement {
		return nil
	}
	if kind == "bash" {
		if code, ok := grokExitCodeFromText(text); ok {
			v := code
			return &v
		}
		if grokNoExitAcknowledgement(strings.ToLower(text)) {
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

func grokExitCodeFromText(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && len(trimmed) <= maxResultText {
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
				if raw, ok := m[key]; ok && raw != nil {
					if n, ok := grokInt(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
						return int(n), true
					}
				}
			}
		}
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

func grokNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"terminated without an exit code", "exit code is undefined", "exit status is unknown",
		"unknown exit code", "pending approval", "waiting for approval", "exit code: <undefined",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func grokContainsAny(lower string, markers []string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func inspectGrokOutcome(maps []map[string]any, text string) grokOutcome {
	out := grokOutcome{}
	for _, m := range maps {
		inspectGrokOutcomeMap(m, &out, 0)
	}
	if text != "" {
		if out.markerText == "" {
			if len(text) > maxResultText {
				text = text[:maxResultText]
			}
			out.markerText = text
		} else if len(out.markerText) < maxResultText {
			merged := out.markerText + "\n" + text
			if len(merged) > maxResultText {
				merged = merged[:maxResultText]
			}
			out.markerText = merged
		}
	}
	return out
}

func inspectGrokOutcomeMap(m map[string]any, out *grokOutcome, depth int) {
	if m == nil || depth > 5 {
		return
	}
	for key, raw := range m {
		lk := strings.ToLower(strings.TrimSpace(key))
		if lk == "provideroptions" {
			continue
		}
		switch lk {
		case "diff", "patch", "old_string", "new_string", "oldtext", "newtext", "code",
			"code_content", "new_content", "original_content", "prompt", "arguments", "args",
			"command", "cmd", "raw":
			continue
		case "content", "output", "result", "stdout", "stderr", "message", "text", "reasoning":
			if s := grokResultText(raw); s != "" && lk != "reasoning" {
				if out.markerText == "" {
					if len(s) > maxResultText {
						s = s[:maxResultText]
					}
					out.markerText = s
				} else if len(out.markerText) < maxResultText {
					merged := out.markerText + "\n" + s
					if len(merged) > maxResultText {
						merged = merged[:maxResultText]
					}
					out.markerText = merged
				}
			}
			if lk == "content" && depth < 2 {
				if nested := sources.Sub(m, key); nested != nil {
					inspectGrokOutcomeMap(nested, out, depth+1)
				}
			}
			continue
		}
		switch lk {
		case "exit_code", "exitcode", "exitstatus", "exit_status", "returncode", "return_code", "exit":
			if n, ok := grokInt(raw); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				cv := int(n)
				out.explicitExit = &cv
			}
		case "duration_ms", "durationms", "elapsed_ms", "elapsedms", "elapsed_time_ms", "elapsedtimems",
			"elapsed", "total_duration_ms", "totaldurationms", "duration":
			if n, ok := grokInt(raw); ok && n >= 0 && n <= maxDurationMS {
				dv := n
				out.explicitDuration = &dv
			}
		case "duration_seconds", "durationseconds", "elapsed_seconds", "elapsedseconds", "wall_time_seconds", "walltimeseconds":
			if f, ok := grokFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					out.explicitDuration = &ms
				}
			}
		case "status", "outcome", "state", "terminal_status", "terminalstatus":
			status := ""
			if s, ok := raw.(string); ok {
				status = strings.ToLower(strings.TrimSpace(s))
			} else if sm := grokMap(raw); sm != nil {
				if s, ok := sm["status"].(string); ok {
					status = strings.ToLower(strings.TrimSpace(s))
				}
			}
			switch status {
			case "denied", "rejected", "declined", "blocked", "permission_denied":
				out.denied = true
				out.decision = "deny"
			case "cancelled", "canceled", "interrupted", "aborted":
				out.cancelled = true
			case "timeout", "timed_out", "timedout":
				out.timedOut = true
			case "background", "backgrounded":
				out.background = true
			case "in_progress", "in-progress", "running", "pending", "pending_approval", "queued", "started", "waiting", "awaiting_approval", "acknowledged":
				out.inProgress = true
			case "error", "failed", "failure":
				out.hasError = true
			case "completed", "succeeded", "success", "done":
				out.completed = true
			}
		case "is_error", "iserror", "error", "failure":
			if truthyValue(raw) || grokMap(raw) != nil {
				out.hasError = true
			}
			if s, ok := raw.(string); ok && s != "" {
				appendGrokMarker(out, s)
			}
		case "success":
			if b, ok := raw.(bool); ok && !b {
				out.hasError = true
			}
		case "user_rejected", "userrejected", "user_denied", "userdenied", "denied", "rejected", "permission_denied", "permissiondenied":
			if truthyValue(raw) || grokMap(raw) != nil {
				out.denied = true
				out.decision = "deny"
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if truthyValue(raw) || grokMap(raw) != nil {
				out.cancelled = true
			}
		case "timed_out", "timedout", "timeout":
			if truthyValue(raw) || grokMap(raw) != nil {
				out.timedOut = true
			}
		case "background", "is_background", "isbackground", "backgrounded", "runinbackground", "run_in_background":
			if truthyValue(raw) {
				out.background = true
			}
		case "acknowledgement_type", "acknowledgment_type", "acknowledgementtype", "acknowledgmenttype":
			if strings.TrimSpace(grokAnyString(raw)) != "" {
				out.acknowledgement = true
			}
		case "acknowledgement", "acknowledgment":
			if truthyValue(raw) || grokMap(raw) != nil {
				out.acknowledgement = true
			}
		case "in_progress", "inprogress", "pending":
			if truthyValue(raw) {
				out.inProgress = true
			}
		case "metadata", "tool_user_result", "tooluseresult", "tool_result", "toolresult":
			inspectGrokOutcomeContainer(raw, out, depth+1)
		default:
			if nested := grokMap(raw); nested != nil {
				inspectGrokOutcomeMap(nested, out, depth+1)
			}
		}
	}
}

func appendGrokMarker(out *grokOutcome, text string) {
	if text == "" {
		return
	}
	if out.markerText == "" {
		if len(text) > maxResultText {
			text = text[:maxResultText]
		}
		out.markerText = text
		return
	}
	merged := out.markerText + "\n" + text
	if len(merged) > maxResultText {
		merged = merged[:maxResultText]
	}
	out.markerText = merged
}

func inspectGrokOutcomeContainer(v any, out *grokOutcome, depth int) {
	if v == nil || depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		inspectGrokOutcomeMap(t, out, depth)
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" || len(raw) > maxResultText || !strings.HasPrefix(raw, "{") {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			inspectGrokOutcomeMap(m, out, depth)
		}
	}
}

func grokMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func grokAnyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return ""
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func grokInt(v any) (int64, bool) {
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

func grokFloat(v any) (float64, bool) {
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
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func grokResultText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		if s := sources.Str(t, "text"); s != "" {
			return s
		}
		if s := sources.Str(t, "output"); s != "" {
			return s
		}
		return ""
	case []any:
		var parts []string
		for _, raw := range t {
			if s := grokResultText(raw); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func combineBounds(started, ended string, b *sessionBuilder) (string, string) {
	var minT, maxT time.Time
	add := func(s string) {
		if s == "" {
			return
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return
		}
		t = t.UTC()
		if minT.IsZero() || t.Before(minT) {
			minT = t
		}
		if maxT.IsZero() || t.After(maxT) {
			maxT = t
		}
	}
	add(started)
	add(ended)
	if b != nil && b.hasTS {
		add(b.firstTS.Format(time.RFC3339Nano))
		add(b.lastTS.Format(time.RFC3339Nano))
	}
	if minT.IsZero() {
		return started, ended
	}
	return minT.Format(time.RFC3339Nano), maxT.Format(time.RFC3339Nano)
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

var (
	grokCommandKeys = []string{
		"command", "cmd", "commandline", "commandLine", "command_line", "script",
		"shellcommand", "shell_command", "argv", "commandText", "command_text",
	}
	grokPathKeys = []string{
		"targetfile", "targetFile", "target_file", "target_file_uri", "targetFileUri",
		"filepath", "filePath", "file_path", "path", "paths", "file", "filename",
		"absolutePath", "absolute_path", "absolutepath", "directoryPath", "directory_path",
		"directorypath", "directory", "dir", "resource_uri", "resourceUri",
	}
	grokURLKeys   = []string{"url", "Url", "URI", "uri", "endpoint", "link"}
	grokQueryKeys = []string{
		"query", "queries", "q", "search_query", "searchQuery", "searchquery", "search_term",
		"searchTerm", "pattern", "patterns", "regex", "regexpattern", "regexPattern",
		"glob", "glob_pattern", "globPattern", "include", "description", "question",
		"questionnaire", "title", "name",
	}
	grokMCPSafeKeys = []string{
		"query", "queries", "q", "search_term", "searchTerm", "path", "paths",
		"file_path", "filePath", "url", "uri", "pattern", "patterns", "regex",
		"glob", "description", "name", "id", "title", "target", "command", "cmd",
		"cwd", "workdir", "directory", "mode", "resource", "resource_uri",
		"operation", "skill", "server", "serverName", "tool", "tool_name", "toolName",
		"document_id", "documentId", "domain",
	}
	grokSafeInputKeys = []string{
		"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
		"working_directory", "workingDirectory", "cwd", "workdir", "directory",
		"path", "paths", "file_path", "filePath", "target_file", "targetFile",
		"absolute_path", "absolutePath", "url", "uri", "query", "queries", "q",
		"search_term", "searchTerm", "pattern", "patterns", "regex", "include", "glob",
		"description", "name", "title", "id", "target", "agent_type", "agentType",
		"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
		"toolName", "resource", "resource_uri", "skill", "skill_name", "mode",
		"operation", "question", "questionnaire", "questions", "task_id", "taskId",
		"session_id", "shell_id", "artifact_id", "document_id", "documentId",
	}
)

func grokArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return nil, ""
		}
		if strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "\"") {
			var parsed any
			if json.Unmarshal([]byte(raw), &parsed) != nil {
				return nil, ""
			}
			switch p := parsed.(type) {
			case map[string]any:
				return p, ""
			case string:
				return nil, strings.TrimSpace(p)
			default:
				return nil, ""
			}
		}
		return nil, raw
	}
	return nil, ""
}

func grokScalarValue(v any) string {
	switch t := v.(type) {
	case string:
		return grokScalarString(t)
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t != math.Trunc(t) {
			return ""
		}
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case json.Number:
		return strings.TrimSpace(t.String())
	case []any:
		for _, item := range t {
			if s := grokScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func grokFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := grokScalarValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func grokCommandValue(v any) string {
	switch c := v.(type) {
	case string:
		return grokScalarString(c)
	case []any:
		var parts []string
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				parts = append(parts, item)
			case map[string]any:
				if s := firstNonEmpty(sources.Str(item, "command"), sources.Str(item, "value"), sources.Str(item, "text")); s != "" {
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
			base := strings.ToLower(filepath.Base(strings.TrimSpace(parts[0])))
			switch base {
			case "bash", "sh", "zsh", "fish", "dash", "ksh":
				for i := 1; i < len(parts)-1; i++ {
					p := strings.TrimSpace(parts[i])
					if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
						return strings.Join(parts[i+1:], " ")
					}
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func grokPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func grokPatchPath(args map[string]any) string {
	if args == nil {
		return ""
	}
	if p := grokFirstScalar(args, grokPathKeys...); p != "" {
		return p
	}
	for _, key := range []string{"patch", "patchText", "patch_text", "patchContent", "patch_content", "input", "diff"} {
		text, ok := args[key].(string)
		if !ok {
			continue
		}
		if p := grokPatchHeaderPath(text); p != "" {
			return p
		}
	}
	return ""
}

func grokIsPatchTool(lower string) bool {
	return lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch")
}

func grokIsCommandTool(lower, norm string) bool {
	if norm == "bash" {
		return true
	}
	switch lower {
	case "run_terminal_cmd", "run_command", "bash", "shell", "terminal", "execute_command",
		"exec", "execute", "run", "script", "shell_command":
		return true
	}
	return strings.Contains(lower, "terminal") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "bash")
}

func grokIsMCPTool(lower, norm string) bool {
	return strings.HasPrefix(lower, "mcp__") || lower == "mcp" || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp:") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(norm, "mcp__")
}

func grokIsReadTool(lower string) bool {
	if strings.Contains(lower, "read") || strings.Contains(lower, "view") || lower == "cat" {
		return true
	}
	return lower == "readlints" || lower == "read_lints"
}

func grokRawScalarAllowed(lower, norm string) bool {
	return grokIsCommandTool(lower, norm) || grokIsPatchTool(lower) || grokIsMCPTool(lower, norm) ||
		grokIsReadTool(lower) || strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "list") ||
		strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "url") || lower == "find" || lower == "ls"
}

func grokToolInput(toolName string, v any) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	norm := strings.ToLower(classifyToolName(toolName))
	args, rawString := grokArgsMap(v)
	if grokIsPatchTool(lower) {
		if args != nil {
			return grokPatchPath(args)
		}
		return grokPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if grokRawScalarAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	if grokIsMCPTool(lower, norm) {
		return grokMCPInput(args)
	}
	if grokIsCommandTool(lower, norm) {
		for _, key := range grokCommandKeys {
			if val, ok := args[key]; ok {
				if s := grokCommandValue(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	get := func(keys ...string) string { return grokFirstScalar(args, keys...) }
	switch {
	case strings.Contains(lower, "web") || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") ||
		strings.Contains(lower, "browse") || strings.Contains(lower, "open_page"):
		if strings.Contains(lower, "search") || strings.Contains(lower, "x_search") {
			if s := get("query", "queries", "q", "search_query", "searchQuery", "search_term", "searchTerm", "url", "uri"); s != "" {
				return s
			}
		}
		if s := get("url", "Url", "uri", "URI", "query", "queries", "q", "search_term", "searchTerm"); s != "" {
			return s
		}
		return ""
	case grokIsReadTool(lower):
		if s := get(grokPathKeys...); s != "" {
			return s
		}
		return get("uri", "url", "symbol", "query", "name")
	case strings.Contains(lower, "write") || strings.Contains(lower, "create_file") || strings.Contains(lower, "save_file"):
		return get(grokPathKeys...)
	case strings.Contains(lower, "edit") || strings.Contains(lower, "replace") || strings.Contains(lower, "patch"):
		if p := grokPatchPath(args); p != "" {
			return p
		}
		return get(grokPathKeys...)
	case strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "find") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "list") || lower == "ls":
		if strings.Contains(lower, "glob") || strings.Contains(lower, "list") || lower == "ls" || strings.Contains(lower, "find") {
			if s := get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path", "directory", "dir"); s != "" {
				return s
			}
		}
		return get("pattern", "patterns", "query", "queries", "regex", "regexpattern", "regexPattern",
			"include", "glob", "search_term", "searchTerm", "path", "paths", "directory", "dir")
	case strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	case strings.Contains(lower, "question") || strings.Contains(lower, "ask"):
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(sources.Str(q, "question"), sources.Str(q, "title"), sources.Str(q, "name")); s != "" {
						return s
					}
				}
			}
		}
		return get("questionnaire", "question", "title", "name", "description")
	case strings.Contains(lower, "skill"):
		return get("skill", "skill_name", "skillName", "name", "title")
	}
	if s := get(grokSafeInputKeys...); s != "" {
		return s
	}
	return ""
}

func grokMCPInput(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range grokMCPSafeKeys {
		if s := grokScalarValue(m[key]); s != "" {
			return s
		}
	}
	for _, container := range []string{"arguments", "args", "params", "input", "parameters"} {
		if nested, _ := grokArgsMap(m[container]); nested != nil {
			for _, key := range grokMCPSafeKeys {
				if s := grokScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

// grokArgsInput retains the legacy generic scalar extractor used by helpers;
// it never falls back to raw JSON marshaling.
func grokArgsInput(v any) string {
	return grokToolInput("", v)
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
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<local-command", "[request interrupted",
		"<environment_context", "<environment_details", "<user_info", "<rules>",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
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
			return tsFromEpochFloat(f)
		}
		return ""
	case float64:
		return tsFromEpochFloat(t)
	case int64:
		if t <= 0 {
			return ""
		}
		return tsFromMillis(t)
	case int:
		if t <= 0 {
			return ""
		}
		return tsFromMillis(int64(t))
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

func tsFromEpochFloat(t float64) string {
	if math.IsNaN(t) || math.IsInf(t, 0) || t <= 0 {
		return ""
	}
	switch {
	case t >= 1e17:
		return time.Unix(0, int64(math.Round(t))).UTC().Format(time.RFC3339Nano)
	case t >= 1e14:
		return time.Unix(0, int64(math.Round(t*1000))).UTC().Format(time.RFC3339Nano)
	case t >= 1e11:
		return time.UnixMilli(int64(math.Round(t))).UTC().Format(time.RFC3339Nano)
	default:
		sec, frac := math.Modf(t)
		nsec := int64(math.Round(frac * 1e9))
		nsec = int64(math.Round(float64(nsec)/1000)) * 1000
		return time.Unix(int64(sec), nsec).UTC().Format(time.RFC3339Nano)
	}
}

func tsFromMillis(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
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
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errA == nil && errB == nil {
		if !tb.After(ta) {
			return a
		}
		return b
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
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
