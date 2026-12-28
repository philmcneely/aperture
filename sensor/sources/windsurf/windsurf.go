// Package windsurf reads Windsurf Cascade JSONL transcripts written by the
// post_cascade_response_with_transcript hook under
// ~/.windsurf/transcripts/<trajectory-id>.jsonl (with a legacy-style
// ~/.codeium/windsurf/transcripts fallback).
//
// Each transcript line is a JSON object with type/status fields plus a
// type-specific payload (the payload key may differ from the type, e.g.
// grep_search_v2 carries a grep_search payload, and run_command may carry a
// command_execution payload). Payloads cover dialogue records (user_input,
// planner_response), planner tool_calls arrays, code_action writes, and
// observed Cascade steps (run_command/command_action, view_file,
// list_directory, grep_search/grep_search_v2, find, read_url_content,
// search_web, mcp_tool/mcp_tool_use, command_status, etc.). The transcript
// carries no verified token counters, so each session emits one rollup turn
// (with model/provider metadata and tool-call count).
//
// Prompt-secret scanning is limited to genuine visible human user_input
// prompts in root sessions: injected rule text (rules_applied), hidden/
// visibility-tagged/synthetic messages, hook records, inter-agent sender
// messages, non-human automation/system sources, tool results, planner
// responses, code/file contents, command output, search results, and
// injected XML/reminder blocks are never scanned or emitted. User tool calls
// become classified actions with native or synthesized deduped call IDs,
// artifact provenance/TurnID, safe scalar inputs only (commands/argv reduced
// for shell -lc, paths/URIs, patterns/queries/URLs, descriptions, AskUser
// questions, patch header paths, safe MCP scalars; never file contents,
// code_content/new_content, edit old/new text, prompts, metadata bodies, or
// outputs), structured step/result outcomes (explicit exit/duration, bash
// exit-code text fallback, foreground success 0, errors/denials 1,
// cancelled/timeout/background acknowledgements without invented exits,
// Decision deny, explicit durations over timestamp deltas), paired
// tool_result/command_status actions, provenance, and bounded content-free
// diagnostics. Symlinked/non-regular roots and transcripts are refused.
// Encrypted ~/.codeium/windsurf/cascade/*.pb stores and state.vscdb are
// intentionally not decoded.
package windsurf

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "windsurf"

const (
	maxSessions        = 2000
	maxActions         = 5000
	maxTranscriptBytes = 64 * 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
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
		"open_files", "workspace", "warnings",
	}

	stepMetadataKeys = map[string]bool{
		"type": true, "status": true, "timestamp": true, "time": true, "ts": true,
		"created_at": true, "createdat": true, "completed_at": true, "completedat": true,
		"started_at": true, "startedat": true, "updated_at": true, "updatedat": true,
		"model": true, "model_id": true, "modelid": true, "model_name": true,
		"modelname": true, "model_provider": true, "modelprovider": true, "provider": true,
		"trajectory_id": true, "trajectoryid": true, "execution_id": true, "executionid": true,
		"event_id": true, "eventid": true, "id": true, "schema_version": true,
		"schemaversion": true, "sensitive_content_warning": true, "sensitivecontentwarning": true,
		"user_rejected": true, "userrejected": true, "exit_code": true, "exitcode": true,
		"acknowledgement_type": true, "acknowledgementtype": true,
		"duration_ms": true, "durationms": true, "error": true, "is_error": true,
		"agent_action_name": true, "tool_info": true, "metadata": true,
		"output": true, "result": true, "usage": true, "tool_result": true,
		"toolresult": true, "tool_use_result": true, "tooluseresult": true,
	}

	pathKeys = []string{
		"path", "paths", "file_path", "filePath", "target_file", "targetFile",
		"target_file_uri", "targetFileUri", "absolute_path_uri", "absolutePathUri",
		"directory_path_uri", "directoryPathUri", "search_path_uri", "searchPathUri",
		"search_path", "searchPath", "search_directory", "searchDirectory",
		"filename", "file", "target_path", "targetPath", "directory", "dir",
		"resource_uri", "resourceUri",
	}

	genericSafeInputKeys = []string{
		"command", "cmd", "path", "paths", "file_path", "filePath", "target_file_uri",
		"absolute_path_uri", "directory_path_uri", "directory", "dir", "url", "uri",
		"query", "pattern", "patterns", "glob", "regex", "description", "name", "title",
		"id", "target", "server_name", "serverName", "resource", "resource_uri",
		"operation", "skill", "document_id", "documentId", "search_term", "searchTerm",
		"cwd", "workdir", "mode", "agent_type", "agentType", "subagent_type",
		"subagentType",
	}

	mcpSafeKeys = []string{
		"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
		"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
		"name", "id", "title", "target", "command", "cmd", "cwd", "workdir", "directory",
		"mode", "resource", "resource_uri", "operation", "skill", "document_id",
		"documentId", "domain",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("windsurf.transcripts") {
		if realWindsurfDir(root) {
			return true
		}
	}
	return false
}

func realWindsurfDir(path string) bool {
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
	count := 0
	for _, root := range paths.ResolveAll("windsurf.transcripts") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "windsurf transcripts directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-windsurf-artifact", 1, "symlinked or non-regular windsurf transcripts root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "windsurf transcripts directory could not be read")
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			extID := strings.TrimSpace(strings.TrimSuffix(name, filepath.Ext(name)))
			if extID == "" || strings.HasPrefix(extID, ".") {
				continue
			}
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			if count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional windsurf transcripts skipped")
				diag.AddCount("parse-limit-reached", 1, "additional windsurf transcripts skipped")
				return out, nil
			}
			count++
			fp := filepath.Join(root, name)
			finfo, err := os.Lstat(fp)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-file", 1, "windsurf transcript could not be inspected")
				}
				continue
			}
			if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
				diag.AddCount("unsafe-windsurf-artifact", 1, "symlinked or non-regular windsurf transcript refused")
				continue
			}
			if finfo.Size() > maxTranscriptBytes {
				diag.AddCount("parse-limit-reached", 1, "windsurf transcript exceeds size limit")
				continue
			}
			sess := parseTranscript(fp, extID, opts)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, *sess)
		}
	}
	return out, nil
}

type callMeta struct {
	name      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type parser struct {
	attr       contract.Attribution
	diag       *sources.Diagnostics
	sessionID  string
	extID      string
	sourcePath string
	fileTS     string
	fileTime   time.Time
	prompts    *sources.PromptScanner
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	cmdAliases map[string]string
	seenCalls  map[string]bool
	seenResult map[string]bool
	lastCall   callMeta
	startTime  time.Time
	endTime    time.Time
	hasTS      bool
	lastTime   time.Time
	lastTS     string
	model      string
	provider   string
	lineSeq    int
	seq        int
	callSeq    int
	toolCalls  int
	sawContent bool
	sawRecord  bool
	sawLine    bool
	actionCap  bool
}

func parseTranscript(fp, externalID string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	if diag == nil {
		diag = sources.NewDiagnostics()
	}
	fileTime := time.Time{}
	fileTS := ""
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTime = time.UnixMilli(ms).UTC()
		fileTS = fileTime.Format(time.RFC3339Nano)
	}
	p := &parser{
		attr:       opts.Attribution,
		diag:       diag,
		sessionID:  sources.SessionID(slug, externalID),
		extID:      externalID,
		sourcePath: fp,
		fileTS:     fileTS,
		fileTime:   fileTime,
		prompts:    sources.NewPromptScanner(),
		calls:      map[string]callMeta{},
		cmdAliases: map[string]string{},
		seenCalls:  map[string]bool{},
		seenResult: map[string]bool{},
	}
	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		p.consume(rec)
		return true
	})
	return p.finalize()
}

func (p *parser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *parser) reportActionLimit() {
	if p.actionCap {
		return
	}
	p.actionCap = true
	p.diag.AddCount("parse-limit-reached", 1, "additional windsurf actions skipped")
}

func (p *parser) consume(rec map[string]any) {
	p.lineSeq++
	p.sawLine = true
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" {
		return
	}
	p.sawRecord = true
	data, nested := stepData(rec, typ)
	if data == nil {
		data = map[string]any{}
	}
	if model := extractModel(rec, data); model != "" {
		p.model = model
	}
	if provider := extractProvider(rec, data); provider != "" {
		p.provider = provider
	}
	recordTime, ts, hasTime := p.observeTime(rec, data)
	if !hasTime {
		recordTime = p.lastTime
		ts = firstNonEmpty(p.lastTS, p.fileTS)
	}
	eventTS := firstNonEmpty(ts, p.lastTS, p.fileTS)
	turnID := stepTurnID(rec)

	switch {
	case isUserInputType(typ):
		p.consumeUserInput(rec, data)
	case typ == "planner_response" || strings.Contains(typ, "planner_response"):
		p.consumePlannerResponse(rec, data, nested, recordTime, eventTS, turnID)
	case typ == "command_status":
		p.consumeCommandStatus(rec, data, recordTime, eventTS, turnID)
	case isToolResultType(typ, data):
		p.consumeToolResult(rec, data, recordTime, eventTS, turnID)
	case typ == "code_action" || strings.Contains(typ, "code_action"):
		p.consumeCodeAction(typ, rec, data, recordTime, eventTS, turnID)
	case typ == "todo_list" || typ == "checkpoint" || typ == "file-history-snapshot" ||
		typ == "hook_progress" || typ == "error" || typ == "system_message" || typ == "system_prompt":
		// Bookkeeping/non-action state; contents are never emitted or scanned.
	default:
		p.consumeGenericAction(typ, rec, data, recordTime, eventTS, turnID)
	}
}

func stepData(rec map[string]any, typ string) (map[string]any, bool) {
	if v, ok := rec[typ]; ok {
		if m, ok := v.(map[string]any); ok {
			return m, true
		}
	}
	for _, alias := range stepPayloadAliases(typ) {
		if v, ok := rec[alias]; ok {
			if m, ok := v.(map[string]any); ok {
				return m, true
			}
		}
	}
	if v, ok := rec["step"]; ok {
		if m, ok := v.(map[string]any); ok {
			return m, true
		}
	}
	var candidate map[string]any
	matches := 0
	for k, v := range rec {
		if stepMetadataKeys[strings.ToLower(k)] {
			continue
		}
		if m, ok := v.(map[string]any); ok {
			candidate = m
			matches++
		}
	}
	if matches == 1 {
		return candidate, true
	}
	return rec, false
}

func stepPayloadAliases(typ string) []string {
	var out []string
	switch typ {
	case "grep_search_v2", "grep_search":
		out = append(out, "grep_search")
	case "run_command", "rerun_command":
		out = append(out, "command_execution")
	case "command_action":
		out = append(out, "command_execution")
	case "mcp_tool":
		out = append(out, "mcp_tool_use")
	case "mcp_tool_use":
		out = append(out, "mcp_tool")
	case "view_file_outline":
		out = append(out, "view_file")
	}
	if base := trimVersionSuffix(typ); base != typ && base != "" {
		out = append(out, base)
	}
	return out
}

func trimVersionSuffix(typ string) string {
	i := strings.LastIndex(typ, "_v")
	if i <= 0 || i+2 >= len(typ) {
		return typ
	}
	for _, r := range typ[i+2:] {
		if r < '0' || r > '9' {
			return typ
		}
	}
	return typ[:i]
}

func (p *parser) observeTime(rec, data map[string]any) (time.Time, string, bool) {
	sourcesList := []map[string]any{
		rec, data, sources.Sub(rec, "metadata"), sources.Sub(data, "metadata"),
	}
	for _, m := range sourcesList {
		if m == nil {
			continue
		}
		for _, key := range []string{"timestamp", "created_at", "createdAt", "time", "ts", "completed_at", "completedAt", "started_at", "startedAt"} {
			if v, ok := m[key]; ok {
				if t, ok := parseTimestamp(v); ok {
					ts := t.UTC().Format(time.RFC3339Nano)
					if !p.hasTS || t.Before(p.startTime) {
						p.startTime = t
					}
					if !p.hasTS || t.After(p.endTime) {
						p.endTime = t
					}
					p.hasTS = true
					p.lastTime = t
					p.lastTS = ts
					return t, ts, true
				}
			}
		}
	}
	return time.Time{}, "", false
}

func parseTimestamp(v any) (time.Time, bool) {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UTC(), true
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			return epochTime(n)
		}
	case float64:
		return epochTime(t)
	case int:
		return epochTime(float64(t))
	case int64:
		return epochInt(t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return epochInt(i)
		}
		if f, err := t.Float64(); err == nil {
			return epochTime(f)
		}
	}
	return time.Time{}, false
}

func epochInt(n int64) (time.Time, bool) {
	if n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		return time.Unix(0, n).UTC(), true
	case n >= 1e14:
		return time.Unix(0, n*int64(time.Microsecond)).UTC(), true
	case n >= 1e12:
		return time.UnixMilli(n).UTC(), true
	default:
		return time.Unix(n, 0).UTC(), true
	}
}

func epochTime(n float64) (time.Time, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		return time.Unix(0, int64(n)).UTC(), true
	case n >= 1e14:
		return time.Unix(0, int64(n)*int64(time.Microsecond)).UTC(), true
	case n >= 1e12:
		return time.UnixMilli(int64(n)).UTC(), true
	default:
		sec := int64(n)
		nsec := int64((n - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	}
}

func isUserInputType(typ string) bool {
	return typ == "user_input" || typ == "user_message" ||
		strings.Contains(typ, "user_input") || strings.Contains(typ, "user_message")
}

func isToolResultType(typ string, data map[string]any) bool {
	if strings.Contains(typ, "tool_result") || strings.Contains(typ, "tool_call_result") || typ == "result" {
		return true
	}
	if strings.HasSuffix(typ, "_result") || strings.HasSuffix(typ, "result") {
		if firstText(data, "tool_call_id", "toolCallId", "call_id", "callId") != "" ||
			firstText(data, "tool_name", "toolName", "name") != "" {
			return true
		}
	}
	return false
}

func extractModel(rec, data map[string]any) string {
	for _, m := range []map[string]any{rec, data, sources.Sub(rec, "metadata"), sources.Sub(data, "metadata")} {
		if m == nil {
			continue
		}
		for _, key := range []string{"model", "model_id", "modelId", "model_name", "modelName", "selected_model", "selectedModel"} {
			v, ok := m[key]
			if !ok || v == nil {
				continue
			}
			switch x := v.(type) {
			case string:
				if s := strings.TrimSpace(x); s != "" {
					return s
				}
			case map[string]any:
				if s := firstText(x, "name", "id", "slug", "model", "model_name", "modelName"); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func extractProvider(rec, data map[string]any) string {
	for _, m := range []map[string]any{rec, data, sources.Sub(rec, "metadata"), sources.Sub(data, "metadata")} {
		if m == nil {
			continue
		}
		for _, key := range []string{"provider", "model_provider", "modelProvider"} {
			if s := firstText(m, key); s != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func stepTurnID(rec map[string]any) string {
	if rec == nil {
		return ""
	}
	return firstText(rec, "event_id", "eventId", "execution_id", "executionId", "id")
}

// ── prompt gating ────────────────────────────────────────────────────

func (p *parser) consumeUserInput(rec, data map[string]any) {
	parts := promptPartsFrom(data)
	if len(parts) == 0 {
		parts = promptPartsFrom(rec)
	}
	hasPrompt := false
	for _, part := range parts {
		if strings.TrimSpace(part) != "" {
			hasPrompt = true
			break
		}
	}
	if !hasPrompt {
		return
	}
	p.sawContent = true
	if !promptEligible(rec, data) {
		return
	}
	for _, part := range parts {
		cleaned := strings.TrimSpace(stripReminderBlocks(part))
		if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) {
			continue
		}
		p.prompts.ScanText(cleaned)
	}
}

func promptPartsFrom(m map[string]any) []string {
	if m == nil {
		return nil
	}
	for _, key := range []string{
		"user_response", "userResponse", "user_input", "userInput", "prompt", "text",
		"message", "content", "query", "user_prompt", "userPrompt",
	} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		if parts := promptTextParts(v); len(parts) > 0 {
			return parts
		}
	}
	return nil
}

func promptTextParts(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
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
		for _, key := range []string{"text", "content"} {
			if s := sources.Str(x, key); strings.TrimSpace(s) != "" {
				return []string{s}
			}
		}
	}
	return nil
}

func promptEligible(rec, data map[string]any) bool {
	for _, m := range []map[string]any{rec, data} {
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
		if strings.TrimSpace(sources.Str(m, "hookEventName")) != "" ||
			strings.TrimSpace(sources.Str(m, "hookStatus")) != "" {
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
				"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
				"context", "wiki", "readiness", "injected":
				return false
			}
		}
	}
	return true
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
	for _, prefix := range []string{"<system-reminder", "<system_reminder", "<local-command", "[request interrupted"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// ── dialogue / step routing ─────────────────────────────────────────

func (p *parser) consumePlannerResponse(rec, data map[string]any, nested bool, recordTime time.Time, eventTS, turnID string) {
	if firstText(data, "response", "text", "message", "content") != "" {
		p.sawContent = true
	}
	p.consumeToolCallArrays(data, recordTime, eventTS, turnID)
	if nested && hasToolCallKeys(rec) && !sameMap(rec, data) {
		p.consumeToolCallArrays(rec, recordTime, eventTS, turnID)
	}
}

func hasToolCallKeys(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{"tool_calls", "toolCalls", "tool_call", "toolCall"} {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func (p *parser) consumeToolCallArrays(m map[string]any, recordTime time.Time, eventTS, turnID string) {
	for _, key := range []string{"tool_calls", "toolCalls", "tool_call", "toolCall"} {
		raw, ok := m[key]
		if !ok || raw == nil {
			continue
		}
		var arr []any
		switch v := raw.(type) {
		case []any:
			arr = v
		case map[string]any:
			arr = []any{v}
		default:
			if strings.HasSuffix(key, "s") {
				p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool_calls field is not an array")
			}
			continue
		}
		for _, item := range arr {
			call, ok := item.(map[string]any)
			if !ok {
				p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool call entry is not an object")
				continue
			}
			name := firstText(call, "name", "tool_name", "toolName")
			rawArgs := firstPresent(call, "argumentsJson", "argumentsJSON", "arguments_json",
				"argsJson", "args_json", "arguments", "args", "input", "parameters", "params")
			if fn := subMap(call, "function"); fn != nil {
				if name == "" {
					name = firstText(fn, "name", "tool_name", "toolName")
				}
				if rawArgs == nil {
					rawArgs = firstPresent(fn, "arguments", "argumentsJson", "args", "input", "parameters", "params")
				}
			}
			if name == "" {
				p.diag.AddCount("malformed-tool-calls", 1, "windsurf tool call missing name")
				continue
			}
			name = resolveMCPCallToolName(name, rawArgs, call)
			callID := firstText(call, "call_id", "callId", "id", "tool_call_id", "toolCallId", "command_id", "commandId")
			cmdID := firstText(call, "command_id", "commandId")
			input := argsInput(rawArgs, name)
			kind := classifiedKind(name)
			mode := outcomeTextAction
			if kind == "bash" {
				mode = outcomeTextCommand
			}
			outcome := inspectWindsurfOutcome(call, nil, mode)
			key, ok := p.addCall(call, name, callID, input, recordTime, eventTS, turnID, outcome)
			if ok && cmdID != "" {
				p.registerCmdAlias(cmdID, key)
			}
		}
	}
}

func (p *parser) consumeCodeAction(typ string, rec, data map[string]any, recordTime time.Time, eventTS, turnID string) {
	path := firstScalar(data, pathKeys...)
	if path == "" {
		if spec := subMap(data, "action_spec", "actionSpec"); spec != nil {
			path = firstScalar(spec, pathKeys...)
		}
	}
	if path == "" {
		path = firstScalar(rec, pathKeys...)
	}
	callID := firstText(data, "id", "call_id", "callId", "tool_call_id", "toolCallId", "command_id", "commandId")
	if callID == "" {
		callID = firstText(rec, "id", "call_id", "callId", "tool_call_id", "toolCallId")
	}
	p.sawContent = true
	outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
	p.addCall(rec, typ, callID, path, recordTime, eventTS, turnID, outcome)
}

func (p *parser) consumeCommandStatus(rec, data map[string]any, recordTime time.Time, eventTS, turnID string) {
	commandID := firstText(data, "command_id", "commandId")
	if commandID == "" {
		commandID = firstText(rec, "command_id", "commandId")
	}
	if commandID == "" {
		p.diag.AddCount("malformed-tool-result", 1, "windsurf command_status missing command id")
		return
	}
	p.addResult(rec, data, commandID, recordTime, eventTS, turnID)
}

func (p *parser) consumeToolResult(rec, data map[string]any, recordTime time.Time, eventTS, turnID string) {
	callID := firstText(data, "tool_call_id", "toolCallId", "call_id", "callId", "command_id", "commandId", "id")
	if callID == "" {
		callID = firstText(rec, "tool_call_id", "toolCallId", "call_id", "callId", "command_id", "commandId")
	}
	p.addResult(rec, data, callID, recordTime, eventTS, turnID)
}

func (p *parser) consumeGenericAction(typ string, rec, data map[string]any, recordTime time.Time, eventTS, turnID string) {
	lower := strings.ToLower(strings.TrimSpace(typ))
	known := isKnownActionType(lower)
	callID := firstText(data, "tool_call_id", "toolCallId", "call_id", "callId", "command_id", "commandId", "id")
	if callID == "" {
		callID = firstText(rec, "tool_call_id", "toolCallId", "call_id", "callId", "command_id", "commandId")
	}
	cmdID := firstText(data, "command_id", "commandId")
	if cmdID == "" {
		cmdID = firstText(rec, "command_id", "commandId")
	}

	// MCP tool steps (including mcp_tool/mcp_tool_use and synthetic MCP tool names).
	if isMCPStep(typ, data) {
		name, input := mcpStepNameInput(typ, rec, data)
		if name != "" {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
			key, ok := p.addCall(rec, name, callID, input, recordTime, eventTS, turnID, outcome)
			if ok && cmdID != "" {
				p.registerCmdAlias(cmdID, key)
			}
			return
		}
	}

	// Generic tool_call/tool_use records carrying a tool name.
	if isGenericToolStep(typ, data) {
		name := firstText(data, "tool_name", "toolName", "name")
		if name == "" {
			name = typ
		}
		rawArgs := firstPresent(data, "argumentsJson", "argumentsJSON", "arguments_json",
			"argsJson", "args_json", "arguments", "args", "input", "parameters", "params")
		input := argsInput(rawArgs, name)
		if input == "" {
			input = firstScalar(data, "command", "command_line", "commandLine", "path", "file_path",
				"filePath", "url", "query", "pattern", "description")
		}
		if input != "" || known || strings.Contains(lower, "mcp") ||
			strings.Contains(lower, "tool_") || strings.Contains(lower, "tool_call") ||
			strings.Contains(lower, "tool_use") {
			kind := classifiedKind(name)
			mode := outcomeTextAction
			if kind == "bash" {
				mode = outcomeTextCommand
			}
			outcome := inspectWindsurfOutcome(rec, data, mode)
			key, ok := p.addCall(rec, name, callID, input, recordTime, eventTS, turnID, outcome)
			if ok && cmdID != "" {
				p.registerCmdAlias(cmdID, key)
			}
			return
		}
	}

	// Commands.
	if isCommandStep(lower, data) {
		command := commandInput(data)
		if command == "" && lower == "send_command_input" {
			command = firstScalar(data, "input", "text", "command_input", "commandInput")
		}
		if command != "" || known {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextCommand)
			key, ok := p.addCall(rec, typ, callID, command, recordTime, eventTS, turnID, outcome)
			if ok && cmdID != "" {
				p.registerCmdAlias(cmdID, key)
			}
			return
		}
	}

	// Web/fetch/search_web steps.
	if isWebStep(lower, data) {
		input := firstScalar(data, "url", "Url", "URI", "uri", "query", "q",
			"search_query", "searchQuery", "search_term", "searchTerm")
		if input == "" {
			input = firstScalar(rec, "url", "Url", "uri", "query")
		}
		if input != "" || known {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
			p.addCall(rec, typ, callID, input, recordTime, eventTS, turnID, outcome)
			return
		}
	}

	// Directory/list/search/grep/find steps.
	if isListStep(lower) || isSearchStep(lower, data) {
		input := firstScalar(data, "query", "queries", "pattern", "patterns", "regex",
			"search_term", "searchTerm", "glob", "include", "path", "paths", "directory",
			"dir", "directory_path_uri", "directoryPathUri", "search_path_uri",
			"searchPathUri", "search_path", "searchPath", "search_directory",
			"searchDirectory", "server_name", "serverName")
		if input == "" {
			input = firstScalar(rec, "query", "pattern", "path", "url")
		}
		if input != "" || known {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
			p.addCall(rec, typ, callID, input, recordTime, eventTS, turnID, outcome)
			return
		}
	}

	// Ask-user steps (question text only; never prompts/context).
	if isAskStep(lower) {
		input := firstScalar(data, "question", "questionnaire", "title", "name")
		if input != "" || known {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
			p.addCall(rec, typ, callID, input, recordTime, eventTS, turnID, outcome)
			return
		}
	}

	// File/read/write/edit/view/delete/patch steps.
	if isFileStep(lower, data) {
		var input string
		if isEditLike(lower) {
			input = patchPath(data)
		}
		if input == "" {
			input = firstScalar(data, pathKeys...)
		}
		if input == "" {
			input = firstScalar(rec, pathKeys...)
		}
		if input == "" {
			input = firstScalar(data, "document_id", "documentId")
		}
		if input == "" {
			input = firstScalar(data, "uri", "url")
		}
		if input != "" || known {
			outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
			p.addCall(rec, typ, callID, input, recordTime, eventTS, turnID, outcome)
			return
		}
	}

	// Known action step types with no safe scalar input still emit an action
	// (e.g., content-only write attempts or terminal reads) without content.
	if known {
		outcome := inspectWindsurfOutcome(rec, data, outcomeTextAction)
		p.addCall(rec, typ, callID, "", recordTime, eventTS, turnID, outcome)
	}
}

// ── action/result construction ──────────────────────────────────────

func classifiedKind(name string) string {
	kind, _, _, _ := sources.Classify(classifyToolName(name), "")
	return kind
}

func sameMap(a, b map[string]any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func (p *parser) addCall(rec map[string]any, name, callID, safeInput string, recordTime time.Time, eventTS, turnID string, outcome windsurfOutcome) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID = strings.TrimSpace(callID)
	var key string
	if callID != "" {
		key = strings.ToLower(callID)
		if p.seenCalls[key] {
			return "", false
		}
	} else {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			candidate := fmt.Sprintf("ws:call:%d", p.callSeq)
			p.callSeq++
			k := strings.ToLower(candidate)
			if !p.seenCalls[k] {
				callID = candidate
				key = k
				break
			}
		}
		if callID == "" || key == "" {
			return "", false
		}
	}
	p.seenCalls[key] = true
	kind, class, input, signals := sources.Classify(classifyToolName(name), safeInput)
	meta := callMeta{
		name: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: recordTime, hasStart: !recordTime.IsZero(),
	}
	p.calls[key] = meta
	p.lastCall = meta
	p.toolCalls++
	p.sawContent = true

	exit, duration, decision := finalizeWindsurfOutcome(outcome, kind, true, callMeta{}, time.Time{})
	terminal := exit != nil || decision != "" || outcome.timedOut || outcome.cancelled ||
		outcome.background || outcome.hasError
	if terminal {
		p.seenResult[key] = true
	}
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return key, true
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID:   p.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         p.seq,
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
		SourceRef:   p.sourceRef(),
		Decision:    decision,
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = windsurfTargetPath(input)
	}
	applyOutcomeFields(&a, exit, duration)
	p.actions = append(p.actions, a)
	p.seq++
	return key, true
}

func (p *parser) registerCmdAlias(commandID, callKey string) {
	commandID = strings.TrimSpace(commandID)
	if commandID == "" || callKey == "" {
		return
	}
	p.cmdAliases[strings.ToLower(commandID)] = callKey
}

func (p *parser) addResult(rec, data map[string]any, callID string, recordTime time.Time, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	var meta callMeta
	var key string
	if callID == "" {
		if p.lastCall.callID == "" {
			p.diag.AddCount("malformed-tool-result", 1, "windsurf tool_result missing call id")
			return
		}
		meta = p.lastCall
		key = strings.ToLower(meta.callID)
	} else {
		key = strings.ToLower(callID)
		if m, ok := p.calls[key]; ok {
			meta = m
		} else if aliasKey, ok := p.cmdAliases[key]; ok {
			if m, ok := p.calls[aliasKey]; ok {
				meta = m
				key = aliasKey
			}
		}
		if meta.name == "" {
			// Orphan result with no matching call: skip rather than inventing an action.
			return
		}
	}
	if key == "" {
		key = strings.ToLower(meta.callID)
	}
	if p.seenResult[key] {
		return
	}
	p.seenResult[key] = true
	p.sawContent = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	kind := meta.kind
	outcome := inspectWindsurfOutcome(rec, data, outcomeTextResult)
	exit, duration, decision := finalizeWindsurfOutcome(outcome, kind, false, meta, recordTime)
	eventType := "tool.result"
	if kind == "bash" {
		eventType = "command.result"
	}
	resultTurn := firstNonEmpty(meta.turnID, turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID:  p.sessionID,
		TurnID:     redact.Cap(redact.Text(resultTurn), 200),
		Seq:        p.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   decision,
	}
	applyOutcomeFields(&a, exit, duration)
	p.actions = append(p.actions, a)
	p.seq++
}

func applyOutcomeFields(a *contract.ActionEvent, exit *int, duration *int64) {
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		a.DurationMS = &v
	}
}

func windsurfTargetPath(input string) string {
	if p := sources.TargetPath(input); p != "" {
		return p
	}
	lower := strings.ToLower(input)
	if strings.HasPrefix(lower, "file://") {
		rest := input[len("file://"):]
		if len(rest) >= 3 && rest[0] == '/' && rest[2] == ':' &&
			((rest[1] >= 'a' && rest[1] <= 'z') || (rest[1] >= 'A' && rest[1] <= 'Z')) {
			rest = rest[1:]
		}
		if p := sources.TargetPath(rest); p != "" {
			return p
		}
	}
	return ""
}

func (p *parser) finalize() *contract.Session {
	if !p.sawRecord {
		if p.sawLine {
			p.diag.AddCount("malformed-session-header", 1, "windsurf transcript has no typed steps")
		}
		return nil
	}
	if !p.sawContent {
		return nil
	}
	started, ended := p.fileTS, p.fileTS
	if p.hasTS {
		started = p.startTime.UTC().Format(time.RFC3339Nano)
		ended = p.endTime.UTC().Format(time.RFC3339Nano)
	}
	if started == "" && ended == "" {
		p.diag.AddCount("malformed-session-header", 1, "windsurf session timestamp missing")
		return nil
	}
	if started == "" {
		started = ended
	}
	if ended == "" {
		ended = started
	}
	if ended < started {
		ended = started
	}
	model := strings.TrimSpace(p.model)
	provider := strings.TrimSpace(p.provider)
	if provider == "" {
		provider = providerForModel(model)
	}
	rollup := contract.Turn{
		TurnID:        "session_rollup",
		TS:            ended,
		ModelProvider: redact.Cap(redact.Text(provider), 200),
		ModelSlug:     cleanModel(model),
	}
	if p.toolCalls > 0 {
		tc := p.toolCalls
		rollup.ToolCallCount = &tc
	}
	actions := p.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         p.sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             []contract.Turn{rollup},
		Actions:           actions,
		PromptSecrets:     p.prompts.Hits(),
	}
}

// ── safe scalar input extraction ────────────────────────────────────

func firstText(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := textValue(v); s != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func textValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			switch item := item.(type) {
			case string:
				if item != "" {
					parts = append(parts, item)
				}
			case map[string]any:
				if s := firstText(item, "text", "content"); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := firstText(t, "text", "content", "response", "value"); s != "" {
			return s
		}
	}
	return ""
}

func firstPresent(m map[string]any, keys ...string) any {
	if m == nil {
		return nil
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			return v
		}
	}
	return nil
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	if m == nil {
		return false
	}
	for _, key := range keys {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func subMap(m map[string]any, keys ...string) map[string]any {
	if m == nil {
		return nil
	}
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		if mm, ok := v.(map[string]any); ok {
			return mm
		}
		if s, ok := v.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") {
			var mm map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(s)), &mm) == nil && mm != nil {
				return mm
			}
		}
	}
	return nil
}

func safeScalar(v any) string {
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
			if s := safeScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := safeScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func argMapFromAny(v any) (map[string]any, string) {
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
			if json.Unmarshal([]byte(raw), &parsed) == nil {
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
		return nil, raw
	}
	return nil, ""
}

func argsInput(v any, toolName string) string {
	m, raw := argMapFromAny(v)
	lower := strings.ToLower(strings.TrimSpace(toolName))
	norm := strings.ToLower(classifyToolName(toolName))
	if len(m) == 0 {
		if raw == "" {
			return ""
		}
		if rawScalarAllowed(lower, norm) {
			return raw
		}
		return ""
	}
	if isMCPToolName(lower, norm) {
		return mcpSafeInputMap(m)
	}
	if isCommandToolName(lower, norm) {
		return commandInput(m)
	}
	if isPatchToolName(lower) {
		if p := patchPath(m); p != "" {
			return p
		}
	}
	switch {
	case isWebToolName(lower, norm):
		if s := firstScalar(m, "url", "Url", "URI", "uri"); s != "" {
			return s
		}
		return firstScalar(m, "query", "q", "search_term", "searchTerm", "search_query", "searchQuery")
	case isSearchToolName(lower, norm):
		if s := firstScalar(m, "query", "queries", "pattern", "patterns", "regex",
			"search_term", "searchTerm", "glob", "include"); s != "" {
			return s
		}
		return firstScalar(m, pathKeys...)
	case isListToolName(lower, norm):
		if s := firstScalar(m, pathKeys...); s != "" {
			return s
		}
		return firstScalar(m, "server_name", "serverName", "server", "pattern", "glob")
	case isReadToolName(lower, norm):
		if s := firstScalar(m, pathKeys...); s != "" {
			return s
		}
		if s := firstScalar(m, "document_id", "documentId"); s != "" {
			return s
		}
		return firstScalar(m, "uri", "url")
	case isWriteToolName(lower, norm):
		if p := patchPath(m); p != "" {
			return p
		}
		return firstScalar(m, pathKeys...)
	case isEditToolName(lower, norm):
		if p := patchPath(m); p != "" {
			return p
		}
		return firstScalar(m, pathKeys...)
	case isTaskToolName(lower):
		return firstScalar(m, "description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType")
	case isAskToolName(lower):
		return firstScalar(m, "questionnaire", "question", "title", "name")
	case strings.Contains(lower, "skill"):
		return firstScalar(m, "skill", "skill_name", "skillName", "name", "title")
	default:
		return firstScalar(m, genericSafeInputKeys...)
	}
}

func rawScalarAllowed(lower, norm string) bool {
	return isCommandToolName(lower, norm) || isReadToolName(lower, norm) ||
		isWriteToolName(lower, norm) || isEditToolName(lower, norm) ||
		isWebToolName(lower, norm) || isSearchToolName(lower, norm) ||
		isListToolName(lower, norm) || isMCPToolName(lower, norm) ||
		isPatchToolName(lower) || isTaskToolName(lower) || isAskToolName(lower)
}

func commandInput(m map[string]any) string {
	if s := firstScalar(m, "command_line", "commandLine", "cmd", "shell_command", "shellCommand"); s != "" {
		return s
	}
	if v, ok := m["command"]; ok && v != nil {
		base := commandValue(v)
		if base != "" {
			if arr, ok := m["args"].([]any); ok && len(arr) > 0 {
				tokens := []string{base}
				for _, raw := range arr {
					if s := safeScalar(raw); s != "" {
						tokens = append(tokens, s)
					} else {
						return base
					}
				}
				if reduced := reduceShellInvocation(tokens); reduced != "" {
					return reduced
				}
				return strings.Join(tokens, " ")
			}
			return base
		}
	}
	if s := firstScalar(m, "script", "commandText", "command_text"); s != "" {
		return s
	}
	return ""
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
	default:
		return ""
	}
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

func patchPath(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		text, ok := v.(string)
		if !ok {
			continue
		}
		if p := patchHeaderPath(text); p != "" {
			return p
		}
	}
	return ""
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

func composeMCPName(server, tool string) string {
	tool = strings.TrimSpace(tool)
	server = strings.TrimSpace(server)
	if tool == "" {
		return ""
	}
	if server == "" {
		if strings.HasPrefix(strings.ToLower(tool), "mcp__") {
			return tool
		}
		return "mcp__windsurf__" + sanitizeMCPPart(tool)
	}
	if strings.HasPrefix(strings.ToLower(tool), "mcp__") {
		tool = tool[len("mcp__"):]
	}
	return "mcp__" + sanitizeMCPPart(server) + "__" + sanitizeMCPPart(tool)
}

func sanitizeMCPPart(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "call"
	}
	return out
}

func resolveMCPCallToolName(name string, rawArgs any, call map[string]any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower != "mcp" && lower != "mcp_tool" && lower != "mcp_tool_use" && lower != "mcp_tool_call" {
		return name
	}
	server := firstText(call, "mcp_server_name", "mcpServerName", "server_name", "serverName", "server")
	tool := firstText(call, "mcp_tool_name", "mcpToolName", "tool_name", "toolName")
	if argsMap, _ := argMapFromAny(rawArgs); argsMap != nil {
		if server == "" {
			server = firstText(argsMap, "mcp_server_name", "mcpServerName", "server_name", "serverName", "server")
		}
		if tool == "" {
			tool = firstText(argsMap, "mcp_tool_name", "mcpToolName", "tool_name", "toolName")
		}
	}
	if tool == "" {
		return name
	}
	return composeMCPName(server, tool)
}

func mcpStepNameInput(typ string, rec, data map[string]any) (string, string) {
	server := firstText(data, "mcp_server_name", "mcpServerName", "server_name", "serverName", "server")
	tool := firstText(data, "mcp_tool_name", "mcpToolName", "tool_name", "toolName", "name")
	argsAny := firstPresent(data, "mcp_tool_arguments", "mcpToolArguments", "argumentsJson",
		"argumentsJSON", "arguments_json", "arguments", "args", "input", "parameters", "params")
	if server == "" {
		server = firstText(rec, "mcp_server_name", "mcpServerName", "server_name", "serverName", "server")
	}
	if tool == "" {
		tool = firstText(rec, "mcp_tool_name", "mcpToolName", "tool_name", "toolName")
	}
	if argsAny == nil {
		argsAny = firstPresent(rec, "mcp_tool_arguments", "mcpToolArguments", "arguments", "args", "parameters", "params")
	}
	if tc := subMap(data, "tool_call", "toolCall"); tc != nil {
		if tool == "" {
			tool = firstText(tc, "name", "tool_name", "toolName", "mcp_tool_name", "mcpToolName")
		}
		if server == "" {
			server = firstText(tc, "server_name", "serverName", "mcp_server_name", "mcpServerName", "server")
		}
		if argsAny == nil {
			argsAny = firstPresent(tc, "argumentsJson", "argumentsJSON", "arguments_json", "arguments", "args", "input", "parameters", "params")
		}
	}
	explicit := strings.TrimSpace(tool) != ""
	if !explicit {
		tool = typ
	}
	name := strings.TrimSpace(tool)
	if explicit {
		name = composeMCPName(server, tool)
	}
	input := mcpSafeInputFromArgs(argsAny)
	if input == "" {
		input = mcpSafeInputMap(data)
	}
	return name, input
}

func mcpSafeInputFromArgs(v any) string {
	m, _ := argMapFromAny(v)
	if len(m) == 0 {
		return ""
	}
	return mcpSafeInputMap(m)
}

func mcpSafeInputMap(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range mcpSafeKeys {
		if s := safeScalar(m[key]); s != "" {
			return s
		}
	}
	for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input", "mcp_tool_arguments"} {
		if nested, _ := argMapFromAny(m[container]); len(nested) > 0 {
			for _, key := range mcpSafeKeys {
				if s := safeScalar(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

// ── outcome inspection ──────────────────────────────────────────────

type outcomeTextMode int

const (
	outcomeTextAction outcomeTextMode = iota
	outcomeTextCommand
	outcomeTextResult
)

type windsurfOutcome struct {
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

func inspectWindsurfOutcome(rec, data map[string]any, mode outcomeTextMode) windsurfOutcome {
	var out windsurfOutcome
	applyMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					cv := v
					out.explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"duration_ms", "durationMs", "elapsed_ms", "elapsedMs", "totalDurationMs", "latency_ms", "latencyMs"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt(raw); ok && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"duration_seconds", "durationSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := signedFloat(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthyValue(m[key]) {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok && !v {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected"} {
			if truthyValue(m[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthyValue(m[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background"} {
			if truthyValue(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
	}
	applyMap(rec)
	applyMap(data)
	for _, key := range []string{"metadata", "action_result", "actionResult", "toolUseResult", "tool_use_result"} {
		if sub := sources.Sub(data, key); sub != nil {
			applyMap(sub)
		}
		if sub := sources.Sub(rec, key); sub != nil {
			applyMap(sub)
		}
	}
	for _, container := range []string{"output", "result"} {
		if sub := sources.Sub(data, container); sub != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus"} {
				if raw, ok := sub[key]; ok && raw != nil {
					if v, ok := signedInt(raw); ok {
						cv := v
						out.explicitExit = &cv
					}
				}
			}
		}
	}
	text := collectOutcomeText(mode, rec, data)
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
	return out
}

func (o *windsurfOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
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
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"):
		o.inProgress = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func statusString(m map[string]any, key string) string {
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
		return firstText(x, "status", "state", "value", "name", "type")
	}
	return ""
}

func collectOutcomeText(mode outcomeTextMode, rec, data map[string]any) string {
	var keys []string
	switch mode {
	case outcomeTextAction:
		keys = []string{"error", "error_message", "errorMessage", "err"}
	case outcomeTextCommand:
		keys = []string{"output", "result", "combined_output", "combinedOutput",
			"combined_output_snapshot", "raw_output", "rawOutput", "raw_debug_output",
			"stdout", "stderr", "stdout_buffer", "stderr_buffer", "stdout_output",
			"stderr_output", "combined", "delta", "error", "error_message", "errorMessage"}
	case outcomeTextResult:
		keys = []string{"content", "output", "result", "text", "message", "error",
			"error_message", "errorMessage", "stdout", "stderr", "stdout_buffer",
			"stderr_buffer", "combined", "delta", "combined_output", "combinedOutput",
			"stdout_output", "stderr_output"}
	default:
		return ""
	}
	var b strings.Builder
	appendMapText := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range keys {
			if v, ok := m[key]; ok && v != nil {
				appendOutcomeValue(&b, v)
				if b.Len() >= maxResultText {
					return
				}
			}
		}
	}
	appendMapText(data)
	if !sameMap(rec, data) {
		appendMapText(rec)
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func appendOutcomeValue(b *strings.Builder, v any) {
	if b.Len() >= maxResultText {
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
			appendOutcomeValue(b, item)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			appendOutcomeValue(b, x[k])
			if b.Len() >= maxResultText {
				return
			}
		}
	}
}

func finalizeWindsurfOutcome(out windsurfOutcome, kind string, embedded bool, meta callMeta, resultTime time.Time) (*int, *int64, string) {
	var exit *int
	if out.explicitExit != nil {
		exit = clampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background {
		exit = nil
	} else if kind == "bash" {
		if code, ok := windsurfExitCodeFromText(out.text); ok {
			exit = clampInt32(code)
		} else if windsurfNoExitAcknowledgement(strings.ToLower(out.text)) || out.inProgress {
			exit = nil
		} else if out.hasError {
			v := 1
			exit = &v
		} else if embedded {
			if out.success {
				v := 0
				exit = &v
			}
		} else {
			v := 0
			exit = &v
		}
	} else if out.hasError {
		v := 1
		exit = &v
	}
	var duration *int64
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	} else if !embedded && meta.hasStart && !resultTime.IsZero() && !resultTime.Before(meta.startedAt) {
		if d := resultTime.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
			v := d
			duration = &v
		}
	}
	decision := ""
	if out.denied {
		decision = "deny"
	}
	return exit, duration, decision
}

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func windsurfExitCodeFromText(text string) (int, bool) {
	if code, ok := exitCodeFromText(text); ok {
		return code, true
	}
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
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

func windsurfNoExitAcknowledgement(lower string) bool {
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

// ── legacy/compat helpers ───────────────────────────────────────────

func exitCodeFromData(m map[string]any) *int {
	if m == nil {
		return nil
	}
	for _, key := range []string{"exit_code", "exitCode"} {
		if v, ok := m[key]; ok {
			if code, ok := signedInt(v); ok {
				return &code
			}
		}
	}
	for _, key := range []string{"output", "result", "text"} {
		switch v := m[key].(type) {
		case string:
			if code, ok := exitCodeFromText(v); ok {
				return &code
			}
		case map[string]any:
			for _, ck := range []string{"exit_code", "exitCode"} {
				if raw, ok := v[ck]; ok {
					if code, ok := signedInt(raw); ok {
						return &code
					}
				}
			}
		}
	}
	return nil
}

func exitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
		for _, key := range []string{"exit_code", "exitCode"} {
			if code, ok := signedInt(m[key]); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func durationFromData(m map[string]any) *int64 {
	if m == nil {
		return nil
	}
	for _, key := range []string{"duration_ms", "durationMs"} {
		if v, ok := m[key]; ok {
			if n, ok := nonNegInt(v); ok && n <= maxDurationMS {
				return &n
			}
		}
	}
	return nil
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
		return 0, false
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= -2147483648 && i <= 2147483647 {
			return int(i), true
		}
	}
	return 0, false
}

func nonNegInt(v any) (int64, bool) {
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

func signedFloat(v any) (float64, bool) {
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

func mapValueOptional(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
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

// ── tool classification ─────────────────────────────────────────────

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" {
		return ""
	}
	if strings.HasPrefix(l, "mcp__") || strings.HasPrefix(l, "mcp:") || l == "mcp" {
		return name
	}
	if l == "mcp_tool" || l == "mcp_tool_use" || l == "mcp_tool_call" || strings.HasPrefix(l, "mcp_") {
		return "mcp__windsurf__call"
	}
	switch {
	case l == "code_action" || strings.Contains(l, "code_action"):
		return "Write"
	case strings.Contains(l, "command") || strings.Contains(l, "terminal") || strings.Contains(l, "shell") ||
		l == "bash" || l == "exec" || l == "execute" || l == "run" || strings.Contains(l, "shell_exec"):
		return "Bash"
	case strings.Contains(l, "write") || strings.Contains(l, "create_file") || strings.Contains(l, "save_file"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch") ||
		strings.Contains(l, "delete") || strings.Contains(l, "move") || l == "file_change":
		return "Edit"
	case strings.Contains(l, "web") || strings.Contains(l, "fetch") || strings.Contains(l, "url") ||
		strings.Contains(l, "browse"):
		return "FetchURL"
	case strings.Contains(l, "list") || strings.Contains(l, "glob") || l == "ls":
		return "Glob"
	case strings.Contains(l, "search") || strings.Contains(l, "grep") || strings.Contains(l, "find"):
		return "Grep"
	case strings.Contains(l, "read") || strings.Contains(l, "view") || strings.Contains(l, "open") || l == "cat":
		return "Read"
	default:
		return name
	}
}

func isKnownActionType(typ string) bool {
	switch typ {
	case "code_action", "run_command", "command_action", "terminal_command", "shell_exec",
		"send_command_input", "view_file", "view_file_outline", "file_read", "read_file",
		"read_terminal", "read_notebook", "view_content_chunk", "read_resource",
		"list_directory", "list_resources", "find", "grep_search", "grep_search_v2",
		"search_files", "read_url_content", "web_fetch", "fetch_url", "search_web",
		"web_search", "mcp_tool", "mcp_tool_use", "mcp_tool_call", "write_to_file",
		"write_file", "edit_file", "replace_file_content", "multi_replace_file_content",
		"file_change", "delete_directory", "delete_file", "ask_question":
		return true
	}
	return false
}

func isCommandStep(typ string, data map[string]any) bool {
	if strings.Contains(typ, "command") || strings.Contains(typ, "terminal") ||
		strings.Contains(typ, "shell") || typ == "bash" || typ == "exec" ||
		typ == "execute" || typ == "run" || typ == "shell_exec" {
		return true
	}
	return hasAnyKey(data, "command", "command_line", "commandLine", "cmd", "shell_command")
}

func isMCPStep(typ string, data map[string]any) bool {
	if strings.Contains(typ, "mcp") {
		return true
	}
	if hasAnyKey(data, "mcp_server_name", "mcp_tool_name", "mcp_tool_arguments", "mcpServerName", "mcpToolName", "mcpToolArguments") {
		return true
	}
	for _, m := range []map[string]any{data, subMap(data, "tool_call", "toolCall")} {
		if m == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(firstText(m, "tool_name", "toolName")))
		if strings.HasPrefix(name, "mcp__") || strings.HasPrefix(name, "mcp:") {
			return true
		}
	}
	return false
}

func isGenericToolStep(typ string, data map[string]any) bool {
	if strings.Contains(typ, "tool_call") || strings.Contains(typ, "tool_use") {
		return true
	}
	return firstText(data, "tool_name", "toolName") != ""
}

func isWebStep(typ string, data map[string]any) bool {
	if strings.Contains(typ, "web") || strings.Contains(typ, "fetch") ||
		strings.Contains(typ, "url") || strings.Contains(typ, "browse") {
		return true
	}
	return hasAnyKey(data, "url", "uri")
}

func isListStep(typ string) bool {
	return strings.Contains(typ, "list") || strings.Contains(typ, "glob") || typ == "ls"
}

func isSearchStep(typ string, data map[string]any) bool {
	return strings.Contains(typ, "search") || strings.Contains(typ, "grep") || strings.Contains(typ, "find")
}

func isAskStep(typ string) bool {
	return strings.Contains(typ, "question") || typ == "ask" || strings.HasPrefix(typ, "ask_") ||
		strings.Contains(typ, "ask_user") || strings.Contains(typ, "ask_question")
}

func isFileStep(typ string, data map[string]any) bool {
	for _, sub := range []string{"file", "read", "write", "edit", "replace", "patch", "delete", "view", "open", "create", "move", "notebook"} {
		if strings.Contains(typ, sub) {
			return true
		}
	}
	for _, key := range []string{"path", "file_path", "filePath", "target_file", "filename", "document_id", "documentId", "absolute_path_uri", "directory_path_uri", "target_file_uri", "resource_uri"} {
		if _, ok := data[key]; ok {
			return true
		}
	}
	return false
}

func isEditLike(typ string) bool {
	return strings.Contains(typ, "edit") || strings.Contains(typ, "replace") ||
		strings.Contains(typ, "patch") || strings.Contains(typ, "delete") ||
		strings.Contains(typ, "move") || typ == "file_change"
}

func isMCPToolName(lower, norm string) bool {
	return strings.HasPrefix(lower, "mcp") || strings.HasPrefix(norm, "mcp")
}

func isCommandToolName(lower, norm string) bool {
	return norm == "bash" || strings.Contains(lower, "command") || strings.Contains(lower, "terminal") ||
		strings.Contains(lower, "shell") || lower == "bash" || lower == "exec" ||
		lower == "execute" || lower == "run" || lower == "cmd"
}

func isPatchToolName(lower string) bool {
	return strings.Contains(lower, "patch") || lower == "apply_patch" || lower == "applypatch"
}

func isWebToolName(lower, norm string) bool {
	return norm == "fetchurl" || strings.Contains(lower, "web") || strings.Contains(lower, "fetch") ||
		strings.Contains(lower, "url") || strings.Contains(lower, "browse") ||
		lower == "curl" || strings.Contains(lower, "http")
}

func isSearchToolName(lower, norm string) bool {
	return strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "find") || strings.Contains(lower, "query")
}

func isListToolName(lower, norm string) bool {
	return strings.Contains(lower, "list") || strings.Contains(lower, "glob") ||
		lower == "ls" || strings.HasPrefix(lower, "list_")
}

func isReadToolName(lower, norm string) bool {
	return norm == "read" || strings.Contains(lower, "read") || strings.Contains(lower, "view") ||
		strings.Contains(lower, "open") || lower == "cat"
}

func isWriteToolName(lower, norm string) bool {
	return norm == "write" || strings.Contains(lower, "write") ||
		strings.Contains(lower, "create") || strings.Contains(lower, "save_file")
}

func isEditToolName(lower, norm string) bool {
	return norm == "edit" || strings.Contains(lower, "edit") || strings.Contains(lower, "replace") ||
		strings.Contains(lower, "patch") || strings.Contains(lower, "delete") ||
		strings.Contains(lower, "move") || lower == "file_change"
}

func isTaskToolName(lower string) bool {
	return strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "spawn")
}

func isAskToolName(lower string) bool {
	return strings.Contains(lower, "question") || lower == "ask" || strings.HasPrefix(lower, "ask_") ||
		strings.Contains(lower, "ask_user") || strings.Contains(lower, "ask_question")
}

func providerForModel(model string) string {
	l := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(l, "claude"):
		return "anthropic"
	case strings.HasPrefix(l, "gemini"):
		return "google"
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"),
		strings.HasPrefix(l, "o4"), strings.HasPrefix(l, "o5"):
		return "openai"
	case strings.HasPrefix(l, "grok"):
		return "xai"
	case strings.HasPrefix(l, "muse"):
		return "meta"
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
