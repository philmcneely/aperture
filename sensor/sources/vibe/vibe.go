// Package vibe reads Mistral Vibe session logs stored as
// <VIBE_HOME>/logs/session/<session-prefix>_<timestamp>_<short-id>/ with
// meta.json session metadata and messages.jsonl OpenAI-style LLMMessage rows.
//
// Vibe relocates state with VIBE_HOME and session logging with the
// session_logging.save_dir config setting / VIBE_SESSION_LOGGING__SAVE_DIR.
// The legacy JSONL log store is read directly (bounded line and file size);
// the newer append-only unified layout is not decoded. Prompt-secret scanning
// is limited to genuine visible human root-session prompts: hidden/visibility/
// synthetic/auto/manual-shell/subagent flags, injected reminder/XML wrappers,
// system prompts, reasoning, assistant text, tool arguments/results/metadata/
// shell output and raw JSON are never scanned or emitted as prompt text. Tool
// calls become classified actions with native or synthesized deduped call IDs,
// artifact provenance, turn IDs and safe scalar inputs only; tool results pair
// by tool_call_id, skip duplicates/orphans, and preserve structured exits,
// explicit durations, foreground bash completion, error/denial exits,
// cancellation/timeout/background acknowledgements without invented exits,
// and decision metadata. Transcript rows carry no per-message timestamps or
// token counters, so actions share the session start/mtime bound and usage
// comes from meta token_usage (or legacy stats) as a rollup turn. Symlinked/
// non-regular artifacts are refused and failures emit content-free
// diagnostics.
package vibe

import (
	"encoding/json"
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
)

const slug = "vibe"

const (
	maxSessions        = 2000
	maxMessagesPerSes  = 10_000
	maxActions         = 5000
	maxMetaBytes       = 2 << 20
	maxConfigBytes     = 1 << 20
	maxTranscriptBytes = 32 * 1024 * 1024
	maxSessionBytes    = maxTranscriptBytes
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)

	patchFileRe    = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)
	patchPlusRe    = regexp.MustCompile(`(?m)^\+\+\+ (?:b/)?([^\t\r\n]+)`)
	patchMinusRe   = regexp.MustCompile(`(?m)^--- (?:a/)?([^\t\r\n]+)`)
	patchGitRe     = regexp.MustCompile(`(?m)^diff --git a/\S+ b/(\S+)`)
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
		"teammate-message", "task-notification",
	}
)

var vibeSafeInputKeys = []string{
	"command", "cmd", "argv", "working_directory", "workingDirectory",
	"cwd", "workdir", "directory", "target_directory", "targetDirectory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
	"query", "queries", "search_term", "searchTerm", "pattern", "patterns",
	"regex", "include", "glob", "glob_pattern", "globPattern", "filePattern",
	"search", "description", "name", "title", "id", "target", "agent_type",
	"agentType", "subagent_type", "subagentType", "server", "serverName", "tool",
	"tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"skillName", "mode", "operation", "questionnaire", "question", "task_id",
	"taskId", "script_id", "scriptId", "artifact_id", "document_id", "documentId",
	"domain",
}

var vibeMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "search", "document_id", "documentId", "domain",
}

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range vibeRoots() {
		if realDir(root) {
			return true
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
	records := loadSessionMetas(opts, seen, &count)
	childLinks := map[string]string{}
	for _, rec := range records {
		if links, ok := rec.meta["child_sessions"].([]any); ok {
			for _, raw := range links {
				link, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if id := strings.TrimSpace(anyString(link["session_id"])); id != "" {
					childLinks[strings.ToLower(id)] = rec.extID
				}
			}
		}
	}
	for _, rec := range records {
		sess := parseSession(rec, childLinks, opts)
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			continue
		}
		key := strings.ToLower(sess.ExternalSessionID)
		if seen["done:"+key] {
			continue
		}
		seen["done:"+key] = true
		out = append(out, *sess)
	}
	return out, nil
}

func vibeRoots() []string {
	var out []string
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." {
			return
		}
		for _, existing := range out {
			if existing == path {
				return
			}
		}
		out = append(out, path)
	}
	if env := strings.TrimSpace(os.Getenv("VIBE_SESSION_LOGGING__SAVE_DIR")); env != "" {
		add(expandHome(env))
		return out
	}
	vibeHome := strings.TrimSpace(os.Getenv("VIBE_HOME"))
	if vibeHome != "" {
		vibeHome = expandHome(vibeHome)
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		vibeHome = filepath.Join(home, ".vibe")
	}
	if vibeHome != "" {
		if saveDir := readVibeConfigSaveDir(filepath.Join(vibeHome, "config.toml")); saveDir != "" {
			if _, err := os.Lstat(saveDir); err == nil || !os.IsNotExist(err) {
				add(saveDir)
				return out
			}
		}
	}
	for _, root := range paths.ResolveAll("vibe.sessions") {
		add(root)
	}
	if len(out) == 0 && vibeHome != "" {
		add(filepath.Join(vibeHome, "logs", "session"))
	}
	return out
}

func expandHome(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// readVibeConfigSaveDir reads session_logging.save_dir with a tiny TOML
// line reader so custom log locations are discovered without a TOML
// dependency. Only absolute (or ~-expanded) values are used.
func readVibeConfigSaveDir(path string) string {
	data, err := sources.ReadFileBounded(path, maxConfigBytes)
	if err != nil {
		return ""
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(strings.Trim(line, "[]"))
			continue
		}
		if section != "session_logging" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "save_dir" {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
		} else if strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") && len(value) >= 2 {
			value = value[1 : len(value)-1]
		}
		value = expandHome(value)
		if value != "" && filepath.IsAbs(value) {
			return filepath.Clean(value)
		}
	}
	return ""
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

type sessionRecord struct {
	dir       string
	messages  string
	extID     string
	parentID  string
	startTime time.Time
	endTime   time.Time
	fileTime  time.Time
	fileTS    string
	branch    string
	meta      map[string]any
	model     string
}

func loadSessionMetas(opts sources.ScanOpts, seen map[string]bool, count *int) []sessionRecord {
	diag := opts.Diagnostics
	var records []sessionRecord
	for _, root := range vibeRoots() {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "vibe session directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-vibe-artifact", 1, "symlinked or non-regular vibe session root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "vibe session directory could not be read")
			continue
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			dir := filepath.Join(root, name)
			dirInfo, err := os.Lstat(dir)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-directory", 1, "vibe session directory could not be inspected")
				}
				continue
			}
			if dirInfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-vibe-artifact", 1, "symlinked vibe session directory refused")
				continue
			}
			if !dirInfo.IsDir() {
				if !dirInfo.Mode().IsRegular() {
					diag.AddCount("unsafe-vibe-artifact", 1, "non-regular vibe session artifact refused")
				}
				continue
			}
			metaPath := filepath.Join(dir, "meta.json")
			messagesPath := filepath.Join(dir, "messages.jsonl")
			metaInfo, metaErr := os.Lstat(metaPath)
			msgInfo, msgErr := os.Lstat(messagesPath)
			if os.IsNotExist(metaErr) && os.IsNotExist(msgErr) {
				continue
			}
			if metaErr != nil {
				if os.IsNotExist(metaErr) {
					diag.AddCount("malformed-session-meta", 1, "vibe session metadata file missing")
				} else {
					diag.AddCount("unreadable-file", 1, "vibe session metadata could not be inspected")
				}
				continue
			}
			if msgErr != nil {
				if os.IsNotExist(msgErr) {
					diag.AddCount("malformed-session-messages", 1, "vibe session messages file missing")
				} else {
					diag.AddCount("unreadable-file", 1, "vibe session messages could not be inspected")
				}
				continue
			}
			unsafeMeta := metaInfo.Mode()&os.ModeSymlink != 0 || !metaInfo.Mode().IsRegular()
			unsafeMsg := msgInfo.Mode()&os.ModeSymlink != 0 || !msgInfo.Mode().IsRegular()
			if unsafeMeta {
				diag.AddCount("unsafe-vibe-artifact", 1, "symlinked or non-regular vibe session metadata refused")
			}
			if unsafeMsg {
				diag.AddCount("unsafe-vibe-artifact", 1, "symlinked or non-regular vibe session messages refused")
			}
			if unsafeMeta || unsafeMsg {
				continue
			}
			if metaInfo.Size() > maxMetaBytes {
				diag.AddCount("parse-limit-reached", 1, "vibe session metadata exceeds size limit")
				continue
			}
			if msgInfo.Size() > maxTranscriptBytes {
				diag.AddCount("parse-limit-reached", 1, "vibe session messages exceed size limit")
				continue
			}
			data, err := sources.ReadFileBounded(metaPath, maxMetaBytes)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "vibe session metadata could not be read")
				continue
			}
			var meta map[string]any
			if err := json.Unmarshal(data, &meta); err != nil || meta == nil {
				diag.AddCount("malformed-session-meta", 1, "vibe session metadata JSON is malformed")
				continue
			}
			extID := strings.TrimSpace(anyString(meta["session_id"]))
			if extID == "" {
				diag.AddCount("malformed-session-meta", 1, "vibe session metadata missing session_id")
				continue
			}
			key := strings.ToLower(extID)
			if seen[key] {
				continue
			}
			if *count >= maxSessions {
				diag.AddCount("session-limit-reached", 1, "additional vibe sessions skipped")
				diag.AddCount("parse-limit-reached", 1, "additional vibe sessions skipped")
				return records
			}
			if msgInfo.Size() == 0 {
				if total, ok := anyIntOK(meta["total_messages"]); !ok || total != 0 {
					diag.AddCount("malformed-session-messages", 1, "vibe session messages file is empty")
					continue
				}
			}
			*count++
			seen[key] = true
			fileMS := sources.FileMTimeMS(messagesPath)
			if fileMS <= 0 {
				fileMS = sources.FileMTimeMS(metaPath)
			}
			fileTime := timeFromMS(fileMS)
			start := parseVibeTime(meta["start_time"])
			end := parseVibeTime(meta["end_time"])
			if start.IsZero() {
				start = fileTime
			}
			if end.IsZero() {
				end = start
			}
			if end.Before(start) {
				end = start
			}
			model := ""
			if cfg, ok := meta["config"].(map[string]any); ok {
				model = strings.TrimSpace(anyString(cfg["model_name"]))
				if model == "" {
					model = strings.TrimSpace(anyString(cfg["active_model"]))
				}
			}
			records = append(records, sessionRecord{
				dir:       dir,
				messages:  messagesPath,
				extID:     extID,
				parentID:  strings.TrimSpace(anyString(meta["parent_session_id"])),
				startTime: start,
				endTime:   end,
				fileTime:  fileTime,
				fileTS:    formatTime(fileTime),
				branch:    strings.TrimSpace(anyString(meta["git_branch"])),
				meta:      meta,
				model:     model,
			})
		}
	}
	return records
}

func parseSession(rec sessionRecord, childLinks map[string]string, opts sources.ScanOpts) *contract.Session {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	key := strings.ToLower(rec.extID)
	parentLink := childLinks[key]
	if rec.parentID == "" && parentLink != "" {
		rec.parentID = parentLink
	}
	isChild := parentLink != ""
	if !isChild {
		for _, field := range []string{"is_subagent", "isSubagent", "subagent"} {
			if truthy(rec.meta[field]) {
				isChild = true
				break
			}
		}
	}
	if !isChild {
		for _, field := range []string{"session_type", "sessionType", "kind"} {
			if strings.EqualFold(strings.TrimSpace(anyString(rec.meta[field])), "subagent") {
				isChild = true
				break
			}
		}
	}
	if !isChild && rec.parentID != "" {
		parentKey := strings.ToLower(rec.parentID)
		for _, field := range []string{"spawned_by_session_id", "started_by_session_id"} {
			if strings.EqualFold(strings.TrimSpace(anyString(rec.meta[field])), parentKey) {
				isChild = true
				break
			}
		}
	}
	subAgentID := ""
	if isChild {
		subAgentID = rec.extID
	}
	b := newBuilder(opts.Attribution, opts.Diagnostics, rec, subAgentID, !isChild)
	lines := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(rec.messages, opts.Diagnostics, func(m map[string]any) bool {
		if lines >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("message-limit-reached", 1, "additional vibe messages skipped")
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional vibe messages skipped")
			}
			return false
		}
		lines++
		b.processMessage(m)
		return true
	})
	b.addRollup()
	return b.finalize()
}

// ── builder ─────────────────────────────────────────────────────────

type callMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	turnID     string
	subAgentID string
	startedAt  time.Time
	hasStart   bool
}

type vibeOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	text             string
}

type builder struct {
	attr        contract.Attribution
	diag        *sources.Diagnostics
	sessionID   string
	extID       string
	parentID    string
	subAgentID  string
	sourcePath  string
	scanPrompts bool
	fileTS      string
	startTime   time.Time
	endTime     time.Time
	fileTime    time.Time
	model       string
	branch      string
	meta        map[string]any
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	turns       []contract.Turn
	calls       map[string]callMeta
	seenCalls   map[string]bool
	seenResults map[string]bool
	sawContent  bool
	seq         int
	toolCalls   int
	actionLimit bool
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, rec sessionRecord, subAgentID string, scanPrompts bool) *builder {
	return &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, rec.extID),
		extID:       rec.extID,
		parentID:    rec.parentID,
		subAgentID:  subAgentID,
		sourcePath:  rec.messages,
		scanPrompts: scanPrompts,
		fileTS:      rec.fileTS,
		startTime:   rec.startTime,
		endTime:     rec.endTime,
		fileTime:    rec.fileTime,
		model:       rec.model,
		branch:      rec.branch,
		meta:        rec.meta,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		seenCalls:   map[string]bool{},
		seenResults: map[string]bool{},
	}
}

func (b *builder) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(b.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *builder) reportActionLimit() {
	if b.actionLimit {
		return
	}
	b.actionLimit = true
	b.diag.AddCount("parse-limit-reached", 1, "additional vibe actions skipped")
}

func (b *builder) eventTS() string {
	if !b.startTime.IsZero() {
		return formatTime(b.startTime)
	}
	if !b.fileTime.IsZero() {
		return formatTime(b.fileTime)
	}
	return b.fileTS
}

func (b *builder) processMessage(m map[string]any) {
	role := strings.ToLower(strings.TrimSpace(anyString(m["role"])))
	switch role {
	case "system":
		// System prompts are never scanned or emitted.
		return
	case "user":
		if _, manual := m["manual_shell"]; manual {
			// Manual shell context is command output, not a user prompt.
			return
		}
		if _, manual := m["manualShell"]; manual {
			return
		}
		rawText := strings.TrimSpace(contentText(m["content"]))
		if rawText == "" {
			return
		}
		b.sawContent = true
		if b.scanPrompts && !asBool(m["injected"]) && vibePromptEligible(m) {
			texts := vibeUserPromptTexts(m["content"])
			text := strings.TrimSpace(strings.Join(texts, "\n"))
			if text != "" {
				b.prompts.ScanText(text)
			}
		}
	case "assistant":
		msgTime, _ := parseVibeMessageTime(m)
		ts := ""
		if !msgTime.IsZero() {
			ts = formatTime(msgTime)
		}
		if ts == "" {
			ts = b.eventTS()
		}
		turnID := vibeTurnID(m)
		if strings.TrimSpace(contentText(m["content"])) != "" ||
			strings.TrimSpace(contentText(m["reasoning_content"])) != "" {
			b.sawContent = true
		}
		if calls, ok := m["tool_calls"].([]any); ok {
			for _, raw := range calls {
				call, ok := raw.(map[string]any)
				if !ok {
					b.diag.AddCount("malformed-tool-calls", 1, "vibe tool call entry is not an object")
					continue
				}
				fn, _ := call["function"].(map[string]any)
				name := strings.TrimSpace(anyString(fn["name"]))
				if name == "" {
					b.diag.AddCount("malformed-tool-calls", 1, "vibe tool call missing name")
					continue
				}
				args := vibeToolInput(name, fn["arguments"])
				callID := firstNonEmpty(
					strings.TrimSpace(anyString(call["id"])),
					strings.TrimSpace(anyString(call["tool_call_id"])),
					strings.TrimSpace(anyString(call["call_id"])),
					fmtCallID(b.seq),
				)
				subAgentID := firstNonEmpty(
					strings.TrimSpace(anyString(m["subagent_id"])),
					strings.TrimSpace(anyString(m["subagentId"])),
					strings.TrimSpace(anyString(m["agent_id"])),
					strings.TrimSpace(anyString(m["agentId"])),
				)
				b.addCall(name, callID, args, ts, msgTime, turnID, subAgentID)
			}
		}
	case "tool":
		b.processToolResult(m)
	}
}

func vibeTurnID(m map[string]any) string {
	for _, key := range []string{
		"turnId", "turn_id", "messageId", "message_id", "requestId", "request_id",
		"stepId", "step_id", "uuid", "id",
	} {
		if s := strings.TrimSpace(anyString(m[key])); s != "" {
			return s
		}
	}
	if msg, ok := m["message"].(map[string]any); ok {
		for _, key := range []string{"turnId", "turn_id", "messageId", "message_id", "id"} {
			if s := strings.TrimSpace(anyString(msg[key])); s != "" {
				return s
			}
		}
	}
	return ""
}

func vibePromptEligible(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"isAuto", "is_auto", "is_automated", "isAutomated", "injected",
		"isSidechain", "is_sidechain", "isMeta", "isCompactSummary", "isCompacted", "isSummary", "isSubagent", "is_subagent",
		"isAgentMessage", "is_agent_message", "is_inter_agent", "isInterAgent", "fromAgent",
	} {
		if truthy(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible", "visible"} {
		if v, exists := m[key]; exists && v != nil && !truthy(v) {
			return false
		}
	}
	if strings.TrimSpace(anyString(m["visibility"])) != "" {
		return false
	}
	if strings.TrimSpace(anyString(m["compactType"])) != "" {
		return false
	}
	if _, has := m["teammateMessage"]; has && m["teammateMessage"] != nil {
		if s, ok := m["teammateMessage"].(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	if v, exists := m["sender"]; exists && v != nil {
		return false
	}
	if strings.TrimSpace(anyString(m["hookEventName"])) != "" ||
		strings.TrimSpace(anyString(m["hookStatus"])) != "" ||
		strings.TrimSpace(anyString(m["hook_event_name"])) != "" ||
		strings.TrimSpace(anyString(m["hook_status"])) != "" {
		return false
	}
	for _, key := range []string{"agentId", "agent_id", "subagentId", "subagent_id", "agent", "subagent"} {
		if strings.TrimSpace(anyString(m[key])) != "" {
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(anyString(m["userMessageSource"]))); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(anyString(m["source"]))); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
			"context", "wiki", "readiness", "injected":
			return false
		}
	}
	return true
}

func vibeUserPromptTexts(content any) []string {
	var out []string
	add := func(text string) {
		if cleaned := cleanPromptText(text); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	switch c := content.(type) {
	case string:
		add(c)
	case []any:
		for _, raw := range c {
			item, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok {
					add(s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(anyString(item["type"])))
			if typ != "" && typ != "text" && typ != "input_text" {
				continue
			}
			if !vibePromptEligible(item) {
				continue
			}
			if text := anyString(item["text"]); text != "" {
				add(text)
			} else if text := anyString(item["content"]); text != "" {
				add(text)
			}
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(anyString(c["type"])))
		if typ != "" && typ != "text" && typ != "input_text" {
			return nil
		}
		if !vibePromptEligible(c) {
			return nil
		}
		if text := anyString(c["text"]); text != "" {
			add(text)
		} else if text := anyString(c["content"]); text != "" {
			add(text)
		}
	}
	return out
}

func cleanPromptText(text string) string {
	cleaned := strings.TrimSpace(stripReminderBlocks(text))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) {
		return ""
	}
	if looksLikeRawJSON(cleaned) {
		return ""
	}
	return cleaned
}

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	return json.Valid([]byte(trimmed))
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

func (b *builder) processToolResult(m map[string]any) {
	b.sawContent = true
	callID := strings.TrimSpace(firstNonEmpty(
		anyString(m["tool_call_id"]), anyString(m["toolCallId"]),
		anyString(m["call_id"]), anyString(m["callId"]),
		anyString(m["command_id"]), anyString(m["commandId"]),
	))
	if callID == "" {
		b.diag.AddCount("malformed-tool-result", 1, "vibe tool result missing call id skipped")
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	meta, ok := b.calls[callID]
	if !ok {
		meta, ok = b.calls[key]
	}
	if !ok {
		// Orphan tool result without a recorded call: skip.
		return
	}
	msgTime, _ := parseVibeMessageTime(m)
	ts := ""
	if !msgTime.IsZero() {
		ts = formatTime(msgTime)
	}
	if ts == "" {
		ts = b.eventTS()
	}
	outcome := inspectVibeOutcome(m)
	exitCode, duration, decision := finalizeVibeOutcome(outcome, meta, msgTime)
	b.addResult(meta, outcome, exitCode, duration, decision, ts)
}

func (b *builder) addCall(name, callID, rawInput, ts string, msgTime time.Time, turnID, subAgentID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = fmtCallID(b.seq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	kind, class, input, signals := sources.Classify(classifyTool(name), rawInput)
	meta := callMeta{
		tool: name, kind: kind, class: class, callID: callID, turnID: turnID,
		subAgentID: subAgentID, startedAt: msgTime, hasStart: !msgTime.IsZero(),
	}
	b.calls[callID] = meta
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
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
	} else if subAgentID != "" {
		a.SubAgentID = redact.Cap(subAgentID, 200)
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

func (b *builder) addResult(meta callMeta, outcome vibeOutcome, exitCode *int, duration *int64, decision, ts string) {
	key := strings.ToLower(meta.callID)
	if b.seenResults[key] {
		return
	}
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	b.seenResults[key] = true
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(meta.tool, 200),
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
	} else if meta.subAgentID != "" {
		a.SubAgentID = redact.Cap(meta.subAgentID, 200)
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if duration != nil {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *builder) addRollup() {
	if !b.sawContent && len(b.actions) == 0 {
		return
	}
	var input, output, cacheRead, cacheWrite int64
	usedTokenUsage := false
	if tu, ok := b.meta["token_usage"].(map[string]any); ok && len(tu) > 0 {
		_, hasIn := tu["input_tokens"]
		_, hasOut := tu["output_tokens"]
		if hasIn || hasOut {
			rawIn := nonNeg(anyInt(tu["input_tokens"]))
			rawOut := nonNeg(anyInt(tu["output_tokens"]))
			cached := nonNeg(anyInt(tu["cached_input_tokens"]))
			if cached > rawIn {
				cached = rawIn
			}
			input = rawIn - cached
			output = rawOut
			cacheRead = cached
			usedTokenUsage = true
		}
	}
	if !usedTokenUsage {
		if stats, ok := b.meta["stats"].(map[string]any); ok {
			input = nonNeg(anyInt(stats["session_prompt_tokens"]))
			output = nonNeg(anyInt(stats["session_completion_tokens"]))
		}
	}
	ts := b.eventTS()
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:           "session_rollup",
		TS:               ts,
		ModelSlug:        redact.Cap(redact.Text(b.model), 200),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	b.turns = []contract.Turn{rollup}
}

func (b *builder) finalize() *contract.Session {
	turns := b.turns
	if len(turns) == 0 {
		return nil
	}
	started := formatTime(b.startTime)
	ended := formatTime(b.endTime)
	if started == "" {
		started = b.fileTS
	}
	if ended == "" {
		ended = started
	}
	if started == "" || ended == "" {
		b.diag.AddCount("malformed-session-meta", 1, "vibe session timestamp missing")
		return nil
	}
	if st, errS := time.Parse(time.RFC3339Nano, started); errS == nil {
		if en, errE := time.Parse(time.RFC3339Nano, ended); errE == nil && en.Before(st) {
			ended = started
		}
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(b.branch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	if b.subAgentID != "" {
		sess.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	return sess
}

// ── tool names and safe inputs ──────────────────────────────────────

func classifyTool(name string) string {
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
	base := lower
	if i := strings.LastIndex(lower, "."); i >= 0 && i+1 < len(lower) {
		base = lower[i+1:]
	}
	switch {
	case base == "applypatch" || base == "apply_patch" || base == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch"):
		return "apply_patch"
	case base == "execute" || base == "exec" || base == "script" || base == "bash" ||
		base == "shell" || base == "terminal" || base == "run" || base == "run_command" ||
		base == "run_terminal_cmd" || strings.Contains(lower, "bash") ||
		strings.Contains(lower, "shell") || strings.Contains(lower, "terminal"):
		return "Bash"
	case base == "create" || base == "write" || base == "write_file" || base == "write_to_file" ||
		strings.Contains(lower, "write") || strings.Contains(lower, "create_file"):
		return "Write"
	case base == "edit" || base == "multiedit" || base == "multi_edit" || base == "str_replace" ||
		base == "strreplace" || base == "edit_file" || base == "delete" || base == "replace" ||
		strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		return "Edit"
	case base == "ls" || base == "list" || base == "list_dir" || base == "list_files" ||
		base == "glob" || base == "find":
		return "Glob"
	case base == "grep" || base == "search" || base == "sourcegraph" ||
		strings.Contains(lower, "grep") || strings.Contains(lower, "find"):
		return "Grep"
	case base == "websearch" || base == "web_search" || base == "x_search" || base == "xsearch":
		return "web_fetch"
	case base == "fetchurl" || base == "fetch_url" || base == "fetch" || base == "web_fetch" ||
		base == "webfetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "web") || strings.Contains(lower, "curl") || strings.Contains(lower, "browser"):
		return "FetchURL"
	case base == "read" || base == "read_file" || base == "view" || base == "cat" ||
		base == "readlints" || base == "read_lints" || strings.Contains(lower, "read"):
		return "Read"
	case base == "task" || base == "agent" || base == "subagent" || base == "delegate" ||
		strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent"):
		return "Task"
	case strings.Contains(lower, "ask") || strings.Contains(lower, "question"):
		return "AskUser"
	case strings.Contains(lower, "skill"):
		return "Skill"
	}
	return trimmed
}

func vibeArgsMap(v any) (map[string]any, string) {
	switch x := v.(type) {
	case map[string]any:
		return x, ""
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, ""
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "\"") {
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

func vibeScalarValue(v any) string {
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
			if s := vibeScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func vibeBashCommand(args map[string]any) string {
	for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "shellCommand", "argv"} {
		val, ok := args[key]
		if !ok {
			continue
		}
		base := vibeCommandValue(val)
		if base == "" {
			continue
		}
		if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
			tokens := []string{base}
			all := true
			for _, raw := range arr {
				if s := vibeScalarValue(raw); s != "" {
					tokens = append(tokens, s)
				} else {
					all = false
					break
				}
			}
			if all {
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

func vibeCommandValue(v any) string {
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
				if s := firstNonEmpty(
					anyString(item["value"]), anyString(item["text"]), anyString(item["command"]),
				); s != "" {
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
	for i := 1; i < len(parts)-1; i++ {
		p := strings.TrimSpace(parts[i])
		if strings.HasPrefix(p, "-") && strings.Contains(strings.ToLower(p), "c") {
			return strings.Join(parts[i+1:], " ")
		}
	}
	return ""
}

func vibePatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	if m := patchPlusRe.FindStringSubmatch(text); len(m) == 2 {
		p := strings.TrimSpace(m[1])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	if m := patchMinusRe.FindStringSubmatch(text); len(m) == 2 {
		p := strings.TrimSpace(m[1])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	if m := patchGitRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func vibeToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyTool(name))
	args, rawString := vibeArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || norm == "apply_patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := vibeScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := vibePatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return vibePatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if p := vibePatchHeaderPath(rawString); p != "" {
			return p
		}
		if vibeRawScalarAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := vibeScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if isVibeMCPToolName(lower, norm) {
		for _, key := range vibeMCPSafeKeys {
			if s := vibeScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
			if nested, _ := vibeArgsMap(args[container]); nested != nil {
				for _, key := range vibeMCPSafeKeys {
					if s := vibeScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	switch norm {
	case "bash":
		return vibeBashCommand(args)
	case "read", "write", "edit":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath", "target_file", "targetFile", "notebook_path", "notebookPath", "uri", "url")
	case "glob":
		return get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path", "directory", "dir")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "search", "search_term", "searchTerm", "path", "glob", "include", "directory")
	case "fetchurl":
		return get("url", "uri", "query", "queries", "search_term", "searchTerm")
	case "task":
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType")
	case "askuser":
		for _, key := range []string{"questionnaire", "question", "questions", "title", "name", "description"} {
			if s := vibeScalarValue(args[key]); s != "" {
				return s
			}
			if arr, ok := args[key].([]any); ok {
				for _, raw := range arr {
					if m, ok := raw.(map[string]any); ok {
						if s := firstNonEmpty(vibeScalarValue(m["question"]), vibeScalarValue(m["text"]), vibeScalarValue(m["title"]), vibeScalarValue(m["label"])); s != "" {
							return s
						}
					}
				}
			}
		}
		return ""
	case "skill":
		return get("skill", "skills", "name", "skill_name", "skillName", "title")
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "diff", "input"} {
		if s, ok := args[key].(string); ok {
			if p := vibePatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
		if nested, _ := vibeArgsMap(args[container]); nested != nil {
			for _, key := range vibeSafeInputKeys {
				if key == "command" || key == "cmd" || key == "argv" {
					if s := vibeCommandValue(nested[key]); s != "" {
						return s
					}
				}
				if s := vibeScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range vibeSafeInputKeys {
		if key == "command" || key == "cmd" || key == "argv" {
			if s := vibeCommandValue(args[key]); s != "" {
				return s
			}
		}
		if s := vibeScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func isVibeMCPToolName(lower, norm string) bool {
	return lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(norm, "mcp__") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
}

func vibeRawScalarAllowed(lower, norm string) bool {
	if isVibeMCPToolName(lower, norm) {
		return false
	}
	switch norm {
	case "bash", "read", "apply_patch", "glob", "grep", "fetchurl", "task", "askuser":
		return true
	}
	return false
}

func vibeArgsInput(v any) string {
	return vibeToolInput("", v)
}

// ── tool result outcomes ────────────────────────────────────────────

func inspectVibeOutcome(m map[string]any) vibeOutcome {
	var out vibeOutcome
	apply := func(mm map[string]any) {
		if mm == nil {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "exitstatus", "returncode", "returnCode", "return_code", "exit"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if v, ok := signedInt(raw); ok {
					if cv := clampInt32(v); cv != nil {
						out.explicitExit = cv
					}
				}
			}
		}
		for _, key := range []string{
			"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "elapsed",
			"totalDurationMs", "total_duration_ms", "latencyMs", "latency_ms",
		} {
			if raw, ok := mm[key]; ok && raw != nil {
				if n, ok := durationMSValue(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "elapsedSeconds", "elapsed_seconds", "duration"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if f, ok := anyFloatOK(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthy(mm[key]) {
				out.hasError = true
			}
		}
		if v, exists := mm["success"]; exists && v != nil && !truthy(v) {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "declined"} {
			if truthy(mm[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthy(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthy(mm[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthy(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthy(mm[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(mm, key); s != "" {
				out.applyStatusString(s)
			}
		}
	}
	apply(m)
	if tools, ok := m["tool_result"].(map[string]any); ok {
		apply(tools)
		for _, nested := range []string{"metadata", "output", "result", "tool_result", "toolUseResult"} {
			if inner := sources.Sub(tools, nested); inner != nil {
				apply(inner)
			}
		}
		if outMap, ok := tools["output"].(map[string]any); ok {
			for _, nested := range []string{"metadata", "result", "output"} {
				if inner := sources.Sub(outMap, nested); inner != nil {
					apply(inner)
				}
			}
		}
	}
	for _, key := range []string{"metadata", "toolUseResult", "result"} {
		if sub := sources.Sub(m, key); sub != nil {
			apply(sub)
			for _, nested := range []string{"metadata", "output", "result"} {
				if inner := sources.Sub(sub, nested); inner != nil {
					apply(inner)
				}
			}
		}
	}
	if outMap, ok := m["output"].(map[string]any); ok {
		apply(outMap)
	}
	out.text = vibeOutcomeText(m)
	lower := strings.ToLower(out.text)
	for _, marker := range []string{
		"the user has declined", "the user declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied", "user denied permission",
		"request was rejected",
	} {
		if strings.Contains(lower, marker) {
			out.denied = true
			break
		}
	}
	for _, marker := range []string{
		"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:",
		"timed_out", "timed out",
	} {
		if strings.Contains(lower, marker) {
			out.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		"cancelled", "canceled", "aborted",
	} {
		if strings.Contains(lower, marker) {
			out.cancelled = true
			break
		}
	}
	for _, marker := range []string{
		"background shell started", "command running in background", "moved to background",
		"running in background", "backgrounded", "started in background",
	} {
		if strings.Contains(lower, marker) {
			out.background = true
			break
		}
	}
	return out
}

func (o *vibeOutcome) applyStatusString(s string) {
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
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "acknowledg"),
		strings.Contains(l, "started"), strings.Contains(l, "submitted"),
		strings.Contains(l, "received"), strings.Contains(l, "scheduled"):
		o.inProgress = true
		o.ack = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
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
		for _, k := range []string{"status", "state", "value", "name", "type"} {
			if s := anyString(x[k]); strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func vibeOutcomeText(m map[string]any) string {
	var b strings.Builder
	appendString := func(s string) {
		if s == "" || b.Len() >= maxResultText {
			return
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		remaining := maxResultText - b.Len()
		if len(s) > remaining {
			s = s[:remaining]
		}
		b.WriteString(s)
	}
	var appendValue func(v any, depth int)
	appendValue = func(v any, depth int) {
		if v == nil || depth > 3 || b.Len() >= maxResultText {
			return
		}
		switch x := v.(type) {
		case string:
			appendString(x)
		case []any:
			for _, item := range x {
				appendValue(item, depth+1)
				if b.Len() >= maxResultText {
					return
				}
			}
		case map[string]any:
			for _, key := range []string{
				"text", "content", "stdout", "stderr", "message", "error",
				"error_message", "errorMessage", "combined", "combined_output",
				"output", "result",
			} {
				if sub, ok := x[key]; ok && sub != nil {
					appendValue(sub, depth+1)
					if b.Len() >= maxResultText {
						return
					}
				}
			}
		}
	}
	if content, ok := m["content"]; ok && content != nil {
		appendValue(content, 0)
	}
	if tools, ok := m["tool_result"].(map[string]any); ok {
		for _, key := range []string{"content", "text", "stdout", "stderr", "message", "error", "output"} {
			if v, ok := tools[key]; ok && v != nil {
				appendValue(v, 0)
			}
		}
	}
	for _, key := range []string{"text", "stdout", "stderr", "error", "error_message", "errorMessage", "message"} {
		if s, ok := m[key].(string); ok && s != "" {
			appendString(s)
		}
	}
	return b.String()
}

func finalizeVibeOutcome(out vibeOutcome, meta callMeta, resultTime time.Time) (*int, *int64, string) {
	var exit *int
	if out.explicitExit != nil {
		exit = clampInt32(*out.explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.ack {
		exit = nil
	} else if meta.kind == "bash" {
		if code, ok := exitCodeFromText(out.text); ok {
			exit = clampInt32(code)
		} else if vibeNoExitAcknowledgement(strings.ToLower(out.text)) {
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
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		duration = &v
	} else if meta.hasStart && !resultTime.IsZero() && !resultTime.Before(meta.startedAt) {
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

func exitCodeFromText(text string) (int, bool) {
	if strings.TrimSpace(text) == "" {
		return 0, false
	}
	if matches := exitCodeRe.FindAllStringSubmatch(text, -1); len(matches) > 0 {
		last := matches[len(matches)-1]
		if len(last) == 2 {
			code, err := strconv.Atoi(strings.TrimSpace(last[1]))
			if err == nil && code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	raw := strings.TrimSpace(text)
	if strings.HasPrefix(raw, "{") && json.Valid([]byte(raw)) {
		if code, ok := exitCodeFromJSON(raw); ok {
			return code, true
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") && json.Valid([]byte(line)) {
			if code, ok := exitCodeFromJSON(line); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func exitCodeFromJSON(raw string) (int, bool) {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return 0, false
	}
	return exitCodeFromJSONValue(v, 0)
}

func exitCodeFromJSONValue(v any, depth int) (int, bool) {
	if depth > 4 {
		return 0, false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus", "returncode", "returnCode", "exit"} {
		if raw, ok := m[key]; ok && raw != nil {
			if code, ok := signedInt(raw); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
				return code, true
			}
		}
	}
	for _, key := range []string{"output", "result", "tool_result", "toolUseResult"} {
		if sub, ok := m[key]; ok && sub != nil {
			if code, ok := exitCodeFromJSONValue(sub, depth+1); ok {
				return code, true
			}
		}
	}
	return 0, false
}

func vibeNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "backgrounded", "started in background",
		"took longer than expected", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "terminated without an exit code",
		"command was aborted before completion", "command aborted", "operation aborted",
		"interrupted", "canceled", "cancelled", "deadline exceeded",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
		"still running", "in progress", "acknowledg",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ── helpers ─────────────────────────────────────────────────────────

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			switch part := item.(type) {
			case string:
				if part != "" {
					parts = append(parts, part)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(anyString(part["type"])))
				if typ == "image" || typ == "image_url" || typ == "input_image" {
					continue
				}
				if s := anyString(part["text"]); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s := anyString(t["text"]); s != "" {
			return s
		}
		if s := anyString(t["content"]); s != "" {
			return s
		}
	}
	return ""
}

func isSystemText(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"<command-name>", "<system-reminder", "<system_reminder", "<local-command",
		"<teammate-message>", "<task-notification", "[request interrupted",
		"[system:", "[important: you are running as a scheduled cron job",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func fmtCallID(seq int) string {
	return "vibe:call:" + strconv.Itoa(seq)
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

func anyFloatOK(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case []byte:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(n)), 64)
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func durationMSValue(v any) (int64, bool) {
	if f, ok := anyFloatOK(v); ok && f >= 0 && f <= maxDurationMS && math.Trunc(f) == f {
		return int64(f), true
	}
	return 0, false
}

func anyInt(v any) int64 {
	f, ok := anyFloatOK(v)
	if !ok {
		return 0
	}
	return int64(f)
}

func anyIntOK(v any) (int64, bool) {
	f, ok := anyFloatOK(v)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func signedInt(v any) (int, bool) {
	switch n := v.(type) {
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
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func truthy(v any) bool {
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

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func parseVibeTime(v any) time.Time {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}
		}
		for _, layout := range []string{
			time.RFC3339Nano, time.RFC3339,
			"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05",
		} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC()
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return timeFromMSFloat(f)
		}
	case float64:
		return timeFromMSFloat(x)
	case int64:
		return timeFromMSFloat(float64(x))
	case int:
		return timeFromMSFloat(float64(x))
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return timeFromMSFloat(f)
		}
	}
	return time.Time{}
}

func parseVibeMessageTime(m map[string]any) (time.Time, bool) {
	for _, key := range []string{"timestamp", "time", "ts", "created_at"} {
		if v, ok := m[key]; ok && v != nil {
			if tm := parseVibeTime(v); !tm.IsZero() {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func timeFromMS(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func timeFromMSFloat(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	if v >= 1e17 {
		return time.Unix(0, int64(math.Round(v))).UTC()
	}
	if v >= 1e14 {
		return time.Unix(0, int64(math.Round(v*1000))).UTC()
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC()
	}
	sec := int64(math.Floor(v))
	nsec := int64(math.Round((v - float64(sec)) * 1e9))
	return time.Unix(sec, nsec).UTC()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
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
