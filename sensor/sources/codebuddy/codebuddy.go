// Package codebuddy reads CodeBuddy Code JSONL transcripts under
// ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/<mangled-cwd>/<session-id>.jsonl
// plus subagent transcripts at <mangled-cwd>/<session-id>/subagents/agent-*.jsonl.
//
// Records are OpenAI Responses-style items: message (user/assistant),
// function_call, function_call_result, reasoning, summary, title/topic,
// turn-metrics, file-history-snapshot, and session-meta. Prompt-secret
// scanning is limited to genuine visible human root-session user message text
// (hidden/visibility/synthetic/auto/sidechain/meta/compaction/hook/inter-agent
// flags and injected reminder/XML wrappers, reasoning, assistant text, tool
// arguments/results/metadata and raw JSON excluded). Tool calls become
// classified actions with native or synthesized deduped call IDs, artifact
// provenance, message/step turn IDs and safe scalar inputs only (commands,
// paths, patterns, queries, URLs, descriptions, questions, patch header paths
// and safe MCP scalars; never file contents, edit old/new strings, prompts,
// metadata bodies, summaries, request bodies or outputs). Results pair by
// call ID, skip duplicates and orphans, and derive structured or text/JSON
// shell exit codes, foreground success, error/denial exits, cancellation/time
// acknowledgements without invented exits, and explicit or timestamp-derived
// durations. Symlinked/non-regular artifacts are refused and failures emit
// content-free diagnostics. The transcript has no verified token counters, so
// a zero-token rollup turn carries model/tool-call metadata.
package codebuddy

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

const slug = "codebuddy"

const (
	maxSessions        = 2000
	maxMessagesPerSes  = 10_000
	maxActions         = 5000
	maxProjectDirs     = 500
	maxProjectsFiles   = 2000
	maxSessionBytes    = 32 * 1024 * 1024
	maxTranscriptBytes = maxSessionBytes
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
		"teammate-message", "task-notification", "turn_meta",
	}
)

var cbSafeInputKeys = []string{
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

var cbMCPSafeKeys = []string{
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
	for _, root := range paths.ResolveAll("codebuddy.projects") {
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
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	sessionLimit := false
	projectLimit := false
	fileLimit := false
	reportSessionLimit := func() {
		if sessionLimit {
			return
		}
		sessionLimit = true
		diag.AddCount("session-limit-reached", 1, "additional codebuddy sessions skipped")
		diag.AddCount("parse-limit-reached", 1, "additional codebuddy sessions skipped")
	}
	reportProjectLimit := func() {
		if projectLimit {
			return
		}
		projectLimit = true
		diag.AddCount("parse-limit-reached", 1, "additional codebuddy projects skipped")
	}
	reportFileLimit := func() {
		if fileLimit {
			return
		}
		fileLimit = true
		diag.AddCount("parse-limit-reached", 1, "additional codebuddy transcript files skipped")
	}
	for _, root := range paths.ResolveAll("codebuddy.projects") {
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "codebuddy projects directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked or non-regular codebuddy projects root refused")
			continue
		}
		if count >= maxSessions {
			reportSessionLimit()
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "codebuddy projects directory could not be read")
			continue
		}
		sort.SliceStable(projects, func(i, j int) bool { return projects[i].Name() > projects[j].Name() })
		projectCount := 0
		for _, project := range projects {
			if count >= maxSessions {
				reportSessionLimit()
				break
			}
			if projectCount >= maxProjectDirs {
				reportProjectLimit()
				break
			}
			if project.Type()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked codebuddy project directory refused")
				continue
			}
			if !project.IsDir() {
				continue
			}
			projectDir := filepath.Join(root, project.Name())
			pInfo, err := os.Lstat(projectDir)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-directory", 1, "codebuddy project directory could not be inspected")
				}
				continue
			}
			if pInfo.Mode()&os.ModeSymlink != 0 || !pInfo.IsDir() {
				diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked or non-regular codebuddy project directory refused")
				continue
			}
			projectCount++
			entries, err := os.ReadDir(projectDir)
			if err != nil {
				diag.AddCount("unreadable-directory", 1, "codebuddy project directory could not be read")
				continue
			}
			files := 0
			for _, entry := range entries {
				name := entry.Name()
				fp := filepath.Join(projectDir, name)
				if entry.Type()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked codebuddy transcript artifact refused")
					continue
				}
				if entry.IsDir() {
					if strings.HasSuffix(strings.ToLower(name), ".jsonl") {
						diag.AddCount("unsafe-codebuddy-artifact", 1, "non-regular codebuddy transcript directory refused")
						continue
					}
					parentID := strings.TrimSuffix(name, filepath.Ext(name))
					if parentID == "" {
						continue
					}
					subDir := filepath.Join(projectDir, name, "subagents")
					sInfo, err := os.Lstat(subDir)
					if err != nil {
						if !os.IsNotExist(err) {
							diag.AddCount("unreadable-directory", 1, "codebuddy subagents directory could not be inspected")
						}
						continue
					}
					if sInfo.Mode()&os.ModeSymlink != 0 || !sInfo.IsDir() {
						diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked or non-regular codebuddy subagents directory refused")
						continue
					}
					subEntries, err := os.ReadDir(subDir)
					if err != nil {
						diag.AddCount("unreadable-directory", 1, "codebuddy subagents directory could not be read")
						continue
					}
					for _, sub := range subEntries {
						if count >= maxSessions {
							reportSessionLimit()
							break
						}
						if files >= maxProjectsFiles {
							reportFileLimit()
							break
						}
						subName := sub.Name()
						sfp := filepath.Join(subDir, subName)
						if sub.Type()&os.ModeSymlink != 0 {
							diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked codebuddy subagent transcript refused")
							continue
						}
						if sub.IsDir() {
							if strings.HasSuffix(strings.ToLower(subName), ".jsonl") {
								diag.AddCount("unsafe-codebuddy-artifact", 1, "non-regular codebuddy subagent transcript refused")
							}
							continue
						}
						if !strings.HasSuffix(strings.ToLower(subName), ".jsonl") {
							continue
						}
						subInfo, err := os.Lstat(sfp)
						if err != nil {
							if !os.IsNotExist(err) {
								diag.AddCount("unreadable-file", 1, "codebuddy subagent transcript could not be inspected")
							}
							continue
						}
						if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.Mode().IsRegular() {
							diag.AddCount("unsafe-codebuddy-artifact", 1, "non-regular codebuddy subagent transcript refused")
							continue
						}
						files++
						count++
						extID := strings.TrimSuffix(subName, filepath.Ext(subName))
						key := strings.ToLower(extID)
						if seen[key] {
							continue
						}
						seen[key] = true
						if sess := parseFile(sfp, extID, parentID, true, opts); sess != nil && !beforeSince(sess, opts.SinceMillis) {
							out = append(out, *sess)
						}
					}
					continue
				}
				if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
					continue
				}
				if count >= maxSessions {
					reportSessionLimit()
					break
				}
				if files >= maxProjectsFiles {
					reportFileLimit()
					break
				}
				finfo, err := os.Lstat(fp)
				if err != nil {
					if !os.IsNotExist(err) {
						diag.AddCount("unreadable-file", 1, "codebuddy transcript could not be inspected")
					}
					continue
				}
				if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() {
					diag.AddCount("unsafe-codebuddy-artifact", 1, "non-regular codebuddy transcript refused")
					continue
				}
				files++
				count++
				extID := strings.TrimSuffix(name, filepath.Ext(name))
				key := strings.ToLower(extID)
				if seen[key] {
					continue
				}
				seen[key] = true
				if sess := parseFile(fp, extID, "", false, opts); sess != nil && !beforeSince(sess, opts.SinceMillis) {
					out = append(out, *sess)
				}
			}
		}
	}
	return out, nil
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func parseFile(fp, extID, parentID string, subagent bool, opts sources.ScanOpts) *contract.Session {
	if extID == "" {
		return nil
	}
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	diag := opts.Diagnostics
	info, err := os.Lstat(fp)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "codebuddy transcript could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-codebuddy-artifact", 1, "symlinked or non-regular codebuddy transcript refused")
		return nil
	}
	if info.Size() > maxSessionBytes {
		diag.AddCount("parse-limit-reached", 1, "codebuddy transcript exceeds size limit")
		return nil
	}
	fileMS := sources.FileMTimeMS(fp)
	fileTime := timeFromMS(float64(fileMS))
	fileTS := timeString(fileTime)
	b := newBuilder(opts.Attribution, diag, extID, parentID, subagent, fp, fileTS, fileTime)
	lines := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(fp, diag, func(m map[string]any) bool {
		if lines >= maxMessagesPerSes {
			if !limitReported {
				limitReported = true
				diag.AddCount("message-limit-reached", 1, "additional codebuddy records skipped")
				diag.AddCount("parse-limit-reached", 1, "additional codebuddy records skipped")
			}
			return false
		}
		lines++
		b.processRecord(m)
		return true
	})
	b.addRollup()
	return b.finalize()
}

// ── builder ─────────────────────────────────────────────────────────

type callMeta struct {
	tool      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type cbPendingResult struct {
	outcome cbOutcome
	rawTS   time.Time
	eventTS time.Time
	turnID  string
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
	fileTime    time.Time
	prompts     *sources.PromptScanner
	actions     []contract.ActionEvent
	turns       []contract.Turn
	calls       map[string]callMeta
	pending     map[string]cbPendingResult
	seenCalls   map[string]bool
	seenResults map[string]bool
	lastModel   string
	lastTurnID  string
	startTime   time.Time
	endTime     time.Time
	hasStart    bool
	hasEnd      bool
	sawContent  bool
	seq         int
	callSeq     int
	toolCalls   int
	actionLimit bool
}

func newBuilder(attr contract.Attribution, diag *sources.Diagnostics, extID, parentID string, subagent bool, sourcePath, fileTS string, fileTime time.Time) *builder {
	subAgentID := ""
	if subagent {
		subAgentID = extID
	}
	return &builder{
		attr:        attr,
		diag:        diag,
		sessionID:   sources.SessionID(slug, extID),
		extID:       extID,
		parentID:    parentID,
		subAgentID:  subAgentID,
		sourcePath:  sourcePath,
		scanPrompts: !subagent,
		fileTS:      fileTS,
		fileTime:    fileTime,
		prompts:     sources.NewPromptScanner(),
		calls:       map[string]callMeta{},
		pending:     map[string]cbPendingResult{},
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
	b.diag.AddCount("parse-limit-reached", 1, "additional codebuddy actions skipped")
}

func (b *builder) observeTime(t time.Time) {
	if t.IsZero() {
		return
	}
	if !b.hasStart || t.Before(b.startTime) {
		b.startTime = t
		b.hasStart = true
	}
	if !b.hasEnd || t.After(b.endTime) {
		b.endTime = t
		b.hasEnd = true
	}
}

func (b *builder) recordTime(m map[string]any) (time.Time, time.Time) {
	raw := timeFromAny(m["timestamp"])
	if !raw.IsZero() {
		b.observeTime(raw)
		return raw, raw
	}
	if b.hasEnd {
		return b.endTime, time.Time{}
	}
	if b.hasStart {
		return b.startTime, time.Time{}
	}
	return b.fileTime, time.Time{}
}

func (b *builder) eventTS(t time.Time) string {
	if !t.IsZero() {
		return timeString(t)
	}
	if b.hasStart {
		return timeString(b.startTime)
	}
	return b.fileTS
}

func (b *builder) processRecord(m map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(anyString(m["type"])))
	ts, rawTS := b.recordTime(m)
	switch typ {
	case "message":
		b.processMessage(m, ts)
	case "function_call":
		b.processFunctionCall(m, ts, rawTS)
	case "function_call_result":
		b.processFunctionResult(m, ts, rawTS)
	case "reasoning", "summary", "ai-title", "custom-title", "topic", "turn-metrics", "file-history-snapshot", "session-meta":
		// Reasoning and compaction summaries are never scanned or emitted.
		if typ == "session-meta" {
			if model := strings.TrimSpace(anyString(m["model"])); model != "" {
				b.lastModel = model
			}
		}
	default:
		// Unknown/openai response item types are ignored forward-compatibly.
	}
}

func (b *builder) processMessage(m map[string]any, ts time.Time) {
	if tid := turnIDFromRecord(m); tid != "" {
		b.lastTurnID = tid
	}
	role := strings.ToLower(strings.TrimSpace(anyString(m["role"])))
	content := m["content"]
	switch role {
	case "user":
		if !promptEligible(m) {
			return
		}
		texts := userPromptTexts(content)
		text := strings.TrimSpace(strings.Join(texts, "\n"))
		if text == "" {
			return
		}
		b.sawContent = true
		if b.scanPrompts {
			b.prompts.ScanText(text)
		}
	case "assistant":
		if text := contentText(content); strings.TrimSpace(text) != "" {
			b.sawContent = true
		}
		if model := strings.TrimSpace(anyString(m["model"])); model != "" {
			b.lastModel = model
		}
		if pd, ok := m["providerData"].(map[string]any); ok {
			if model := strings.TrimSpace(anyString(pd["model"])); model != "" {
				b.lastModel = model
			}
		}
	}
}

func turnIDFromRecord(m map[string]any) string {
	for _, key := range []string{
		"turnId", "turn_id", "messageId", "message_id", "requestId", "request_id",
		"stepId", "step_id", "uuid", "id",
	} {
		if s := strings.TrimSpace(anyString(m[key])); s != "" {
			return s
		}
	}
	return ""
}

func promptEligible(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, key := range []string{
		"isMeta", "isCompactInternal", "isCompactSummary", "isCompacted", "isSummary", "isSidechain",
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"isAuto", "is_auto", "is_automated", "isAutomated", "injected",
		"isSubagent", "is_subagent", "isAgentMessage", "is_agent_message",
		"is_inter_agent", "isInterAgent", "fromAgent",
	} {
		if truthyValue(m[key]) {
			return false
		}
	}
	for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible", "visible"} {
		if v, exists := m[key]; exists && v != nil && !truthyValue(v) {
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
	if pd, ok := m["providerData"].(map[string]any); ok {
		if truthyValue(pd["skipRun"]) || strings.EqualFold(strings.TrimSpace(anyString(pd["agent"])), "compact") {
			return false
		}
		if strings.TrimSpace(anyString(pd["visibility"])) != "" || truthyValue(pd["hidden"]) ||
			truthyValue(pd["synthetic"]) || truthyValue(pd["injected"]) {
			return false
		}
	}
	return true
}

func realUserRecord(m map[string]any) bool {
	return promptEligible(m)
}

func userPromptTexts(content any) []string {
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
			if typ != "" && typ != "input_text" && typ != "text" {
				continue
			}
			if !promptEligible(item) {
				continue
			}
			add(anyString(item["text"]))
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(anyString(c["type"])))
		if typ != "" && typ != "input_text" && typ != "text" {
			return nil
		}
		if !promptEligible(c) {
			return nil
		}
		add(anyString(c["text"]))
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

func isInjectedText(text string) bool {
	return isSystemText(text)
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

func (b *builder) processFunctionCall(m map[string]any, ts, rawTS time.Time) {
	name := strings.TrimSpace(anyString(m["name"]))
	if name == "" {
		b.diag.AddCount("malformed-tool-calls", 1, "codebuddy function call missing name")
		return
	}
	callID := strings.TrimSpace(firstNonEmpty(
		anyString(m["callId"]), anyString(m["call_id"]),
		anyString(m["toolCallId"]), anyString(m["tool_call_id"]),
		anyString(m["toolUseId"]), anyString(m["tool_use_id"]),
	))
	if callID == "" {
		b.callSeq++
		callID = fmtCallID(b.callSeq)
	}
	turnID := turnIDFromRecord(m)
	if turnID != "" {
		b.lastTurnID = turnID
	} else {
		turnID = b.lastTurnID
	}
	b.addCall(name, callID, cbToolInput(name, m["arguments"]), ts, rawTS, turnID)
}

func (b *builder) processFunctionResult(m map[string]any, ts, rawTS time.Time) {
	b.sawContent = true
	callID := strings.TrimSpace(firstNonEmpty(
		anyString(m["callId"]), anyString(m["call_id"]),
		anyString(m["toolCallId"]), anyString(m["tool_call_id"]),
		anyString(m["toolUseId"]), anyString(m["tool_use_id"]),
	))
	if callID == "" {
		b.diag.AddCount("malformed-tool-result", 1, "codebuddy function result missing call id")
		return
	}
	key := strings.ToLower(callID)
	if b.seenResults[key] {
		return
	}
	if _, exists := b.pending[key]; exists {
		return
	}
	turnID := turnIDFromRecord(m)
	if turnID == "" {
		turnID = b.lastTurnID
	}
	outcome := inspectCBOutcome(m)
	pending := cbPendingResult{outcome: outcome, rawTS: rawTS, eventTS: ts, turnID: turnID}
	if meta, ok := b.calls[callID]; ok {
		b.emitResult(meta, outcome, rawTS, ts, turnID)
		return
	}
	if meta, ok := b.calls[key]; ok {
		b.emitResult(meta, outcome, rawTS, ts, turnID)
		return
	}
	b.pending[key] = pending
}

func (b *builder) addCall(name, callID, rawInput string, ts, rawTS time.Time, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		b.callSeq++
		callID = fmtCallID(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return
	}
	b.seenCalls[key] = true
	b.toolCalls++
	b.sawContent = true
	normName := classifyToolName(name)
	kind, class, input, signals := sources.Classify(normName, rawInput)
	meta := callMeta{
		tool: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: rawTS, hasStart: !rawTS.IsZero(),
	}
	b.calls[callID] = meta
	b.calls[key] = meta
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "records", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			Seq:         b.seq,
			TS:          b.eventTS(ts),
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
		b.emitResult(meta, pending.outcome, pending.rawTS, pending.eventTS, pending.turnID)
	}
}

func (b *builder) emitResult(meta callMeta, outcome cbOutcome, rawTS, eventTS time.Time, resultTurnID string) {
	key := strings.ToLower(meta.callID)
	if b.seenResults[key] {
		return
	}
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	b.seenResults[key] = true
	exitCode, duration, decision := finalizeCBOutcome(outcome, meta, rawTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	turnID := meta.turnID
	if turnID == "" {
		turnID = resultTurnID
	}
	a := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "records", b.seq),
		SessionID:  b.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        b.seq,
		TS:         b.eventTS(eventTS),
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
	ts := b.fileTS
	if b.hasEnd {
		ts = timeString(b.endTime)
	} else if b.hasStart {
		ts = timeString(b.startTime)
	}
	if ts == "" {
		return
	}
	rollup := contract.Turn{
		TurnID:    "session_rollup",
		TS:        ts,
		ModelSlug: redact.Cap(redact.Text(b.lastModel), 200),
	}
	if b.toolCalls > 0 {
		tc := b.toolCalls
		rollup.ToolCallCount = &tc
	}
	b.turns = []contract.Turn{rollup}
}

func (b *builder) finalize() *contract.Session {
	if len(b.turns) == 0 {
		return nil
	}
	started, ended := "", ""
	if b.hasStart {
		started = timeString(b.startTime)
	}
	if b.hasEnd {
		ended = timeString(b.endTime)
	}
	if started == "" {
		started = b.fileTS
	}
	if ended == "" {
		ended = started
	}
	if started == "" || ended == "" {
		b.diag.AddCount("malformed-session-header", 1, "codebuddy session timestamp missing")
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
		Turns:             b.turns,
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

// ── tool names, safe inputs, and outcomes ───────────────────────────

func classifyToolName(name string) string {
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
	switch {
	case lower == "applypatch" || lower == "apply_patch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch"):
		return "apply_patch"
	case lower == "execute" || lower == "exec" || lower == "script" || lower == "bash" ||
		lower == "shell" || lower == "terminal" || lower == "run" || lower == "run_command" ||
		lower == "run_terminal_cmd" || strings.Contains(lower, "bash") ||
		strings.Contains(lower, "shell") || strings.Contains(lower, "terminal"):
		return "Bash"
	case lower == "create" || lower == "write" || lower == "write_file" || lower == "write_to_file" ||
		strings.Contains(lower, "write") || strings.Contains(lower, "create_file"):
		return "Write"
	case lower == "edit" || lower == "multiedit" || lower == "multi_edit" || lower == "str_replace" ||
		lower == "strreplace" || lower == "edit_file" || lower == "delete" || lower == "replace" ||
		strings.Contains(lower, "edit") || strings.Contains(lower, "replace"):
		return "Edit"
	case lower == "ls" || lower == "list" || lower == "list_dir" || lower == "list_files" ||
		lower == "glob" || lower == "find":
		return "Glob"
	case lower == "grep" || lower == "search" || lower == "sourcegraph" ||
		strings.Contains(lower, "grep") || strings.Contains(lower, "find"):
		return "Grep"
	case lower == "websearch" || lower == "web_search" || lower == "x_search" || lower == "xsearch":
		return "web_fetch"
	case lower == "fetchurl" || lower == "fetch_url" || lower == "fetch" || lower == "web_fetch" ||
		lower == "webfetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "http") ||
		strings.Contains(lower, "web") || strings.Contains(lower, "curl") || strings.Contains(lower, "browser"):
		return "FetchURL"
	case lower == "read" || lower == "read_file" || lower == "view" || lower == "cat" ||
		lower == "readlints" || lower == "read_lints" || strings.Contains(lower, "read"):
		return "Read"
	case lower == "task" || lower == "agent" || lower == "subagent" || lower == "delegate" ||
		strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent"):
		return "Task"
	case strings.Contains(lower, "ask") || strings.Contains(lower, "question"):
		return "AskUser"
	case strings.Contains(lower, "skill"):
		return "Skill"
	}
	return trimmed
}

func cbArgsMap(v any) (map[string]any, string) {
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

func cbScalarValue(v any) string {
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
			if s := cbScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func cbBashCommand(args map[string]any) string {
	for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line", "shell_command", "shellCommand", "argv"} {
		val, ok := args[key]
		if !ok {
			continue
		}
		base := cbCommandValue(val)
		if base == "" {
			continue
		}
		if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
			tokens := []string{base}
			all := true
			for _, raw := range arr {
				if s := cbScalarValue(raw); s != "" {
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

func cbCommandValue(v any) string {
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

func cbPatchHeaderPath(text string) string {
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

func cbToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyToolName(name))
	args, rawString := cbArgsMap(raw)
	if lower == "applypatch" || lower == "apply_patch" || lower == "patch" || norm == "apply_patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch") {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := cbScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"input", "patch", "patchContent", "patch_content", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := cbPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return cbPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if p := cbPatchHeaderPath(rawString); p != "" {
			return p
		}
		if cbRawScalarAllowed(lower, norm) {
			return rawString
		}
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := cbScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	if isMCPToolName(lower, norm) {
		for _, key := range cbMCPSafeKeys {
			if s := cbScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
			if nested, _ := cbArgsMap(args[container]); nested != nil {
				for _, key := range cbMCPSafeKeys {
					if s := cbScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	switch norm {
	case "bash":
		return cbBashCommand(args)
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
			if s := cbScalarValue(args[key]); s != "" {
				return s
			}
			if arr, ok := args[key].([]any); ok {
				for _, raw := range arr {
					if m, ok := raw.(map[string]any); ok {
						if s := firstNonEmpty(cbScalarValue(m["question"]), cbScalarValue(m["text"]), cbScalarValue(m["title"]), cbScalarValue(m["label"])); s != "" {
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
			if p := cbPatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	for _, container := range []string{"arguments", "argumentsJson", "argumentsJSON", "args", "params", "parameters", "input"} {
		if nested, _ := cbArgsMap(args[container]); nested != nil {
			for _, key := range cbSafeInputKeys {
				if key == "command" || key == "cmd" || key == "argv" {
					if s := cbCommandValue(nested[key]); s != "" {
						return s
					}
				}
				if s := cbScalarValue(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	for _, key := range cbSafeInputKeys {
		if key == "command" || key == "cmd" || key == "argv" {
			if s := cbCommandValue(args[key]); s != "" {
				return s
			}
		}
		if s := cbScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func isMCPToolName(lower, norm string) bool {
	return lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(norm, "mcp__") ||
		strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
}

func cbRawScalarAllowed(lower, norm string) bool {
	if isMCPToolName(lower, norm) {
		return false
	}
	switch norm {
	case "bash", "read", "apply_patch", "glob", "grep", "fetchurl", "task", "askuser":
		return true
	}
	return false
}

type cbOutcome struct {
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

func inspectCBOutcome(m map[string]any) cbOutcome {
	var out cbOutcome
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
			"totalDurationMs", "total_duration_ms", "latencyMs", "latency_ms", "duration",
		} {
			if raw, ok := mm[key]; ok && raw != nil {
				if n, ok := durationMSValue(raw); ok && n >= 0 && n <= maxDurationMS {
					dv := n
					out.explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "elapsedSeconds", "elapsed_seconds"} {
			if raw, ok := mm[key]; ok && raw != nil {
				if f, ok := anyFloatOK(raw); ok && f >= 0 && !math.IsNaN(f) && !math.IsInf(f, 0) {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						out.explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthyValue(mm[key]) {
				out.hasError = true
			}
		}
		if v, exists := mm["success"]; exists && v != nil && !truthyValue(v) {
			out.hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "declined"} {
			if truthyValue(mm[key]) {
				out.denied = true
			}
		}
		for _, key := range []string{"denied", "permissionDenied", "permission_denied"} {
			if truthyValue(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled", "canceledByUser", "cancelledByUser"} {
			if truthyValue(mm[key]) {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthyValue(mm[key]) || mapValueOptional(mm[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthyValue(mm[key]) {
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
	for _, key := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
		if sub := sources.Sub(m, key); sub != nil {
			apply(sub)
			for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result", "output"} {
				if inner := sources.Sub(sub, nested); inner != nil {
					apply(inner)
				}
			}
		}
	}
	if outMap, ok := m["output"].(map[string]any); ok {
		apply(outMap)
		for _, nested := range []string{"metadata", "toolUseResult", "tool_result", "result"} {
			if inner := sources.Sub(outMap, nested); inner != nil {
				apply(inner)
			}
		}
	}
	out.text = cbOutcomeText(m)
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

func (o *cbOutcome) applyStatusString(s string) {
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
		// completed/success results are foreground completions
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

func cbOutcomeText(m map[string]any) string {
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
	if out, ok := m["output"]; ok && out != nil {
		appendValue(out, 0)
	}
	if content, ok := m["content"]; ok && content != nil {
		appendValue(content, 0)
	}
	for _, key := range []string{"stdout", "stderr", "error", "error_message", "errorMessage", "message"} {
		if s, ok := m[key].(string); ok && s != "" {
			appendString(s)
		}
	}
	return b.String()
}

func finalizeCBOutcome(out cbOutcome, meta callMeta, rawResultTS time.Time) (*int, *int64, string) {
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
		} else if cbNoExitAcknowledgement(strings.ToLower(out.text)) {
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
	} else if meta.hasStart && !rawResultTS.IsZero() && !rawResultTS.Before(meta.startedAt) {
		if d := rawResultTS.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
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

func cbNoExitAcknowledgement(lower string) bool {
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

func outputText(out map[string]any) string {
	if s := anyString(out["text"]); s != "" {
		return s
	}
	if blocks, ok := out["content"].([]any); ok {
		return outputBlocksText(blocks)
	}
	if s := anyString(out["content"]); s != "" {
		return s
	}
	return ""
}

func outputBlocksText(blocks []any) string {
	var parts []string
	for _, raw := range blocks {
		switch item := raw.(type) {
		case string:
			parts = append(parts, item)
		case map[string]any:
			if s := anyString(item["text"]); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// ── helpers ─────────────────────────────────────────────────────────

func contentText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, raw := range t {
			if item, ok := raw.(map[string]any); ok {
				typ := strings.ToLower(strings.TrimSpace(anyString(item["type"])))
				if typ != "" && typ != "output_text" && typ != "input_text" && typ != "text" {
					continue
				}
				if s := anyString(item["text"]); s != "" {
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

func cbArgsInput(v any) string {
	return cbToolInput("", v)
}

func fmtCallID(seq int) string {
	return "codebuddy:call:" + strconv.Itoa(seq)
}

func timeFromAny(v any) time.Time {
	switch t := v.(type) {
	case float64:
		return timeFromMS(t)
	case int64:
		return timeFromMS(float64(t))
	case int:
		return timeFromMS(float64(t))
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return timeFromMS(f)
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC()
			}
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return timeFromMS(f)
		}
	}
	return time.Time{}
}

func timeFromMS(v float64) time.Time {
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

func timeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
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
	}
	return 0, false
}

func durationMSValue(v any) (int64, bool) {
	if f, ok := anyFloatOK(v); ok && f >= 0 && f <= maxDurationMS && math.Trunc(f) == f {
		return int64(f), true
	}
	return 0, false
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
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
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
