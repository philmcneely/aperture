// Package tau reads Tau coding-agent sessions under
// ${TAU_HOME:-~/.tau}/sessions/<project-dir>/<session-id>.jsonl, including
// child subagent transcripts under <project-dir>/<session-stem>.subagents/.
//
// Tau inherits Pi's provider-neutral message models: append-only JSONL entry
// trees with session_info, model_change, message (user, assistant, toolResult,
// bashExecution, custom, summaries), custom_message, compaction,
// branch_summary, label, leaf, and custom entries. Assistant messages carry
// text/thinking/toolCall blocks and normalized token usage (input excludes
// cache reads/writes); tool results pair by native toolCallId with bash
// details (exit_code, duration_seconds) or legacy trailing exit-code text.
// Subagent transcripts are enriched from their <id>.json sidecar for
// parent/root-session lineage, model, and time bounds, with the parent
// directory name as fallback when the sidecar is absent or malformed.
//
// Prompt-secret scanning is limited to visible human user text in main
// sessions: user text blocks (images excluded) on visible user messages with no
// hidden/visibility/synthetic/auto/hook/sender/custom flags are scanned after
// stripping known injected reminder/XML wrapper blocks; residual XML starting
// with '<' is skipped. Subagent-session prompts, custom messages, compaction
// and branch summaries, reasoning/thinking, assistant text, tool arguments'
// file contents, tool results, bash output, and session titles are never
// scanned or emitted. Assistant tool calls become classified actions with
// native or synthesized deduped call IDs, message TurnID/SubAgentId
// provenance, and safe scalar inputs only (commands/argv reduced for shell
// -lc, paths/URIs, patterns/queries/URLs, descriptions, AskUser questions,
// patch header paths, safe MCP scalars; never file contents, edit old/new
// strings, prompts, metadata bodies, summaries, or outputs). Tool results
// pair by native toolCallId with structured exit/duration/status/error/denial/
// cancellation/timeout/background/acknowledgement metadata and bash
// exit-code text/JSON fallback, foreground success 0, errors/denials 1,
// Decision deny on denials, explicit durations over timestamp deltas, and no
// invented exits for cancelled/timeout/background/in-progress/acknowledgement
// states. Append-only tree history is audited as recorded; rewound/abandoned
// branches are not hidden. Symlinked/non-regular artifacts and roots are
// refused and malformed metadata/JSONL and parse limits emit content-free
// diagnostics.
package tau

import (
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
)

const slug = "tau"

const (
	maxSessions        = 2000
	maxEntriesPerSess  = 50_000
	maxTurns           = 2000
	maxActions         = 5000
	maxSidecarBytes    = 1024 * 1024
	maxTranscriptBytes = 64 * 1024 * 1024
	maxDurationMS      = 31_536_000_000
	maxResultText      = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:(?:Command|Process) exited with code|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "local-command", "local-command-stdout",
		"local-command-stderr", "command-name", "command-message", "command-args",
		"environment_details", "environment-details", "user_info", "rules",
		"git_status", "attached_files", "memory", "context", "summary",
		"conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "skill-content", "skill_content", "timestamp",
		"task-notification", "task_notification", "compaction-summary",
		"user_rules", "workspace_layout", "active_file", "current_file",
		"cascade_rules", "cursor_rules", "additional_data", "ide_state",
		"open_files", "workspace", "warnings", "attachments", "attachment",
		"images", "image", "documents", "document", "user_context",
		"project_context", "context_files", "rules_applied", "relevant_memories",
		"memories", "memories_applied",
	}

	genericSafeInputKeys = []string{
		"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
		"working_directory", "workingDirectory", "cwd", "workdir", "directory", "dir",
		"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
		"notebook_path", "target_file", "targetFile", "source_path", "destination_path",
		"url", "uri", "query", "queries", "pattern", "patterns", "regex", "search_term",
		"searchTerm", "glob", "include", "description", "name", "title", "id", "target",
		"agent_type", "agentType", "subagent_type", "subagentType", "server",
		"serverName", "tool", "tool_name", "toolName", "resource", "resource_uri",
		"skill", "mode", "operation", "question", "questionnaire", "task_id", "taskId",
	}

	mcpSafeKeys = []string{
		"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
		"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
		"name", "id", "title", "target", "command", "cmd", "cwd", "workdir", "directory",
		"mode", "server", "serverName", "tool", "tool_name", "toolName", "resource",
		"resource_uri", "operation", "skill", "document_id", "documentId", "domain",
		"question", "questionnaire", "task_id", "taskId",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range tauRoots() {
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

func tauHomeDir() string {
	home, _ := os.UserHomeDir()
	if configured := strings.TrimSpace(os.Getenv("TAU_HOME")); configured != "" {
		return filepath.Clean(expandHomePath(home, configured))
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".tau")
}

func tauRoots() []string {
	dir := tauHomeDir()
	if dir == "" {
		return nil
	}
	return []string{filepath.Join(dir, "sessions")}
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	addSession := func(sess *contract.Session) {
		if sess == nil || beforeSince(sess, opts.SinceMillis) {
			return
		}
		key := strings.ToLower(sess.ExternalSessionID)
		if key != "" && seen[key] {
			return
		}
		if key != "" {
			seen[key] = true
		}
		count++
		out = append(out, *sess)
	}
	for _, root := range tauRoots() {
		if count >= maxSessions {
			reportLimit("additional Tau sessions skipped")
			break
		}
		info, err := os.Lstat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "Tau sessions root could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau sessions root refused")
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-directory", 1, "Tau sessions directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				reportLimit("additional Tau sessions skipped")
				break
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(root, name)
			st, err := os.Lstat(full)
			if err != nil {
				if !os.IsNotExist(err) {
					diag.AddCount("unreadable-directory", 1, "Tau project session directory could not be inspected")
				}
				continue
			}
			if st.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-session-artifact", 1, "symlinked Tau session artifact refused")
				continue
			}
			if st.IsDir() {
				projectEntries, err := os.ReadDir(full)
				if err != nil {
					diag.AddCount("unreadable-directory", 1, "Tau project session directory could not be read")
					continue
				}
				for _, pe := range projectEntries {
					if count >= maxSessions {
						reportLimit("additional Tau sessions skipped")
						break
					}
					pname := pe.Name()
					if strings.HasPrefix(pname, ".") {
						continue
					}
					pfull := filepath.Join(full, pname)
					pst, err := os.Lstat(pfull)
					if err != nil {
						if !os.IsNotExist(err) {
							diag.AddCount("unreadable-directory", 1, "Tau session artifact could not be inspected")
						}
						continue
					}
					if pst.Mode()&os.ModeSymlink != 0 {
						diag.AddCount("unsafe-session-artifact", 1, "symlinked Tau session artifact refused")
						continue
					}
					if pst.IsDir() {
						if !strings.HasSuffix(pname, ".subagents") {
							continue
						}
						subEntries, err := os.ReadDir(pfull)
						if err != nil {
							diag.AddCount("unreadable-directory", 1, "Tau subagent session directory could not be read")
							continue
						}
						for _, se := range subEntries {
							if count >= maxSessions {
								reportLimit("additional Tau sessions skipped")
								break
							}
							sname := se.Name()
							if strings.HasPrefix(sname, ".") || !strings.HasSuffix(sname, ".jsonl") {
								continue
							}
							sfp := filepath.Join(pfull, sname)
							sst, err := os.Lstat(sfp)
							if err != nil {
								if !os.IsNotExist(err) {
									diag.AddCount("unreadable-directory", 1, "Tau subagent transcript could not be inspected")
								}
								continue
							}
							if sst.Mode()&os.ModeSymlink != 0 || !sst.Mode().IsRegular() {
								diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau subagent transcript refused")
								continue
							}
							if sources.FileMTimeMS(sfp) < opts.SinceMillis {
								continue
							}
							stem := strings.TrimSuffix(sname, ".jsonl")
							if stem == "" {
								continue
							}
							sidecar := filepath.Join(pfull, stem+".json")
							before := count
							addSession(parseSessionFile(sfp, stem, full, true, sidecar, opts.Attribution, diag))
							if count > before && count >= maxSessions {
								reportLimit("additional Tau sessions skipped")
							}
						}
						continue
					}
					if !pst.Mode().IsRegular() {
						diag.AddCount("unsafe-session-artifact", 1, "non-regular Tau session artifact refused")
						continue
					}
					if !strings.HasSuffix(pname, ".jsonl") || pname == "index.jsonl" || pname == "archive.jsonl" {
						continue
					}
					if sources.FileMTimeMS(pfull) < opts.SinceMillis {
						continue
					}
					stem := strings.TrimSuffix(pname, ".jsonl")
					if stem == "" || stem == "index" || stem == "archive" {
						continue
					}
					before := count
					addSession(parseSessionFile(pfull, stem, full, false, "", opts.Attribution, diag))
					if count > before && count >= maxSessions {
						reportLimit("additional Tau sessions skipped")
					}
				}
				continue
			}
			if !st.Mode().IsRegular() {
				diag.AddCount("unsafe-session-artifact", 1, "non-regular Tau session transcript refused")
				continue
			}
			if !strings.HasSuffix(name, ".jsonl") || name == "index.jsonl" || name == "archive.jsonl" {
				continue
			}
			if sources.FileMTimeMS(full) < opts.SinceMillis {
				continue
			}
			stem := strings.TrimSuffix(name, ".jsonl")
			if stem == "" || stem == "index" || stem == "archive" {
				continue
			}
			before := count
			addSession(parseSessionFile(full, stem, "", false, "", opts.Attribution, diag))
			if count > before && count >= maxSessions {
				reportLimit("additional Tau sessions skipped")
			}
		}
	}
	return out, nil
}

// ── session parsing ─────────────────────────────────────────────────

type callMeta struct {
	tool       string
	kind       string
	class      string
	callID     string
	turnID     string
	sourcePath string
	ts         time.Time
}

type pendingResult struct {
	explicitExit *int
	hasTextExit  bool
	textExit     int
	duration     *int64
	isError      bool
	denied       bool
	timedOut     bool
	cancelled    bool
	background   bool
	inProgress   bool
	ack          bool
	tm           time.Time
	ts           string
}

type actionBuilder struct {
	sessionID     string
	sourcePath    string
	subAgentID    string
	diag          *sources.Diagnostics
	actions       []contract.ActionEvent
	calls         map[string]callMeta
	seenCalls     map[string]bool
	resultSeen    map[string]bool
	pending       map[string]pendingResult
	seq           int
	callSeq       int
	toolCalls     int
	limitReported bool
}

func newActionBuilder(sessionID, sourcePath, subAgentID string, diag *sources.Diagnostics) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		subAgentID: subAgentID,
		diag:       diag,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]pendingResult{},
	}
}

func (b *actionBuilder) reportLimit() {
	if b.limitReported || b.diag == nil {
		return
	}
	b.limitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional Tau actions skipped")
}

func tauExternalID(stem, projectDir string) string {
	stem = strings.TrimSpace(stem)
	if stem == "default" && projectDir != "" {
		return "default-" + filepath.Base(projectDir)
	}
	return stem
}

func parseSessionFile(fp, stem, projectDir string, isSubagent bool, sidecarPath string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	extID := tauExternalID(stem, projectDir)
	if isSubagent {
		extID = stem
	}
	if extID == "" {
		return nil
	}
	var sidecar map[string]any
	if isSubagent && sidecarPath != "" {
		doc, exists, ok := readOptionalJSON(sidecarPath, maxSidecarBytes, diag, "malformed-subagent-sidecar", "Tau subagent sidecar is malformed")
		if exists && !ok {
			doc = nil
		}
		sidecar = doc
	}

	info, err := os.Lstat(fp)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Tau session transcript could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau session transcript refused")
		return nil
	}
	if info.Size() > maxTranscriptBytes {
		diag.AddCount("parse-limit-reached", 1, "Tau session transcript exceeds size limit")
		return nil
	}
	sessionID := sources.SessionID(slug, extID)
	fileTm := time.Time{}
	if ms := sources.FileMTimeMS(fp); ms > 0 {
		fileTm = time.UnixMilli(ms).UTC()
	}
	provider := "tau"
	model := ""
	var startedTm, endedTm, lastEventTm time.Time
	updateBounds := func(tm time.Time) {
		if tm.IsZero() {
			return
		}
		if startedTm.IsZero() || tm.Before(startedTm) {
			startedTm = tm
		}
		if endedTm.IsZero() || tm.After(endedTm) {
			endedTm = tm
		}
	}
	if sidecar != nil {
		if m := strings.TrimSpace(sources.Str(sidecar, "model")); m != "" {
			model = m
		}
		for _, key := range []string{"createdAt", "startedAt", "endedAt"} {
			if tm, ok := tauParseTime(sidecar[key]); ok {
				updateBounds(tm)
			}
		}
	}

	subAgentID := ""
	if isSubagent {
		subAgentID = redact.Cap(extID, 200)
	}
	b := newActionBuilder(sessionID, fp, subAgentID, diag)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	sawContent := false
	recordCount := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		if recordCount >= maxEntriesPerSess {
			diag.AddCount("parse-limit-reached", 1, "additional Tau session entries skipped")
			return false
		}
		if rec == nil {
			diag.AddCount("malformed-session-line", 1, "Tau session entry is not a JSON object")
			return true
		}
		idx := recordCount
		recordCount++
		entryType := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
		entryID := strings.TrimSpace(sources.Str(rec, "id"))
		tm, hasTm := tauParseTime(rec["timestamp"])
		msg := sources.Sub(rec, "message")
		if (!hasTm || tm.IsZero()) && msg != nil {
			if mtm, ok := tauParseTime(msg["timestamp"]); ok {
				tm, hasTm = mtm, true
			}
		}
		if !hasTm || tm.IsZero() {
			if !lastEventTm.IsZero() {
				tm = lastEventTm.Add(time.Millisecond)
			} else if !fileTm.IsZero() {
				tm = fileTm.Add(time.Duration(idx) * time.Millisecond)
			} else {
				tm = time.UnixMilli(int64(idx)).UTC()
			}
		}
		updateBounds(tm)
		lastEventTm = tm
		ts := formatTS(tm)

		switch entryType {
		case "session_info":
			if created, ok := tauParseTime(rec["created_at"]); ok {
				updateBounds(created)
			} else if created, ok := tauParseTime(rec["createdAt"]); ok {
				updateBounds(created)
			}
		case "model_change":
			if p := strings.TrimSpace(sources.Str(rec, "provider")); p != "" {
				provider = p
			}
			m := strings.TrimSpace(sources.Str(rec, "model"))
			if m == "" {
				m = strings.TrimSpace(sources.Str(rec, "modelId"))
			}
			if m != "" {
				model = m
			}
		case "message":
			if msg == nil {
				diag.AddCount("malformed-session-entry", 1, "Tau message entry missing message object")
				return true
			}
			processMessage(rec, msg, entryID, extID, idx, tm, ts, isSubagent, &provider, &model, b, prompts, &turns, &sawContent, diag)
		case "compaction", "branch_summary":
			if usage := sources.Sub(rec, "usage"); usage != nil {
				if counts, ok := parseUsage(usage); ok {
					if len(turns) >= maxTurns {
						diag.AddCount("parse-limit-reached", 1, "additional Tau usage turns skipped")
						return true
					}
					turnModel := strings.TrimSpace(sources.Str(rec, "model"))
					turnProvider := strings.TrimSpace(sources.Str(rec, "provider"))
					if rp := strings.TrimSpace(sources.Str(rec, "response_provider")); rp != "" {
						turnProvider = rp
					} else if rp := strings.TrimSpace(sources.Str(rec, "responseProvider")); rp != "" {
						turnProvider = rp
					}
					if turnModel == "" {
						turnModel = model
					}
					if turnProvider == "" {
						turnProvider = provider
					}
					if turnModel != "" {
						model = turnModel
					}
					turnID := entryID
					if turnID == "" {
						turnID = fmt.Sprintf("%s:%s:%d", extID, entryType, idx)
					}
					turns = append(turns, contract.Turn{
						TurnID:           redact.Cap(turnID, 200),
						TS:               ts,
						ModelProvider:    redact.Cap(redact.Text(turnProvider), 200),
						ModelSlug:        redact.Cap(redact.Text(turnModel), 200),
						InputTokens:      counts.input,
						OutputTokens:     counts.output,
						CacheReadTokens:  counts.cacheRead,
						CacheWriteTokens: counts.cacheWrite,
					})
					sawContent = true
				}
			}
		}
		return true
	})

	if recordCount == 0 {
		return nil
	}
	if startedTm.IsZero() {
		startedTm = fileTm
	}
	if endedTm.IsZero() || endedTm.Before(startedTm) {
		endedTm = startedTm
	}
	if startedTm.IsZero() {
		diag.AddCount("malformed-session-header", 1, "Tau session timestamp missing")
		return nil
	}
	startedAt := formatTS(startedTm)
	endedAt := formatTS(endedTm)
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
	} else if len(turns) > maxTurns {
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
	if isSubagent {
		sess.SubAgentID = redact.Cap(extID, 200)
		parentID := ""
		if sidecar != nil {
			parentID = strings.TrimSpace(sources.Str(sidecar, "parentId"))
			if parentID == "" {
				parentID = strings.TrimSpace(sources.Str(sidecar, "parent_id"))
			}
			if parentID == "" {
				parentID = strings.TrimSpace(sources.Str(sidecar, "rootSessionId"))
			}
			if parentID == "" {
				parentID = strings.TrimSpace(sources.Str(sidecar, "root_session_id"))
			}
		}
		if parentID == "" {
			rootStem := strings.TrimSuffix(filepath.Base(filepath.Dir(fp)), ".subagents")
			if rootStem != "" && rootStem != filepath.Base(filepath.Dir(fp)) {
				parentID = tauExternalID(rootStem, projectDir)
			}
		}
		if parentID != "" && !strings.EqualFold(parentID, extID) {
			sess.ParentSessionID = sources.SessionID(slug, parentID)
		}
	}
	return sess
}

func processMessage(entry, msg map[string]any, entryID, extID string, idx int, tm time.Time, ts string, isSubagent bool, provider, model *string, b *actionBuilder, prompts *sources.PromptScanner, turns *[]contract.Turn, sawContent *bool, diag *sources.Diagnostics) {
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	turnID := entryID
	if turnID == "" {
		turnID = fmt.Sprintf("%s:entry:%d", extID, idx)
	}
	switch role {
	case "user":
		if strings.TrimSpace(sources.Str(msg, "custom_type")) != "" || strings.TrimSpace(sources.Str(msg, "customType")) != "" {
			return
		}
		if strings.TrimSpace(sources.Str(entry, "custom_type")) != "" || strings.TrimSpace(sources.Str(entry, "customType")) != "" {
			return
		}
		contentPresent := tauContentPresent(msg["content"])
		if contentPresent {
			*sawContent = true
		}
		if isSubagent || !tauPromptEligible(entry, msg) {
			return
		}
		for _, text := range tauUserPromptTexts(msg["content"]) {
			prompts.ScanText(text)
			*sawContent = true
		}
	case "assistant":
		content := msg["content"]
		msgCalls := 0
		switch v := content.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				*sawContent = true
			}
		case []any:
			for _, rawBlock := range v {
				block, ok := rawBlock.(map[string]any)
				if !ok {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(sources.Str(block, "type"))) {
				case "text":
					if strings.TrimSpace(sources.Str(block, "text")) != "" {
						*sawContent = true
					}
				case "toolcall", "tool_call":
					name := strings.TrimSpace(sources.Str(block, "name"))
					if name == "" {
						continue
					}
					*sawContent = true
					msgCalls++
					b.addCall(name, sources.Str(block, "id"), tauArgsInput(name, block["arguments"]), turnID, tm, ts)
				}
			}
		}
		for _, key := range []string{"tool_calls", "toolCalls"} {
			rawCalls, _ := msg[key].([]any)
			for _, rawCall := range rawCalls {
				call, ok := rawCall.(map[string]any)
				if !ok {
					continue
				}
				name := strings.TrimSpace(sources.Str(call, "name"))
				if name == "" {
					continue
				}
				*sawContent = true
				msgCalls++
				b.addCall(name, sources.Str(call, "id"), tauArgsInput(name, call["arguments"]), turnID, tm, ts)
			}
		}
		if p := strings.TrimSpace(sources.Str(msg, "provider")); p != "" {
			*provider = p
		}
		if p := strings.TrimSpace(sources.Str(msg, "responseProvider")); p != "" {
			*provider = p
		}
		if p := strings.TrimSpace(sources.Str(msg, "response_provider")); p != "" {
			*provider = p
		}
		msgModel := strings.TrimSpace(sources.Str(msg, "model"))
		if msgModel == "" {
			msgModel = strings.TrimSpace(sources.Str(msg, "responseModel"))
		}
		if msgModel == "" {
			msgModel = strings.TrimSpace(sources.Str(msg, "response_model"))
		}
		if msgModel != "" {
			*model = msgModel
		}
		if usage := sources.Sub(msg, "usage"); usage != nil {
			counts, ok := parseUsage(usage)
			if ok {
				if len(*turns) >= maxTurns {
					diag.AddCount("parse-limit-reached", 1, "additional Tau usage turns skipped")
					return
				}
				turn := contract.Turn{
					TurnID:           redact.Cap(turnID, 200),
					TS:               ts,
					ModelProvider:    redact.Cap(redact.Text(*provider), 200),
					ModelSlug:        redact.Cap(redact.Text(*model), 200),
					InputTokens:      counts.input,
					OutputTokens:     counts.output,
					CacheReadTokens:  counts.cacheRead,
					CacheWriteTokens: counts.cacheWrite,
				}
				if msgCalls > 0 {
					tc := msgCalls
					turn.ToolCallCount = &tc
				}
				*turns = append(*turns, turn)
				*sawContent = true
			}
		}
	case "toolresult", "tool_result", "tool":
		*sawContent = true
		callID := firstNonEmpty(
			sources.Str(msg, "toolCallId"),
			sources.Str(msg, "tool_call_id"),
			sources.Str(msg, "toolCallID"),
			sources.Str(msg, "toolCallid"),
		)
		if strings.TrimSpace(callID) == "" {
			return
		}
		rr := inspectTauOutcome(msg, tauContentText(msg["content"]))
		rr.tm = tm
		rr.ts = ts
		b.addResult(callID, rr)
	case "bashexecution", "bash_execution":
		command := strings.TrimSpace(sources.Str(msg, "command"))
		if command == "" {
			return
		}
		*sawContent = true
		callID := entryID
		if callID == "" {
			callID = fmt.Sprintf("%s:bash:%d", extID, idx)
		}
		if assigned, ok := b.addCall("bash", callID, command, turnID, tm, ts); ok {
			rr := inspectTauOutcome(msg, sources.Str(msg, "output"))
			if rr.cancelled || rr.timedOut || rr.background || rr.inProgress || rr.ack {
				rr.explicitExit = nil
			}
			rr.tm = tm
			rr.ts = ts
			b.addResult(assigned, rr)
		}
	case "", "custom", "branchsummary", "compactionsummary", "branch_summary", "compaction_summary":
		return
	default:
		return
	}
}

func (b *actionBuilder) addCall(name, callID, rawInput, turnID string, tm time.Time, ts string) (string, bool) {
	b.callSeq++
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "tau:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls[key] {
		return callID, false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	if len(b.actions) >= maxActions {
		b.reportLimit()
		return callID, true
	}
	kind, class, input, signals := sources.Classify(normalizeTauToolName(name), rawInput)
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
		SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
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
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, sourcePath: b.sourcePath, ts: tm}
	b.calls[key] = meta
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, rr pendingResult) {
	callID = strings.TrimSpace(callID)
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

func (b *actionBuilder) emitResult(meta callMeta, key string, rr pendingResult) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		b.reportLimit()
		return
	}
	duration := rr.duration
	if duration == nil && !meta.ts.IsZero() && !rr.tm.IsZero() {
		if ms := rr.tm.Sub(meta.ts).Milliseconds(); ms > 0 && ms <= maxDurationMS {
			duration = &ms
		}
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	ts := rr.ts
	if ts == "" {
		ts = formatTS(meta.ts)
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
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if b.subAgentID != "" {
		a.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	var exitCode *int
	switch {
	case rr.explicitExit != nil && *rr.explicitExit >= math.MinInt32 && *rr.explicitExit <= math.MaxInt32:
		v := *rr.explicitExit
		exitCode = &v
	case rr.denied:
		v := 1
		exitCode = &v
		a.Decision = "deny"
	case rr.timedOut || rr.cancelled || rr.background || rr.inProgress || rr.ack:
		exitCode = nil
	case meta.kind == "bash":
		if rr.hasTextExit && rr.textExit >= math.MinInt32 && rr.textExit <= math.MaxInt32 {
			v := rr.textExit
			exitCode = &v
		} else if rr.isError {
			v := 1
			exitCode = &v
		} else {
			v := 0
			exitCode = &v
		}
	case rr.isError:
		v := 1
		exitCode = &v
	}
	if exitCode != nil {
		v := *exitCode
		a.ExitCode = &v
	}
	if duration != nil && *duration >= 0 && *duration <= maxDurationMS {
		v := *duration
		a.DurationMS = &v
	}
	b.actions = append(b.actions, a)
	b.seq++
}

// ── content, args, usage, and metadata helpers ──────────────────────

func tauTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case int:
		return x != 0
	case int64:
		return x != 0
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0
	case string:
		s := strings.TrimSpace(x)
		return s != "" && s != "0" && !strings.EqualFold(s, "false") && !strings.EqualFold(s, "null")
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

func tauPromptEligible(entry, msg map[string]any) bool {
	for _, m := range []map[string]any{entry, msg} {
		if m == nil {
			continue
		}
		if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
			return false
		}
		for _, key := range []string{
			"hidden", "is_hidden", "isHidden", "hiddenFromUserViews", "hidden_from_user_views",
			"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
			"is_auto", "isAuto", "is_automated", "isAutomated", "host_authored", "hostAuthored",
		} {
			if tauTruthy(m[key]) {
				return false
			}
		}
		for _, key := range []string{"isUserVisible", "is_user_visible", "isVisible", "is_visible", "display"} {
			if v, exists := m[key]; exists && v != nil && !tauTruthy(v) {
				return false
			}
		}
		if v, exists := m["sender"]; exists && v != nil && tauTruthy(v) {
			return false
		}
		for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
		}
		for _, key := range []string{"custom_type", "customType"} {
			if strings.TrimSpace(sources.Str(m, key)) != "" {
				return false
			}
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
		if origin := m["origin"]; origin != nil {
			switch ox := origin.(type) {
			case string:
				if o := strings.ToLower(strings.TrimSpace(ox)); o == "host" || o == "system" {
					return false
				}
			case map[string]any:
				for _, key := range []string{"source", "kind", "origin"} {
					if s := strings.ToLower(strings.TrimSpace(sources.Str(ox, key))); s == "host" || s == "system" {
						return false
					}
				}
			}
		}
	}
	return true
}

func tauStripReminderBlocks(text string) string {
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

func tauUserPromptTexts(content any) []string {
	clean := func(text string) string {
		cleaned := strings.TrimSpace(tauStripReminderBlocks(text))
		if cleaned == "" || strings.HasPrefix(cleaned, "<") {
			return ""
		}
		return cleaned
	}
	switch v := content.(type) {
	case string:
		if cleaned := clean(v); cleaned != "" {
			return []string{cleaned}
		}
	case []any:
		var out []string
		for _, raw := range v {
			switch block := raw.(type) {
			case string:
				if cleaned := clean(block); cleaned != "" {
					out = append(out, cleaned)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
				if typ != "" && typ != "text" && typ != "input_text" {
					continue
				}
				if cleaned := clean(sources.Str(block, "text")); cleaned != "" {
					out = append(out, cleaned)
				}
			}
		}
		return out
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if typ == "" || typ == "text" || typ == "input_text" {
			if cleaned := clean(sources.Str(v, "text")); cleaned != "" {
				return []string{cleaned}
			}
		}
	}
	return nil
}

func tauContentPresent(content any) bool {
	switch v := content.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		for _, raw := range v {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
					return true
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ == "image" || typ == "text" || typ == "input_text" {
				return true
			}
		}
	}
	return false
}

func normalizeTauToolName(name string) string {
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
	case "bash", "exec_command", "execcommand", "write_stdin", "writestdin",
		"kill_bash", "killbash", "bashoutput", "bash_output", "shell",
		"shell_command", "shellcommand", "local_shell", "local_shell_call":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace", "delete":
		return "edit"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "grep", "search", "glob", "find", "ls", "list", "list_dir", "list_files":
		return "search"
	case "websearch", "web_search", "webfetch", "web_fetch", "fetch", "fetch_url", "fetchurl",
		"read_url_content", "x_search", "xsearch":
		return "web_fetch"
	case "actor", "task", "agent", "subagent", "delegate", "spawn_agent":
		return "subagent_actor"
	case "askuser", "ask_user", "question":
		return "ask_user"
	}
	return trimmed
}

func tauArgsMap(v any) (map[string]any, string) {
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
					if strings.HasPrefix(strings.TrimSpace(s), "{") {
						var nested map[string]any
						if json.Unmarshal([]byte(strings.TrimSpace(s)), &nested) == nil && nested != nil {
							return nested, ""
						}
					}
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

func tauScalar(v any) string {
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
			if s := tauScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func tauFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := tauScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func tauCandidates(m map[string]any) []map[string]any {
	if m == nil {
		return nil
	}
	var out []map[string]any
	add := func(v any) {
		if sub, _ := tauArgsMap(v); len(sub) > 0 {
			out = append(out, sub)
		}
	}
	add(m["operation"])
	out = append(out, m)
	add(m["input"])
	add(m["args"])
	add(m["arguments"])
	return out
}

func tauFirstCandidates(candidates []map[string]any, keys ...string) string {
	for _, obj := range candidates {
		if s := tauFirstScalar(obj, keys...); s != "" {
			return s
		}
	}
	return ""
}

func tauIsCommandTool(lower, norm string) bool {
	return norm == "bash" || strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || lower == "execute" || lower == "exec" ||
		strings.Contains(lower, "command") || strings.Contains(lower, "script") ||
		strings.Contains(lower, "write_stdin")
}

func tauIsReadTool(lower, norm string) bool {
	return norm == "read" || strings.Contains(lower, "read") || lower == "view" || lower == "cat"
}

func tauIsSearchTool(lower, norm string) bool {
	return norm == "search" || strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls" ||
		strings.Contains(lower, "list")
}

func tauIsWebTool(lower, norm string) bool {
	return norm == "web_fetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "http") || strings.Contains(lower, "browser") || lower == "curl"
}

func tauIsTaskTool(lower, norm string) bool {
	return norm == "subagent_actor" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate") || lower == "actor"
}

func tauArgsInput(name string, v any) string {
	m, rawString := tauArgsMap(v)
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(normalizeTauToolName(name))
	isMCP := lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
	if isMCP {
		if len(m) == 0 {
			return ""
		}
		for _, obj := range tauCandidates(m) {
			for _, key := range mcpSafeKeys {
				if s := tauScalar(obj[key]); s != "" {
					return s
				}
			}
			for _, container := range []string{"arguments", "argumentsJson", "args", "params", "parameters", "input", "operation"} {
				if nested, _ := tauArgsMap(obj[container]); len(nested) > 0 {
					for _, key := range mcpSafeKeys {
						if s := tauScalar(nested[key]); s != "" {
							return s
						}
					}
				}
			}
		}
		return ""
	}
	isPatch := strings.Contains(lower, "patch") || norm == "apply_patch"
	if len(m) == 0 {
		if rawString == "" {
			return ""
		}
		if isPatch {
			return tauPatchHeaderPath(rawString)
		}
		switch {
		case tauIsCommandTool(lower, norm), tauIsReadTool(lower, norm), tauIsSearchTool(lower, norm),
			tauIsWebTool(lower, norm):
			return rawString
		default:
			return ""
		}
	}
	if isPatch {
		for _, obj := range tauCandidates(m) {
			if p := tauFirstScalar(obj, "path", "file_path", "filePath", "absolute_path", "absolutePath"); p != "" {
				return p
			}
			for _, key := range []string{"patch", "patch_text", "patchText", "patch_content", "patchContent", "input", "diff"} {
				if s, ok := obj[key].(string); ok && s != "" {
					if p := tauPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
		}
		return ""
	}
	if tauIsCommandTool(lower, norm) {
		for _, obj := range tauCandidates(m) {
			if s := tauCommandInput(obj); s != "" {
				return s
			}
		}
		return ""
	}
	if norm == "subagent_actor" || tauIsTaskTool(lower, norm) {
		return tauFirstCandidates(tauCandidates(m), "description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	}
	if norm == "ask_user" || strings.Contains(lower, "ask") || strings.Contains(lower, "question") {
		if s := tauFirstCandidates(tauCandidates(m), "questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
	}
	switch {
	case tauIsWebTool(lower, norm):
		queryFirst := strings.Contains(lower, "search")
		for _, obj := range tauCandidates(m) {
			if queryFirst {
				if s := tauFirstScalar(obj, "query", "queries", "search_term", "searchTerm", "url", "uri"); s != "" {
					return s
				}
			} else {
				if s := tauFirstScalar(obj, "url", "uri", "query", "queries"); s != "" {
					return s
				}
			}
		}
	case tauIsSearchTool(lower, norm):
		for _, obj := range tauCandidates(m) {
			if s := tauFirstScalar(obj, "query", "queries", "pattern", "patterns", "regex",
				"search_term", "searchTerm", "glob", "include"); s != "" {
				return s
			}
			if s := tauFirstScalar(obj, "path", "paths", "file_path", "filePath", "absolute_path",
				"absolutePath", "directory", "dir", "cwd", "workdir"); s != "" {
				return s
			}
		}
	case tauIsReadTool(lower, norm), norm == "write", norm == "edit":
		for _, obj := range tauCandidates(m) {
			if s := tauFirstScalar(obj, "file_path", "filePath", "absolute_path", "absolutePath",
				"path", "paths", "notebook_path", "target_file", "targetFile", "source_path",
				"destination_path", "directory", "dir", "uri", "url"); s != "" {
				return s
			}
			for _, key := range []string{"edits", "files", "file_paths"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if edit, ok := item.(map[string]any); ok {
							if s := tauFirstScalar(edit, "path", "file_path", "filePath", "target_file"); s != "" {
								return s
							}
						} else if s := tauScalar(item); s != "" {
							return s
						}
					}
				}
			}
		}
	default:
		for _, obj := range tauCandidates(m) {
			if s := tauFirstScalar(obj, genericSafeInputKeys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func tauCommandInput(m map[string]any) string {
	if s := tauFirstScalar(m, "command_line", "commandLine", "cmd", "shell_command", "shellCommand"); s != "" {
		return s
	}
	if v, ok := m["command"]; ok && v != nil {
		base := tauCommandValue(v)
		if base != "" {
			if arr, ok := m["args"].([]any); ok && len(arr) > 0 {
				tokens := []string{base}
				for _, raw := range arr {
					if s := tauScalar(raw); s != "" {
						tokens = append(tokens, s)
					} else {
						return base
					}
				}
				if reduced := tauReduceShellInvocation(tokens); reduced != "" {
					return reduced
				}
				return strings.Join(tokens, " ")
			}
			return base
		}
	}
	if v, ok := m["argv"]; ok && v != nil {
		if s := tauCommandValue(v); s != "" {
			return s
		}
	}
	if s := tauFirstScalar(m, "script", "command_text", "commandText"); s != "" {
		return s
	}
	return ""
}

func tauCommandValue(v any) string {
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
				if s := firstNonEmpty(sources.Str(item, "value"), sources.Str(item, "text"), sources.Str(item, "command")); s != "" {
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
			if reduced := tauReduceShellInvocation(parts); reduced != "" {
				return reduced
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func tauReduceShellInvocation(parts []string) string {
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

func tauPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func tauContentText(content any) string {
	switch t := content.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, raw := range t {
			switch item := raw.(type) {
			case string:
				b.WriteString(item)
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				if typ == "" || typ == "text" || typ == "input_text" || typ == "output_text" {
					b.WriteString(sources.Str(item, "text"))
				}
			}
		}
		return b.String()
	case map[string]any:
		if s := sources.Str(t, "text"); s != "" {
			return s
		}
		return sources.Str(t, "content")
	}
	return ""
}

func inspectTauOutcome(msg map[string]any, text string) pendingResult {
	var rr pendingResult
	applyStatus := func(s string) {
		l := strings.ToLower(strings.TrimSpace(s))
		if l == "" {
			return
		}
		switch {
		case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"),
			strings.Contains(l, "blocked"), strings.Contains(l, "refused"):
			rr.denied = true
		case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
			rr.cancelled = true
		case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
			rr.timedOut = true
		case strings.Contains(l, "background"), strings.Contains(l, "async"):
			rr.background = true
		case strings.Contains(l, "error"), strings.Contains(l, "fail"):
			rr.isError = true
		case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
			strings.Contains(l, "running"), strings.Contains(l, "pending"),
			strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
			strings.Contains(l, "started"):
			rr.inProgress = true
		}
	}
	var walk func(any, int)
	walk = func(v any, depth int) {
		if v == nil || depth > 6 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for key := range x {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				rawVal := x[key]
				lower := strings.ToLower(key)
				switch lower {
				case "content", "output", "stdout", "stderr", "text", "diff", "patch",
					"oldtext", "newtext", "old_string", "new_string", "fulloutputpath",
					"full_output_path", "prompt", "body", "reasoning_content", "arguments", "input":
					continue
				}
				switch lower {
				case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
					if rawVal != nil {
						if n, ok := intValue(rawVal); ok {
							code := n
							rr.explicitExit = &code
						}
					}
				case "durationms", "duration_ms", "duration", "elapsedms", "elapsed_ms", "elapsed", "totaldurationms", "latency_ms", "latencyms":
					if n, ok := int64Value(rawVal); ok && n >= 0 && n <= maxDurationMS {
						ms := n
						rr.duration = &ms
					}
				case "durationseconds", "duration_seconds", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
					if f, ok := floatValue(rawVal); ok && f >= 0 {
						ms := int64(math.Round(f * 1000))
						if ms >= 0 && ms <= maxDurationMS {
							v := ms
							rr.duration = &v
						}
					}
				case "timedout", "timed_out":
					if tauTruthy(rawVal) {
						rr.timedOut = true
					}
				case "timeout":
					if tauTruthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.timedOut = true
					}
				case "cancelled", "canceled", "aborted", "interrupted":
					if tauTruthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.cancelled = true
					}
				case "background", "isbackground", "is_background", "backgrounded", "run_in_background":
					if tauTruthy(rawVal) {
						rr.background = true
					}
				case "denied", "rejected", "user_rejected", "userrejected", "permissiondenied", "permission_denied", "blocked":
					if tauTruthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.denied = true
					}
				case "error", "failure", "spawnerror", "spawn_error":
					if tauTruthy(rawVal) || mapValueMap(rawVal) != nil {
						rr.isError = true
					}
				case "iserror", "is_error":
					if tauTruthy(rawVal) {
						rr.isError = true
					}
				case "success":
					if b, ok := rawVal.(bool); ok && !b {
						rr.isError = true
					}
				case "ok":
					if b, ok := rawVal.(bool); ok && !b {
						rr.isError = true
					}
				case "status", "outcome", "state":
					if s := tauStatusString(rawVal); s != "" {
						applyStatus(s)
					}
				case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
					rr.ack = true
					if s := tauStatusString(rawVal); s != "" {
						applyStatus(s)
					}
				}
				switch rawVal.(type) {
				case map[string]any, []any:
					walk(rawVal, depth+1)
				}
			}
		case []any:
			for _, item := range x {
				walk(item, depth+1)
			}
		}
	}
	walk(msg, 0)
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	lowerText := strings.ToLower(text)
	for _, marker := range []string{
		"the user has declined", "user declined", "declined by user", "the user has rejected",
		"user rejected", "rejected by user", "permission denied", "denied by user",
		"user denied", "request was rejected", "user denied permission",
	} {
		if strings.Contains(lowerText, marker) {
			rr.denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lowerText, marker) {
			rr.timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lowerText, marker) {
			rr.cancelled = true
			break
		}
	}
	for _, marker := range []string{"command running in background", "background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lowerText, marker) {
			rr.background = true
			break
		}
	}
	for _, marker := range []string{"exit code is undefined", "exit status is unknown", "unknown exit code", "terminated without an exit code"} {
		if strings.Contains(lowerText, marker) {
			rr.ack = true
			break
		}
	}
	if code, ok := tauLastExitCode(text); ok {
		rr.hasTextExit = true
		rr.textExit = code
	}
	return rr
}

func tauStatusString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, key := range []string{"status", "state", "value", "name", "type"} {
			if s, ok := x[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func mapValueMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func tauLastExitCode(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var obj map[string]any
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &obj) == nil && obj != nil {
		for _, key := range []string{"exit", "exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode"} {
			if v, ok := obj[key]; ok {
				if n, ok := intValue(v); ok {
					return n, true
				}
			}
		}
	}
	matches := exitCodeRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return 0, false
	}
	m := matches[len(matches)-1]
	if len(m) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

type usageCounts struct {
	input, output, cacheRead, cacheWrite int64
}

func parseUsage(usage map[string]any) (usageCounts, bool) {
	read := func(keys ...string) int64 {
		for _, key := range keys {
			if v, ok := usage[key]; ok {
				if n, ok := int64Value(v); ok {
					if n < 0 {
						return 0
					}
					return n
				}
			}
		}
		return 0
	}
	counts := usageCounts{
		input:      read("input", "input_tokens", "prompt_tokens"),
		output:     read("output", "output_tokens", "completion_tokens"),
		cacheRead:  read("cacheRead", "cache_read", "cache_read_input_tokens"),
		cacheWrite: read("cacheWrite", "cache_write", "cache_creation_input_tokens"),
	}
	if counts.input == 0 && counts.output == 0 && counts.cacheRead == 0 && counts.cacheWrite == 0 {
		return usageCounts{}, false
	}
	return counts, true
}

func readOptionalJSON(path string, maxBytes int64, diag *sources.Diagnostics, malformedKind, malformedMsg string) (map[string]any, bool, bool) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, true
	}
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Tau session metadata could not be read")
		return nil, true, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau session metadata refused")
		return nil, true, false
	}
	if info.Size() > maxBytes {
		diag.AddCount("parse-limit-reached", 1, "Tau session metadata exceeds size limit")
		return nil, true, false
	}
	data, err := sources.ReadFileBounded(path, maxBytes)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Tau session metadata could not be read")
		return nil, true, false
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		diag.AddCount(malformedKind, 1, malformedMsg)
		return nil, true, false
	}
	return doc, true, true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func int64Value(v any) (int64, bool) {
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
			return int64Value(f)
		}
	}
	return 0, false
}

func intValue(v any) (int, bool) {
	n, ok := int64Value(v)
	if !ok || n < -2147483648 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

func floatValue(v any) (float64, bool) {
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
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

func tauParseTime(v any) (time.Time, bool) {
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
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	case float64:
		if tm := timeFromEpoch(t); !tm.IsZero() {
			return tm, true
		}
	case int64:
		if tm := timeFromEpoch(float64(t)); !tm.IsZero() {
			return tm, true
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			if tm := timeFromEpoch(f); !tm.IsZero() {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

func timeFromEpoch(v float64) time.Time {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return time.Time{}
	}
	if v >= 1e11 {
		return time.UnixMilli(int64(math.Round(v))).UTC()
	}
	sec := int64(math.Floor(v))
	ns := int64(math.Round((v - float64(sec)) * 1e9))
	if ns >= 1e9 {
		sec++
		ns -= 1e9
	}
	if ns < 0 {
		ns = 0
	}
	return time.Unix(sec, ns).UTC()
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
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
