// Package mimocode reads MiMo Code's SQLite session store
// (mimocode.db: session, message, part tables) through bounded WAL-safe
// snapshots.
//
// MiMo Code is an OpenCode-lineage TypeScript harness. Its database lives at
// <MIMOCODE_HOME>/data/mimocode.db when MIMOCODE_HOME is set to an absolute
// path, otherwise at ${XDG_DATA_HOME:-~/.local/share}/mimocode/mimocode.db.
// MIMOCODE_DB may override the database file directly (absolute, relative to
// the data directory, or :memory:). Each session row has id, parent_id (child
// subagent sessions) and millisecond created/updated bounds; message rows
// carry role-specific JSON (user/assistant model, provider, token counters,
// provenance, summary flags) and part rows carry text, reasoning, tool, file,
// step, compaction, checkpoint, and other structured payloads.
//
// Prompt-secret scanning is limited to genuine human user text in root
// sessions (parent_id empty): user text parts on messages with no provenance
// or summary envelope, excluding synthetic/ignored reminder parts, file
// payloads, internal background agents (title/summary/compaction/dream/
// distill/etc.), assistant text, reasoning, tool input/output, and raw DB
// payloads. Assistant messages with token counters become usage turns
// preserving the store's fresh input/output/cache read/cache write counters
// (MiMo already subtracts cache reads/writes from input) and per-message
// tool-call counts; sessions without usage emit a zero-token session_rollup.
// Tool parts become classified call actions with native or synthesized
// deduped call IDs, message TurnID/SubAgentId provenance, and safe scalar
// inputs only (commands/argv reduced for shell -lc, paths/URIs,
// patterns/queries/URLs, descriptions, AskUser questions, patch header paths,
// safe MCP scalars; never file contents, edit old/new strings, prompts,
// metadata bodies, summaries, or outputs). Paired result actions carry
// structured exit/duration/status/error/denial/cancellation/timeout/
// background/acknowledgement metadata and bash exit-code text/JSON fallback,
// foreground success 0, errors/denials 1, Decision deny on denials,
// explicit durations over timestamp deltas, and no invented exits for
// cancelled/timeout/background/in-progress/acknowledgement states. Symlinked/
// non-regular DB paths are refused and malformed rows/snapshot failures emit
// content-free diagnostics.
package mimocode

import (
	"database/sql"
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
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

const slug = "mimo-code"

const (
	maxSessions           = 2000
	maxMessagesPerSession = 20_000
	maxPartsPerSession    = 50_000
	maxTurns              = 2000
	maxActions            = 5000
	maxDurationMS         = 31_536_000_000
	maxResultText         = 256 * 1024
)

var (
	exitCodeRe     = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code|Exit status|exited with (?:exit )?(?:code|status)|failed with (?:exit )?code)\s*[:=]?\s*(-?\d+)`)
	patchFileRe    = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
	internalAgents = map[string]bool{
		"system": true, "title": true, "summary": true, "compaction": true,
		"checkpoint-writer": true, "dream": true, "distill": true,
		"reflection": true, "reflection-v2": true, "init": true,
		"recall": true, "memory": true,
	}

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
		"open_files", "workspace", "warnings", "system_alert", "attachments",
		"attachment", "images", "image", "documents", "document", "user_context",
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
	dbPath := mimoDBPath()
	if dbPath == "" {
		return false
	}
	info, err := os.Lstat(dbPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if !realMimoDir(filepath.Dir(dbPath)) {
		return false
	}
	return mimoSidecarsSafe(dbPath)
}

func mimoSidecarsSafe(dbPath string) bool {
	for _, suffix := range []string{"-wal", "-shm"} {
		info, err := os.Lstat(dbPath + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func realMimoDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func mimoDataDir() string {
	if configured := strings.TrimSpace(os.Getenv("MIMOCODE_HOME")); configured != "" {
		if !filepath.IsAbs(configured) {
			// The host rejects a relative MIMOCODE_HOME at startup.
			return ""
		}
		return filepath.Join(filepath.Clean(configured), "data")
	}
	if configured := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); configured != "" {
		return filepath.Join(filepath.Clean(configured), "mimocode")
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "mimocode")
}

func mimoDBPath() string {
	if override := strings.TrimSpace(os.Getenv("MIMOCODE_DB")); override != "" {
		if override == ":memory:" {
			return ""
		}
		if filepath.IsAbs(override) {
			return filepath.Clean(override)
		}
		data := mimoDataDir()
		if data == "" {
			return ""
		}
		return filepath.Join(data, override)
	}
	data := mimoDataDir()
	if data == "" {
		return ""
	}
	return filepath.Join(data, "mimocode.db")
}

type sessionRow struct {
	id       string
	parentID string
	created  int64
	updated  int64
}

type messageRow struct {
	id      string
	created int64
	data    messageData
	summary bool
}

type messageData struct {
	Role       string `json:"role"`
	Agent      string `json:"agent"`
	AgentID    string `json:"agentID"`
	ProviderID string `json:"providerID"`
	ModelID    string `json:"modelID"`
	Model      struct {
		ProviderID string `json:"providerID"`
		ModelID    string `json:"modelID"`
	} `json:"model"`
	Time struct {
		Created   int64 `json:"created"`
		Completed int64 `json:"completed"`
	} `json:"time"`
	Tokens struct {
		Input  int64 `json:"input"`
		Output int64 `json:"output"`
		Cache  struct {
			Read  int64 `json:"read"`
			Write int64 `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
	Summary                  json.RawMessage `json:"summary"`
	Provenance               json.RawMessage `json:"provenance"`
	Hidden                   bool            `json:"hidden"`
	IsHidden                 bool            `json:"isHidden"`
	HiddenFromUserViews      bool            `json:"hiddenFromUserViews"`
	HiddenFromUserViewsSnake bool            `json:"hidden_from_user_views"`
	Visibility               string          `json:"visibility"`
	Synthetic                bool            `json:"synthetic"`
	IsSynthetic              bool            `json:"isSynthetic"`
	IsSyntheticSnake         bool            `json:"is_synthetic"`
	AutoGenerated            bool            `json:"auto_generated"`
	AutoGeneratedCamel       bool            `json:"autoGenerated"`
	IsAuto                   bool            `json:"isAuto"`
	IsAutoSnake              bool            `json:"is_auto"`
	IsAutomated              bool            `json:"isAutomated"`
	IsAutomatedSnake         bool            `json:"is_automated"`
	Sender                   json.RawMessage `json:"sender"`
	HookEventName            string          `json:"hookEventName"`
	HookStatus               string          `json:"hookStatus"`
	UserMessageSource        string          `json:"userMessageSource"`
	Source                   string          `json:"source"`
	HostAuthored             bool            `json:"host_authored"`
	Origin                   json.RawMessage `json:"origin"`
	IsUserVisible            *bool           `json:"isUserVisible"`
	IsUserVisibleSnake       *bool           `json:"is_user_visible"`
	IsVisible                *bool           `json:"isVisible"`
	IsVisibleSnake           *bool           `json:"is_visible"`
}

type partRow struct {
	id        string
	messageID string
	created   int64
	updated   int64
	data      partData
}

type partData struct {
	Type          string          `json:"type"`
	Text          string          `json:"text"`
	Synthetic     bool            `json:"synthetic"`
	Ignored       bool            `json:"ignored"`
	Hidden        bool            `json:"hidden"`
	Visibility    string          `json:"visibility"`
	AutoGenerated bool            `json:"auto_generated"`
	IsSynthetic   bool            `json:"isSynthetic"`
	CallID        string          `json:"callID"`
	Tool          string          `json:"tool"`
	State         json.RawMessage `json:"state"`
}

type toolState struct {
	Status   string          `json:"status"`
	Input    json.RawMessage `json:"input"`
	Output   string          `json:"output"`
	Error    string          `json:"error"`
	Metadata map[string]any  `json:"metadata"`
	Time     struct {
		Start int64 `json:"start"`
		End   int64 `json:"end"`
	} `json:"time"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dbPath := mimoDBPath()
	if dbPath == "" {
		return nil, nil
	}
	info, err := os.Lstat(dbPath)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("sqlite-open-failed", 1, "MiMo Code database could not be inspected")
		}
		return nil, nil
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiMo Code database refused")
		return nil, nil
	}
	if !realMimoDir(filepath.Dir(dbPath)) {
		opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiMo Code data directory refused")
		return nil, nil
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		side, sideErr := os.Lstat(dbPath + suffix)
		if sideErr == nil && (side.Mode()&os.ModeSymlink != 0 || !side.Mode().IsRegular()) {
			opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular MiMo Code database sidecar refused")
			return nil, nil
		}
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-open-failed", 1, "MiMo Code database could not be opened")
		return nil, nil
	}
	defer cleanup()

	rows, err := db.Query(`
		SELECT id, COALESCE(parent_id, ''), time_created, time_updated
		FROM session
		WHERE time_updated >= ?
		ORDER BY time_updated DESC
		LIMIT ?`, opts.SinceMillis, maxSessions+1)
	if err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "MiMo Code session query failed")
		return nil, nil
	}
	var sessions []sessionRow
	malformedSessions := 0
	for rows.Next() {
		var r sessionRow
		if err := rows.Scan(&r.id, &r.parentID, &r.created, &r.updated); err != nil || strings.TrimSpace(r.id) == "" {
			malformedSessions++
			continue
		}
		r.id = strings.TrimSpace(r.id)
		r.parentID = strings.TrimSpace(r.parentID)
		sessions = append(sessions, r)
	}
	if err := rows.Err(); err != nil {
		opts.Diagnostics.AddCount("sqlite-query-failed", 1, "MiMo Code session query ended early")
	}
	_ = rows.Close()
	if malformedSessions > 0 {
		opts.Diagnostics.AddCount("malformed-session-row", malformedSessions, "MiMo Code session rows skipped")
	}
	if len(sessions) > maxSessions {
		sessions = sessions[:maxSessions]
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional MiMo Code sessions skipped")
	}

	var out []contract.Session
	seen := map[string]bool{}
	for _, sr := range sessions {
		if seen[sr.id] {
			continue
		}
		seen[sr.id] = true
		if sess := parseSession(db, dbPath, sr, opts); sess != nil {
			out = append(out, *sess)
		}
	}
	return out, nil
}

func parseSession(db *sql.DB, dbPath string, sr sessionRow, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	msgOrder := loadMessages(db, sr.id, sr.created, diag)
	partOrder := loadParts(db, sr.id, sr.created, diag)

	startedMS, endedMS := sr.created, sr.updated
	updateBounds := func(tm int64) {
		if tm <= 0 {
			return
		}
		if startedMS <= 0 || tm < startedMS {
			startedMS = tm
		}
		if tm > endedMS {
			endedMS = tm
		}
	}
	for _, m := range msgOrder {
		updateBounds(m.created)
		if m.data.Time.Created > 0 {
			updateBounds(m.data.Time.Created)
		}
		if m.data.Time.Completed > 0 {
			updateBounds(m.data.Time.Completed)
		}
	}
	for _, p := range partOrder {
		updateBounds(p.created)
		updateBounds(p.updated)
	}
	if startedMS <= 0 || endedMS <= 0 {
		if fileMS := sources.FileMTimeMS(dbPath); fileMS > 0 {
			if startedMS <= 0 {
				startedMS = fileMS
			}
			if endedMS <= 0 {
				endedMS = startedMS
			}
		}
	}
	if startedMS <= 0 {
		diag.AddCount("malformed-session-row", 1, "MiMo Code session timestamp missing")
		return nil
	}
	if endedMS <= 0 || endedMS < startedMS {
		endedMS = startedMS
	}
	startedAt, endedAt := msToTS(startedMS), msToTS(endedMS)
	sessionID := sources.SessionID(slug, sr.id)
	scanner := sources.NewPromptScanner()

	partsByMessage := map[string][]*partRow{}
	for _, p := range partOrder {
		partsByMessage[p.messageID] = append(partsByMessage[p.messageID], p)
	}

	isRoot := sr.parentID == ""
	subAgentID := ""
	if !isRoot {
		subAgentID = redact.Cap(sr.id, 200)
	}
	var turns []contract.Turn
	var drafts []actionDraft
	var lastProvider, lastModel string
	var lastUserProvider, lastUserModel string
	sawContent := false
	seenCalls := map[string]bool{}
	partIndex := 0

	for _, m := range msgOrder {
		role := strings.ToLower(strings.TrimSpace(m.data.Role))
		switch role {
		case "user":
			provider := firstNonEmpty(m.data.Model.ProviderID, m.data.ProviderID)
			model := firstNonEmpty(m.data.Model.ModelID, m.data.ModelID)
			if provider != "" {
				lastUserProvider = provider
			}
			if model != "" {
				lastUserModel = model
			}
			if provider != "" {
				lastProvider = provider
			}
			if model != "" {
				lastModel = model
			}
			if isRoot && isHumanPromptMessage(m) {
				for _, p := range partsByMessage[m.id] {
					if p.data.Type != "text" || p.data.Synthetic || p.data.Ignored ||
						p.data.Hidden || strings.TrimSpace(p.data.Visibility) != "" ||
						p.data.AutoGenerated || p.data.IsSynthetic {
						continue
					}
					cleaned := strings.TrimSpace(stripReminderBlocks(p.data.Text))
					if cleaned == "" || strings.HasPrefix(cleaned, "<") {
						continue
					}
					scanner.ScanText(cleaned)
					sawContent = true
				}
			}
		case "assistant":
			provider := firstNonEmpty(m.data.ProviderID, m.data.Model.ProviderID, lastUserProvider, lastProvider)
			model := firstNonEmpty(m.data.ModelID, m.data.Model.ModelID, lastUserModel, lastModel)
			if provider != "" {
				lastProvider = provider
			}
			if model != "" {
				lastModel = model
			}
			tsMS := m.data.Time.Created
			if tsMS <= 0 {
				tsMS = m.created
			}
			if tsMS <= 0 {
				tsMS = endedMS
			}
			in := nonNeg(m.data.Tokens.Input)
			out := nonNeg(m.data.Tokens.Output)
			cacheRead := nonNeg(m.data.Tokens.Cache.Read)
			cacheWrite := nonNeg(m.data.Tokens.Cache.Write)
			toolParts := 0
			for _, p := range partsByMessage[m.id] {
				if p.data.Type == "tool" && strings.TrimSpace(p.data.Tool) != "" {
					toolParts++
					sawContent = true
				} else if p.data.Type == "text" || p.data.Type == "reasoning" {
					if strings.TrimSpace(p.data.Text) != "" {
						sawContent = true
					}
				}
			}
			if in > 0 || out > 0 || cacheRead > 0 || cacheWrite > 0 {
				sawContent = true
				if len(turns) < maxTurns {
					tc := toolParts
					turns = append(turns, contract.Turn{
						TurnID:           redact.Cap(m.id, 200),
						TS:               msToTS(tsMS),
						ModelProvider:    redact.Cap(redact.Text(providerOrDefault(provider)), 200),
						ModelSlug:        redact.Cap(redact.Text(model), 200),
						InputTokens:      in,
						OutputTokens:     out,
						CacheReadTokens:  cacheRead,
						CacheWriteTokens: cacheWrite,
						ToolCallCount:    &tc,
					})
				} else {
					diag.AddCount("turn-limit-reached", 1, "additional MiMo Code usage turns skipped")
					diag.AddCount("parse-limit-reached", 1, "additional MiMo Code usage turns skipped")
				}
			}
		}
	}

	for _, p := range partOrder {
		if p.data.Type != "tool" {
			continue
		}
		tool := strings.TrimSpace(p.data.Tool)
		if tool == "" {
			continue
		}
		var state toolState
		if len(p.data.State) > 0 {
			_ = json.Unmarshal(p.data.State, &state)
		}
		callID := strings.TrimSpace(p.data.CallID)
		if callID == "" {
			callID = "mimo-code:call:" + p.id
		}
		callKey := strings.ToLower(callID)
		if seenCalls[callKey] {
			continue
		}
		seenCalls[callKey] = true
		callMS := state.Time.Start
		if callMS <= 0 {
			callMS = p.created
		}
		if callMS <= 0 {
			callMS = startedMS
		}
		input := mimoToolInput(tool, state.Input)
		kind, class, redactedInput, signals := sources.Classify(mimoToolName(tool), input)
		callTS := msToTS(callMS)
		turnID := redact.Cap(redact.Text(strings.TrimSpace(p.messageID)), 200)
		sourceRef := &contract.SourceRef{SourcePath: redact.Cap(dbPath, 1024)}
		a := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   sessionID,
			TurnID:      turnID,
			Seq:         0,
			TS:          callTS,
			ToolName:    redact.Cap(tool, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   sourceRef,
		}
		if subAgentID != "" {
			a.SubAgentID = subAgentID
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(redactedInput)
		}
		drafts = append(drafts, actionDraft{ts: callMS, order: 0, idx: partIndex, event: a})
		partIndex++
		sawContent = true

		outcome := inspectMimoOutcome(state, kind, callMS, p.updated)
		if !outcome.emitResult {
			continue
		}
		endMS := state.Time.End
		if endMS <= 0 {
			endMS = p.updated
		}
		if endMS <= 0 {
			endMS = callMS
		}
		resultType := "tool.result"
		if kind == "bash" {
			resultType = "command.result"
		}
		res := contract.ActionEvent{
			EventID:    "pending",
			SessionID:  sessionID,
			TurnID:     turnID,
			Seq:        0,
			TS:         msToTS(endMS),
			ToolName:   redact.Cap(tool, 200),
			Kind:       kind,
			ToolClass:  class,
			EventType:  resultType,
			ToolCallID: redact.Cap(callID, 200),
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  sourceRef,
			Decision:   outcome.decision,
		}
		if subAgentID != "" {
			res.SubAgentID = subAgentID
		}
		if outcome.exitCode != nil {
			v := *outcome.exitCode
			res.ExitCode = &v
		}
		if outcome.duration != nil {
			v := *outcome.duration
			res.DurationMS = &v
		}
		drafts = append(drafts, actionDraft{ts: endMS, order: 1, idx: partIndex, event: res})
		partIndex++
	}

	if len(turns) == 0 && !sawContent && len(drafts) == 0 && scanner.Hits() == nil {
		return nil
	}
	sort.SliceStable(drafts, func(i, j int) bool {
		if drafts[i].ts != drafts[j].ts {
			return drafts[i].ts < drafts[j].ts
		}
		if drafts[i].order != drafts[j].order {
			return drafts[i].order < drafts[j].order
		}
		return drafts[i].idx < drafts[j].idx
	})
	if len(drafts) > maxActions {
		diag.AddCount("action-limit-reached", 1, "additional MiMo Code actions skipped")
		diag.AddCount("parse-limit-reached", 1, "additional MiMo Code actions skipped")
		drafts = drafts[:maxActions]
	}
	actions := make([]contract.ActionEvent, 0, len(drafts))
	for i, d := range drafts {
		a := d.event
		a.Seq = i
		a.EventID = sources.EventID(sessionID, "parts", i)
		actions = append(actions, a)
	}
	if turns == nil {
		turns = []contract.Turn{}
	}
	if len(turns) == 0 {
		totalCalls := 0
		for _, d := range drafts {
			if d.order == 0 {
				totalCalls++
			}
		}
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(providerOrDefault(lastProvider)), 200),
			ModelSlug:     redact.Cap(redact.Text(lastModel), 200),
		}
		if totalCalls > 0 {
			tc := totalCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}

	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(sr.id, 200),
		Attribution:       opts.Attribution,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     scanner.Hits(),
	}
	if sr.parentID != "" {
		sess.SubAgentID = redact.Cap(sr.id, 200)
		sess.ParentSessionID = sources.SessionID(slug, sr.parentID)
	}
	return sess
}

type actionDraft struct {
	ts    int64
	order int
	idx   int
	event contract.ActionEvent
}

func loadMessages(db *sql.DB, sessionID string, fallbackMS int64, diag *sources.Diagnostics) []*messageRow {
	rows, err := db.Query(`
		SELECT id, time_created, data
		FROM message
		WHERE session_id = ?
		ORDER BY time_created, id
		LIMIT ?`, sessionID, maxMessagesPerSession+1)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "MiMo Code message query failed")
		return nil
	}
	defer rows.Close()
	var order []*messageRow
	malformed := 0
	for rows.Next() {
		if len(order) >= maxMessagesPerSession {
			diag.AddCount("message-limit-reached", 1, "additional MiMo Code messages skipped")
			diag.AddCount("parse-limit-reached", 1, "additional MiMo Code messages skipped")
			break
		}
		var id, raw string
		var created int64
		if err := rows.Scan(&id, &created, &raw); err != nil {
			malformed++
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			malformed++
			continue
		}
		var data messageData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			malformed++
			continue
		}
		if data.Time.Created <= 0 {
			data.Time.Created = created
		}
		if data.Time.Created <= 0 {
			data.Time.Created = fallbackMS
		}
		m := &messageRow{id: id, created: created, data: data, summary: hasJSONValue(data.Summary)}
		order = append(order, m)
	}
	if malformed > 0 {
		diag.AddCount("malformed-message-row", malformed, "MiMo Code message rows skipped")
	}
	return order
}

func loadParts(db *sql.DB, sessionID string, fallbackMS int64, diag *sources.Diagnostics) []*partRow {
	rows, err := db.Query(`
		SELECT id, message_id, time_created, time_updated, data
		FROM part
		WHERE session_id = ?
		ORDER BY time_created, id
		LIMIT ?`, sessionID, maxPartsPerSession+1)
	if err != nil {
		diag.AddCount("sqlite-query-failed", 1, "MiMo Code part query failed")
		return nil
	}
	defer rows.Close()
	var order []*partRow
	malformed := 0
	for rows.Next() {
		if len(order) >= maxPartsPerSession {
			diag.AddCount("part-limit-reached", 1, "additional MiMo Code parts skipped")
			diag.AddCount("parse-limit-reached", 1, "additional MiMo Code parts skipped")
			break
		}
		var id, messageID, raw string
		var created, updated int64
		if err := rows.Scan(&id, &messageID, &created, &updated, &raw); err != nil {
			malformed++
			continue
		}
		id = strings.TrimSpace(id)
		messageID = strings.TrimSpace(messageID)
		if id == "" || messageID == "" {
			malformed++
			continue
		}
		var data partData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			malformed++
			continue
		}
		if created <= 0 {
			created = fallbackMS
		}
		if updated <= 0 {
			updated = created
		}
		p := &partRow{id: id, messageID: messageID, created: created, updated: updated, data: data}
		order = append(order, p)
	}
	if malformed > 0 {
		diag.AddCount("malformed-part-row", malformed, "MiMo Code part rows skipped")
	}
	return order
}

func isHumanPromptMessage(m *messageRow) bool {
	if m == nil || strings.ToLower(strings.TrimSpace(m.data.Role)) != "user" {
		return false
	}
	if m.summary || hasJSONValue(m.data.Provenance) {
		return false
	}
	if internalAgents[strings.ToLower(strings.TrimSpace(m.data.Agent))] ||
		internalAgents[strings.ToLower(strings.TrimSpace(m.data.AgentID))] {
		return false
	}
	d := m.data
	if d.Hidden || d.IsHidden || d.HiddenFromUserViews || d.HiddenFromUserViewsSnake ||
		strings.TrimSpace(d.Visibility) != "" ||
		d.Synthetic || d.IsSynthetic || d.IsSyntheticSnake ||
		d.AutoGenerated || d.AutoGeneratedCamel || d.IsAuto || d.IsAutoSnake ||
		d.IsAutomated || d.IsAutomatedSnake ||
		d.HostAuthored || hasSenderValue(d.Sender) ||
		strings.TrimSpace(d.HookEventName) != "" || strings.TrimSpace(d.HookStatus) != "" {
		return false
	}
	if (d.IsUserVisible != nil && !*d.IsUserVisible) ||
		(d.IsUserVisibleSnake != nil && !*d.IsUserVisibleSnake) ||
		(d.IsVisible != nil && !*d.IsVisible) ||
		(d.IsVisibleSnake != nil && !*d.IsVisibleSnake) {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(d.UserMessageSource)); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(d.Source)); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
			"context", "wiki", "readiness", "injected":
			return false
		}
	}
	if op := strings.ToLower(strings.TrimSpace(originString(d.Origin))); op == "host" || op == "system" {
		return false
	}
	return true
}

func hasSenderValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]" && s != `""`
}

func originString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, key := range []string{"source", "kind", "origin"} {
			if v, ok := obj[key].(string); ok {
				return v
			}
		}
	}
	return ""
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

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]"
}

func mimoToolName(name string) string {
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
	case "exec_command", "execcommand", "exec", "shell", "bash", "local_shell", "local_shell_call",
		"shell_command", "shellcommand", "write_stdin", "writestdin", "kill_bash", "killbash",
		"bash_output", "bashoutput":
		return "bash"
	case "websearch", "web_search", "webfetch", "web_fetch", "fetch", "fetch_url", "fetchurl",
		"read_url_content", "x_search", "xsearch":
		// Web search/fetch is egress-capable; classify as fetch so it carries
		// egress_path/untrusted_content rather than local search read.
		return "web_fetch"
	case "actor", "task", "agent", "subagent", "delegate", "spawn_agent":
		return "subagent_actor"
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
	}
	return trimmed
}

func mimoArgsMap(v any) (map[string]any, string) {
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

func mimoSafeScalar(v any) string {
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
			if s := mimoSafeScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func mimoFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := mimoSafeScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func mimoCandidates(m map[string]any) []map[string]any {
	if m == nil {
		return nil
	}
	var out []map[string]any
	add := func(v any) {
		if sub, _ := mimoArgsMap(v); len(sub) > 0 {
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

func mimoToolInput(tool string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var rawAny any
	if err := json.Unmarshal(raw, &rawAny); err != nil {
		return ""
	}
	m, rawString := mimoArgsMap(rawAny)
	lower := strings.ToLower(strings.TrimSpace(tool))
	norm := strings.ToLower(mimoToolName(tool))
	isMCP := lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
	if isMCP {
		if len(m) == 0 {
			return ""
		}
		for _, obj := range mimoCandidates(m) {
			for _, key := range mcpSafeKeys {
				if s := mimoSafeScalar(obj[key]); s != "" {
					return s
				}
			}
			for _, container := range []string{"arguments", "argumentsJson", "args", "params", "parameters", "input", "operation"} {
				if nested, _ := mimoArgsMap(obj[container]); len(nested) > 0 {
					for _, key := range mcpSafeKeys {
						if s := mimoSafeScalar(nested[key]); s != "" {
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
			return mimoPatchHeaderPath(rawString)
		}
		switch {
		case isCommandToolName(lower, norm), isReadToolName(lower, norm), isSearchToolName(lower, norm),
			isWebToolName(lower, norm):
			return rawString
		default:
			return ""
		}
	}
	if isPatch {
		for _, obj := range mimoCandidates(m) {
			if p := mimoFirstScalar(obj, "path", "file_path", "filePath", "absolute_path", "absolutePath"); p != "" {
				return p
			}
			for _, key := range []string{"patch", "patch_text", "patchText", "patch_content", "patchContent", "input", "diff"} {
				if s, ok := obj[key].(string); ok && s != "" {
					if p := mimoPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
		}
		return ""
	}
	if isCommandToolName(lower, norm) {
		for _, obj := range mimoCandidates(m) {
			if s := mimoCommandInput(obj); s != "" {
				return s
			}
		}
		return ""
	}
	if isMCP {
		return ""
	}
	if norm == "subagent_actor" || isTaskToolName(lower, norm) {
		return mimoFirstCandidates(mimoCandidates(m), "description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	}
	if strings.Contains(lower, "ask") || strings.Contains(lower, "question") {
		if s := mimoFirstCandidates(mimoCandidates(m), "questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
	}
	switch {
	case isWebToolName(lower, norm):
		queryFirst := strings.Contains(lower, "search")
		for _, obj := range mimoCandidates(m) {
			if queryFirst {
				if s := mimoFirstScalar(obj, "query", "queries", "search_term", "searchTerm", "url", "uri"); s != "" {
					return s
				}
			} else {
				if s := mimoFirstScalar(obj, "url", "uri", "query", "queries"); s != "" {
					return s
				}
			}
		}
	case isSearchToolName(lower, norm):
		for _, obj := range mimoCandidates(m) {
			if s := mimoFirstScalar(obj, "query", "queries", "pattern", "patterns", "regex",
				"search_term", "searchTerm", "glob", "include"); s != "" {
				return s
			}
			if s := mimoFirstScalar(obj, "path", "paths", "file_path", "filePath", "absolute_path",
				"absolutePath", "directory", "dir", "cwd", "workdir"); s != "" {
				return s
			}
		}
	case isReadToolName(lower, norm), norm == "write", norm == "edit":
		for _, obj := range mimoCandidates(m) {
			if s := mimoFirstScalar(obj, "file_path", "filePath", "absolute_path", "absolutePath",
				"path", "paths", "notebook_path", "target_file", "targetFile", "source_path",
				"destination_path", "directory", "dir", "uri", "url"); s != "" {
				return s
			}
			for _, key := range []string{"edits", "files"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if edit, ok := item.(map[string]any); ok {
							if s := mimoFirstScalar(edit, "path", "file_path", "filePath", "target_file"); s != "" {
								return s
							}
						} else if s := mimoSafeScalar(item); s != "" {
							return s
						}
					}
				}
			}
		}
	default:
		for _, obj := range mimoCandidates(m) {
			if s := mimoFirstScalar(obj, genericSafeInputKeys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func mimoFirstCandidates(candidates []map[string]any, keys ...string) string {
	for _, obj := range candidates {
		if s := mimoFirstScalar(obj, keys...); s != "" {
			return s
		}
	}
	return ""
}

func isCommandToolName(lower, norm string) bool {
	return norm == "bash" || strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || lower == "execute" || lower == "exec" ||
		strings.Contains(lower, "command") || strings.Contains(lower, "script") ||
		strings.Contains(lower, "write_stdin")
}

func isReadToolName(lower, norm string) bool {
	return norm == "read" || strings.Contains(lower, "read") || lower == "view" || lower == "cat"
}

func isSearchToolName(lower, norm string) bool {
	return norm == "search" || strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "find") || lower == "ls" ||
		strings.Contains(lower, "list")
}

func isWebToolName(lower, norm string) bool {
	return norm == "web_fetch" || strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "http") || strings.Contains(lower, "browser") || lower == "curl"
}

func isTaskToolName(lower, norm string) bool {
	return norm == "subagent_actor" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate") || lower == "actor"
}

func mimoCommandInput(m map[string]any) string {
	if s := mimoFirstScalar(m, "command_line", "commandLine", "cmd", "shell_command", "shellCommand"); s != "" {
		return s
	}
	if v, ok := m["command"]; ok && v != nil {
		base := mimoCommandValue(v)
		if base != "" {
			if arr, ok := m["args"].([]any); ok && len(arr) > 0 {
				tokens := []string{base}
				for _, raw := range arr {
					if s := mimoSafeScalar(raw); s != "" {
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
	if v, ok := m["argv"]; ok && v != nil {
		if s := mimoCommandValue(v); s != "" {
			return s
		}
	}
	if s := mimoFirstScalar(m, "script", "command_text", "commandText"); s != "" {
		return s
	}
	return ""
}

func mimoCommandValue(v any) string {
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
			if reduced := reduceShellInvocation(parts); reduced != "" {
				return reduced
			}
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

func mimoPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

type mimoOutcome struct {
	emitResult bool
	exitCode   *int
	duration   *int64
	decision   string
}

func inspectMimoOutcome(state toolState, kind string, callMS, updatedMS int64) mimoOutcome {
	var out mimoOutcome
	var explicitExit *int
	var explicitDuration *int64
	hasError := strings.TrimSpace(state.Error) != ""
	denied, timedOut, cancelled, background, inProgress, acknowledgement := false, false, false, false, false, false
	terminal := false

	truthy := func(v any) bool {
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
	var applyStatus func(string)
	applyStatus = func(s string) {
		l := strings.ToLower(strings.TrimSpace(s))
		if l == "" {
			return
		}
		switch {
		case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
			denied = true
			terminal = true
		case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
			cancelled = true
			terminal = true
		case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
			timedOut = true
			terminal = true
		case strings.Contains(l, "background"), strings.Contains(l, "async"):
			background = true
			terminal = true
		case strings.Contains(l, "error"), strings.Contains(l, "fail"):
			hasError = true
			terminal = true
		case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
			strings.Contains(l, "running"), strings.Contains(l, "pending"),
			strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
			strings.Contains(l, "started"), strings.Contains(l, "acknowledg"):
			inProgress = true
		case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
			strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
			terminal = true
		}
	}
	statusString := func(m map[string]any, key string) string {
		v, ok := m[key]
		if !ok || v == nil {
			return ""
		}
		switch x := v.(type) {
		case string:
			return strings.TrimSpace(x)
		case map[string]any:
			for _, k := range []string{"status", "state", "value", "name", "type"} {
				if s, ok := x[k].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	var applyMap func(map[string]any, int)
	applyMap = func(m map[string]any, depth int) {
		if len(m) == 0 || depth > 4 {
			return
		}
		for _, key := range []string{"exit", "exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode", "return_code"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := signedInt(raw); ok && n >= -2147483648 && n <= 2147483647 {
					code := int(n)
					explicitExit = &code
				}
			}
		}
		for _, key := range []string{"duration_ms", "durationMs", "durationMS", "duration", "elapsed_ms", "elapsedMs", "elapsed", "totalDurationMs", "latency_ms", "latencyMs"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := signedInt(raw); ok && n >= 0 && n <= maxDurationMS {
					v := n
					explicitDuration = &v
				}
			}
		}
		for _, key := range []string{"duration_seconds", "durationSeconds", "elapsed_seconds", "elapsedSeconds", "wall_time_seconds", "wallTimeSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := floatValueMimo(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						v := ms
						explicitDuration = &v
					}
				}
			}
		}
		for _, key := range []string{"is_error", "isError", "error", "hasError", "has_error"} {
			if truthy(m[key]) {
				hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok && !v {
			hasError = true
		}
		for _, key := range []string{"user_rejected", "userRejected", "denied", "rejected", "permissionDenied", "permission_denied"} {
			if truthy(m[key]) || mapValueMimo(m[key]) != nil {
				denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthy(m[key]) {
				cancelled = true
			}
		}
		for _, key := range []string{"timed_out", "timedOut", "timeout"} {
			if truthy(m[key]) || mapValueMimo(m[key]) != nil {
				timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background"} {
			if truthy(m[key]) {
				background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusString(m, key); s != "" {
				applyStatus(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusString(m, key); s != "" {
				acknowledgement = true
				applyStatus(s)
			}
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lower := strings.ToLower(k)
			switch lower {
			case "output", "stdout", "stderr", "content", "text", "error", "input", "prompt", "body", "metadata":
				if lower == "metadata" {
					if sub := sources.Sub(m, k); sub != nil {
						applyMap(sub, depth+1)
					}
				}
				if lower == "error" {
					if sub := sources.Sub(m, k); sub != nil {
						applyMap(sub, depth+1)
					}
				}
				continue
			}
			if sub := sources.Sub(m, k); sub != nil {
				applyMap(sub, depth+1)
			}
		}
	}
	applyStatus(state.Status)
	if state.Metadata != nil {
		applyMap(state.Metadata, 0)
	}
	// Text markers are inspected in memory only and never emitted.
	text := state.Output
	if state.Error != "" {
		text += "\n" + state.Error
	}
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
			denied = true
			break
		}
	}
	for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
		if strings.Contains(lowerText, marker) {
			timedOut = true
			break
		}
	}
	for _, marker := range []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	} {
		if strings.Contains(lowerText, marker) {
			cancelled = true
			break
		}
	}
	for _, marker := range []string{"command running in background", "background shell started", "moved to background", "running in background", "backgrounded"} {
		if strings.Contains(lowerText, marker) {
			background = true
			break
		}
	}
	if strings.Contains(lowerText, "exit code is undefined") || strings.Contains(lowerText, "exit status is unknown") ||
		strings.Contains(lowerText, "unknown exit code") || strings.Contains(lowerText, "terminated without an exit code") {
		acknowledgement = true
	}
	status := strings.ToLower(strings.TrimSpace(state.Status))
	switch status {
	case "completed", "complete", "done", "success", "succeeded", "error", "failed", "failure",
		"cancelled", "canceled", "aborted", "interrupted", "timeout", "timed_out", "timedout",
		"denied", "rejected", "blocked", "background", "backgrounded":
		terminal = true
	}
	out.emitResult = terminal
	var exit *int
	switch {
	case explicitExit != nil:
		if *explicitExit >= -2147483648 && *explicitExit <= 2147483647 {
			v := *explicitExit
			exit = &v
		}
	case denied:
		v := 1
		exit = &v
	case timedOut || cancelled || background || inProgress || acknowledgement:
		exit = nil
	case kind == "bash":
		if code, ok := exitCodeFromOutput(text); ok && code >= -2147483648 && code <= 2147483647 {
			v := code
			exit = &v
		} else if mimoNoExitAcknowledgement(lowerText) {
			exit = nil
		} else if hasError {
			v := 1
			exit = &v
		} else {
			v := 0
			exit = &v
		}
	case hasError:
		v := 1
		exit = &v
	}
	out.exitCode = exit
	if denied {
		out.decision = "deny"
	}
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		out.duration = &v
	} else {
		endMS := state.Time.End
		if endMS <= 0 {
			endMS = updatedMS
		}
		if endMS > callMS {
			if ms := endMS - callMS; ms > 0 && ms <= maxDurationMS {
				out.duration = &ms
			}
		}
	}
	return out
}

func mimoNoExitAcknowledgement(lower string) bool {
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"command running in background", "background shell started", "running in background",
		"moved to background", "timed out", "command timed out", "timeout", "timed_out",
		"terminated by signal", "command was aborted before completion", "command aborted",
		"operation aborted", "interrupted", "canceled", "cancelled", "deadline exceeded",
		"exit code is undefined", "exit status is unknown", "unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func floatValueMimo(v any) (float64, bool) {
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

func mapValueMimo(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func exitCodeFromOutput(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var obj map[string]any
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &obj) == nil && obj != nil {
		for _, key := range []string{"exit", "exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode"} {
			if v, ok := obj[key]; ok {
				if n, ok := signedInt(v); ok && n >= -2147483648 && n <= 2147483647 {
					return int(n), true
				}
			}
		}
	}
	m := exitCodeRe.FindAllStringSubmatch(raw, -1)
	if len(m) == 0 {
		return 0, false
	}
	last := m[len(m)-1]
	if len(last) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(last[1]))
	if err != nil || code < -2147483648 || code > 2147483647 {
		return 0, false
	}
	return code, true
}

func signedInt(v any) (int64, bool) {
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
			if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < math.MinInt64 || f > math.MaxInt64 {
				return 0, false
			}
			return int64(f), true
		}
	}
	return 0, false
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "mimo-code"
	}
	return strings.TrimSpace(provider)
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}
