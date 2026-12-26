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
// Tool parts become classified call actions with native call IDs and paired
// result actions carrying status/exit codes (bash metadata.exit), output
// text exit-code fallback, and start/end durations. Symlinked/non-regular DB
// paths are refused and malformed rows/snapshot failures emit content-free
// diagnostics.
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
)

var (
	exitCodeRe     = regexp.MustCompile(`(?i)(?:Command exited with code|Process exited with code|Exit code:?)\s*(-?\d+)`)
	patchFileRe    = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to) File: (.+?)\s*$`)
	internalAgents = map[string]bool{
		"system": true, "title": true, "summary": true, "compaction": true,
		"checkpoint-writer": true, "dream": true, "distill": true,
		"reflection": true, "reflection-v2": true, "init": true,
		"recall": true, "memory": true,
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
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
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
	Summary    json.RawMessage `json:"summary"`
	Provenance json.RawMessage `json:"provenance"`
}

type partRow struct {
	id        string
	messageID string
	created   int64
	updated   int64
	data      partData
}

type partData struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Synthetic bool            `json:"synthetic"`
	Ignored   bool            `json:"ignored"`
	CallID    string          `json:"callID"`
	Tool      string          `json:"tool"`
	State     json.RawMessage `json:"state"`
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
		LIMIT ?`, opts.SinceMillis, maxSessions)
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
	startedMS, endedMS := sr.created, sr.updated
	if startedMS <= 0 {
		startedMS = endedMS
	}
	if endedMS <= 0 {
		endedMS = startedMS
	}
	if startedMS <= 0 {
		opts.Diagnostics.AddCount("malformed-session-row", 1, "MiMo Code session timestamp missing")
		return nil
	}
	startedAt, endedAt := msToTS(startedMS), msToTS(endedMS)
	sessionID := sources.SessionID(slug, sr.id)
	scanner := sources.NewPromptScanner()
	diag := opts.Diagnostics

	msgOrder := loadMessages(db, sr.id, sr.created, diag)
	partOrder := loadParts(db, sr.id, sr.created, diag)
	partsByMessage := map[string][]*partRow{}
	for _, p := range partOrder {
		partsByMessage[p.messageID] = append(partsByMessage[p.messageID], p)
	}

	isRoot := sr.parentID == ""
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
					if p.data.Type != "text" || p.data.Synthetic || p.data.Ignored {
						continue
					}
					if strings.TrimSpace(p.data.Text) != "" {
						scanner.ScanText(p.data.Text)
						sawContent = true
					}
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
		a := contract.ActionEvent{
			EventID:     "pending",
			SessionID:   sessionID,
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
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(dbPath, 1024)},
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

		status := strings.ToLower(strings.TrimSpace(state.Status))
		if status == "completed" || status == "error" {
			endMS := state.Time.End
			if endMS <= 0 {
				endMS = p.updated
			}
			if endMS <= 0 {
				endMS = callMS
			}
			var duration *int64
			if endMS > callMS {
				if ms := endMS - callMS; ms > 0 && ms <= maxDurationMS {
					duration = &ms
				}
			}
			var exitCode *int
			if code := exitCodeFromMetadata(state.Metadata); code != nil {
				exitCode = code
			} else if status == "error" {
				v := 1
				exitCode = &v
			} else if kind == "bash" {
				if code, ok := exitCodeFromOutput(state.Output); ok {
					v := code
					exitCode = &v
				}
			}
			resultType := "tool.result"
			if kind == "bash" {
				resultType = "command.result"
			}
			res := contract.ActionEvent{
				EventID:    "pending",
				SessionID:  sessionID,
				Seq:        0,
				TS:         msToTS(endMS),
				ToolName:   redact.Cap(tool, 200),
				Kind:       kind,
				ToolClass:  class,
				EventType:  resultType,
				ToolCallID: redact.Cap(callID, 200),
				SourceType: "artifact",
				Confidence: "high",
				SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(dbPath, 1024)},
			}
			if exitCode != nil {
				v := *exitCode
				res.ExitCode = &v
			}
			if duration != nil {
				v := *duration
				res.DurationMS = &v
			}
			drafts = append(drafts, actionDraft{ts: endMS, order: 1, idx: partIndex, event: res})
			partIndex++
		}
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
	return true
}

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]"
}

func mimoToolName(name string) string {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mcp__") || lower == "mcp" {
		return trimmed
	}
	switch lower {
	case "exec_command", "exec", "shell", "bash", "local_shell", "local_shell_call":
		return "bash"
	case "websearch":
		// Hosted web search is egress-capable; classify as fetch so it carries
		// egress_path/untrusted_content rather than local search read.
		return "web_fetch"
	case "actor":
		return "subagent_actor"
	}
	return trimmed
}

func mimoToolInput(tool string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	candidates := []map[string]any{m}
	if op, ok := m["operation"].(map[string]any); ok {
		candidates = append([]map[string]any{op}, candidates...)
	}
	for _, obj := range candidates {
		for _, key := range []string{"command", "cmd", "script", "commandLine", "command_line"} {
			if s := commandValue(obj[key]); s != "" {
				return s
			}
		}
		for _, key := range []string{"file_path", "filePath", "absolute_path", "path", "paths", "notebook_path", "target_file", "url"} {
			switch val := obj[key].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			case []any:
				for _, item := range val {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		for _, key := range []string{"query", "queries", "pattern", "summary", "description", "prompt", "message"} {
			switch val := obj[key].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			case []any:
				for _, item := range val {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		if patch, ok := obj["patch_text"].(string); ok && strings.TrimSpace(patch) != "" {
			if m := patchFileRe.FindStringSubmatch(patch); len(m) == 2 {
				return strings.TrimSpace(m[1])
			}
			return strings.TrimSpace(patch)
		}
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
			if s, ok := raw.(string); ok {
				parts = append(parts, s)
			} else {
				return ""
			}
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

func exitCodeFromMetadata(m map[string]any) *int {
	if len(m) == 0 {
		return nil
	}
	for _, key := range []string{"exit", "exitCode", "exit_code", "returncode"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		if n, ok := signedInt(v); ok && n >= -2147483648 && n <= 2147483647 {
			code := int(n)
			return &code
		}
	}
	return nil
}

func exitCodeFromOutput(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	m := exitCodeRe.FindAllStringSubmatch(text, -1)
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
