// Package kimicode reads Kimi Code CLI session stores under ~/.kimi-code
// (or KIMI_CODE_HOME). Each session lives in sessions/<workspaceId>/
// <sessionId>/ with state.json metadata and per-agent wire.jsonl journals
// under agents/<agentId>/wire.jsonl (main plus subagent instances).
//
// The wire journal is an append-only event log: turn.prompt and
// context.append_message carry prompts/messages, context.append_loop_event
// carries content.part/tool.call/tool.result/step.end events, and
// usage.record records token usage. Prompt-secret scanning is limited to
// genuine visible human root-session prompt text from the main agent;
// injected/system content, reminder/XML wrappers, hidden/synthetic/auto
// messages, subagent prompts, reasoning, tool output, and shell output are
// excluded. Tool calls become classified actions with native or synthesized
// deduped call IDs, artifact provenance, message/step TurnID, and safe scalar
// inputs only (commands/argv reduced for shell -lc, paths/URIs,
// patterns/queries/URLs, descriptions, AskUser questions, patch header path,
// safe MCP scalars; never file contents, edit old/new text, prompts, metadata
// bodies, or outputs). Tool results pair by tool call id with structured
// outcome metadata, bash exit-code text/JSON fallback, foreground success 0,
// errors/denials 1, cancelled/timeout/background/in-progress/acknowledgement
// results without invented exits, Decision deny on denials, explicit
// durations over timestamp deltas, and bounded content-free diagnostics.
// Symlinked/non-regular artifacts are refused.
package kimicode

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
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "kimi-code"

const (
	maxWorkspaces     = 100
	maxSessions       = 2000
	maxAgentsPerSess  = 100
	maxTurns          = 2000
	maxActions        = 5000
	maxStateJSONBytes = 2 * 1024 * 1024
	maxWireBytes      = 64 * 1024 * 1024
	maxDurationMS     = 31_536_000_000
	maxResultText     = 256 * 1024
)

var (
	exitCodeRe  = regexp.MustCompile(`(?i)(?:Exit code|Exit status|Command exited with code|Command failed with (?:exit )?code|Process exited with code|failed with (?:exit )?code|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|exit code is)\s*[:=]?\s*(-?\d+)`)
	patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete|Move to)(?: File)?: (.+?)\s*$`)

	reminderBlocks = []string{
		"system-reminder", "system_reminder", "system-notification", "system_notification",
		"system_alert", "system-alert", "task-notification", "local-command",
		"local-command-stdout", "local-command-stderr", "command-name", "command-message",
		"command-args", "environment_details", "environment-details", "user_info",
		"rules", "git_status", "attached_files", "memory", "memories",
		"memories_applied", "relevant_memories", "context", "summary",
		"conversation_summary", "agent_skills", "custom_subagents", "mcp",
		"repository_info", "project_layout", "files", "folders", "external_links",
		"skill", "skills", "timestamp", "user_rules", "workspace_layout",
		"active_file", "current_file", "additional_data", "ide_state", "open_files",
		"workspace", "warnings",
	}
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, stateDir := range paths.ResolveAll("kimi-code.state") {
		if realDir(stateDir) {
			return true
		}
	}
	return false
}

func realDir(path string) bool {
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
	scanned := 0
	for _, stateDir := range paths.ResolveAll("kimi-code.state") {
		info, err := os.Lstat(stateDir)
		if err != nil {
			if !os.IsNotExist(err) {
				diag.AddCount("unreadable-directory", 1, "kimi-code state directory could not be inspected")
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code state root refused")
			continue
		}
		sessionsRoot := filepath.Join(stateDir, "sessions")
		if dirReady(sessionsRoot, diag) {
			workspaces, err := os.ReadDir(sessionsRoot)
			if err != nil {
				diag.AddCount("unreadable-directory", 1, "kimi-code sessions directory could not be read")
			} else {
				workspaceCount := 0
				for _, ws := range workspaces {
					wsPath := filepath.Join(sessionsRoot, ws.Name())
					wsInfo, err := os.Lstat(wsPath)
					if err != nil {
						diag.AddCount("unreadable-file", 1, "kimi-code workspace could not be inspected")
						continue
					}
					if wsInfo.Mode()&os.ModeSymlink != 0 || !wsInfo.IsDir() {
						if wsInfo.Mode()&os.ModeSymlink != 0 {
							diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code workspace refused")
						}
						continue
					}
					if workspaceCount >= maxWorkspaces {
						diag.AddCount("workspace-limit-reached", 1, "additional kimi-code workspaces skipped")
						break
					}
					workspaceCount++
					sessionDirs, err := os.ReadDir(wsPath)
					if err != nil {
						diag.AddCount("unreadable-directory", 1, "kimi-code workspace sessions could not be read")
						continue
					}
					for _, sd := range sessionDirs {
						sdPath := filepath.Join(wsPath, sd.Name())
						sdInfo, err := os.Lstat(sdPath)
						if err != nil {
							diag.AddCount("unreadable-file", 1, "kimi-code session directory could not be inspected")
							continue
						}
						if sdInfo.Mode()&os.ModeSymlink != 0 {
							diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code session directory refused")
							continue
						}
						if !sdInfo.IsDir() {
							continue
						}
						if scanned >= maxSessions {
							diag.AddCount("session-limit-reached", 1, "additional kimi-code sessions skipped")
							break
						}
						scanned++
						processSessionDir(sdPath, sd.Name(), opts, seen, &out)
					}
				}
			}
		}
		// Imported sessions use a flat imported_sessions/<sessionId>/ layout.
		importedRoot := filepath.Join(stateDir, "imported_sessions")
		if dirReady(importedRoot, diag) {
			entries, err := os.ReadDir(importedRoot)
			if err != nil {
				diag.AddCount("unreadable-directory", 1, "kimi-code imported sessions directory could not be read")
				continue
			}
			for _, entry := range entries {
				entryPath := filepath.Join(importedRoot, entry.Name())
				entryInfo, err := os.Lstat(entryPath)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "kimi-code imported session could not be inspected")
					continue
				}
				if entryInfo.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code imported session refused")
					continue
				}
				if !entryInfo.IsDir() {
					continue
				}
				if scanned >= maxSessions {
					diag.AddCount("session-limit-reached", 1, "additional kimi-code sessions skipped")
					break
				}
				scanned++
				processSessionDir(entryPath, entry.Name(), opts, seen, &out)
			}
		}
	}
	return out, nil
}

// dirReady reports whether path is an existing non-symlink directory. Missing
// directories are ignored; unsafe/unreadable ones emit a bounded diagnostic.
func dirReady(path string, diag *sources.Diagnostics) bool {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-directory", 1, "kimi-code directory could not be inspected")
		}
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code directory refused")
		return false
	}
	return true
}

type stateMeta struct {
	id        string
	createdTS string
	updatedTS string
	parentID  string
}

func processSessionDir(dir, fallbackID string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session) {
	meta := readStateMeta(dir, opts.Diagnostics)
	sessionID := strings.TrimSpace(meta.id)
	if sessionID == "" {
		sessionID = strings.TrimSpace(fallbackID)
	}
	if sessionID == "" || seen[sessionID] {
		return
	}
	wireFiles := collectWireFiles(dir, opts.Diagnostics)
	if len(wireFiles) == 0 {
		return
	}
	fileTS := ""
	for _, wf := range wireFiles {
		if wf.modTS != "" {
			fileTS = wf.modTS
			break
		}
	}
	b := newSessionBuilder(opts.Attribution, opts.Diagnostics, sessionID, meta.createdTS, meta.updatedTS, meta.parentID)
	b.fileTS = fileTS
	for _, wf := range wireFiles {
		p := &wireParser{
			b:           b,
			agentID:     wf.agentID,
			isMain:      wf.agentID == "main",
			sourcePath:  wf.path,
			calls:       map[string]callMeta{},
			callAliases: map[string]string{},
			seenCalls:   map[string]bool{},
			seenResults: map[string]bool{},
		}
		_ = sources.EachLineWithDiagnostics(wf.path, opts.Diagnostics, func(rec map[string]any) bool {
			p.consume(rec)
			return true
		})
	}
	sess := b.finalize()
	if sess == nil || beforeSince(sess, opts.SinceMillis) {
		return
	}
	seen[sessionID] = true
	*out = append(*out, *sess)
}

func readStateMeta(dir string, diag *sources.Diagnostics) stateMeta {
	var meta stateMeta
	candidates := []string{
		filepath.Join(dir, "state.json"),
		filepath.Join(dir, "session-meta", "state.json"),
	}
	var raw map[string]any
	found := false
	for _, fp := range candidates {
		info, err := os.Lstat(fp)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			diag.AddCount("state-file-unreadable", 1, "kimi-code state.json could not be read")
			return meta
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code state file refused")
			return meta
		}
		if info.Size() > maxStateJSONBytes {
			diag.AddCount("parse-limit-reached", 1, "kimi-code state.json exceeds size limit")
			return meta
		}
		data, err := sources.ReadFileBounded(fp, maxStateJSONBytes)
		if err != nil {
			diag.AddCount("state-file-unreadable", 1, "kimi-code state.json could not be read")
			return meta
		}
		if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
			diag.AddCount("malformed-state-json", 1, "kimi-code state.json is malformed")
			return meta
		}
		found = true
		break
	}
	if !found {
		return meta
	}
	meta.id = strings.TrimSpace(sources.Str(raw, "id"))
	meta.createdTS = tsFromAny(raw["createdAt"])
	meta.updatedTS = tsFromAny(raw["updatedAt"])
	if fork := strings.TrimSpace(sources.Str(raw, "forkedFrom")); fork != "" {
		meta.parentID = parentExternalID(fork)
	}
	if custom := sources.Sub(raw, "custom"); custom != nil && meta.parentID == "" {
		if parent := strings.TrimSpace(sources.Str(custom, "parent_session_id")); parent != "" {
			meta.parentID = parentExternalID(parent)
		}
	}
	return meta
}

type wireFile struct {
	agentID string
	path    string
	modTS   string
}

func collectWireFiles(sessionDir string, diag *sources.Diagnostics) []wireFile {
	var out []wireFile
	limitReported := false
	addFile := func(agentID, path string, info os.FileInfo) {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code wire journal refused")
			return
		}
		if len(out) >= maxAgentsPerSess {
			if !limitReported {
				limitReported = true
				diag.AddCount("agent-limit-reached", 1, "additional kimi-code agents skipped")
			}
			return
		}
		if info.Size() > maxWireBytes {
			diag.AddCount("parse-limit-reached", 1, "kimi-code wire journal exceeds size limit")
			return
		}
		out = append(out, wireFile{
			agentID: agentID,
			path:    path,
			modTS:   info.ModTime().UTC().Format(time.RFC3339Nano),
		})
	}

	agentsDir := filepath.Join(sessionDir, "agents")
	if info, err := os.Lstat(agentsDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code agents directory refused")
		} else if agentEntries, err := os.ReadDir(agentsDir); err != nil {
			diag.AddCount("unreadable-directory", 1, "kimi-code agents directory could not be read")
		} else if len(agentEntries) > 0 {
			sort.Slice(agentEntries, func(i, j int) bool {
				if agentEntries[i].Name() == "main" {
					return true
				}
				if agentEntries[j].Name() == "main" {
					return false
				}
				return agentEntries[i].Name() < agentEntries[j].Name()
			})
			for _, entry := range agentEntries {
				agentPath := filepath.Join(agentsDir, entry.Name())
				agentInfo, err := os.Lstat(agentPath)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "kimi-code agent directory could not be inspected")
					continue
				}
				if agentInfo.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code agent directory refused")
					continue
				}
				if !agentInfo.IsDir() {
					continue
				}
				wirePath := filepath.Join(agentPath, "wire.jsonl")
				wireInfo, err := os.Lstat(wirePath)
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					diag.AddCount("unreadable-file", 1, "kimi-code wire journal could not be inspected")
					continue
				}
				addFile(entry.Name(), wirePath, wireInfo)
			}
			if len(out) > 0 {
				return out
			}
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-directory", 1, "kimi-code agents directory could not be inspected")
	}

	// Legacy layout: wire.jsonl at the session root plus subagents/<id>/wire.jsonl.
	rootWire := filepath.Join(sessionDir, "wire.jsonl")
	if wireInfo, err := os.Lstat(rootWire); err == nil {
		addFile("main", rootWire, wireInfo)
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-file", 1, "kimi-code wire journal could not be inspected")
	}
	subagentsDir := filepath.Join(sessionDir, "subagents")
	if info, err := os.Lstat(subagentsDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code subagents directory refused")
		} else if entries, err := os.ReadDir(subagentsDir); err == nil {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, entry := range entries {
				agentPath := filepath.Join(subagentsDir, entry.Name())
				agentInfo, err := os.Lstat(agentPath)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "kimi-code subagent directory could not be inspected")
					continue
				}
				if agentInfo.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-kimi-code-artifact", 1, "symlinked or non-regular kimi-code subagent directory refused")
					continue
				}
				if !agentInfo.IsDir() {
					continue
				}
				wirePath := filepath.Join(agentPath, "wire.jsonl")
				wireInfo, err := os.Lstat(wirePath)
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					diag.AddCount("unreadable-file", 1, "kimi-code subagent wire journal could not be inspected")
					continue
				}
				addFile(entry.Name(), wirePath, wireInfo)
			}
		} else {
			diag.AddCount("unreadable-directory", 1, "kimi-code subagents directory could not be read")
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-directory", 1, "kimi-code subagents directory could not be inspected")
	}
	return out
}

type sessionBuilder struct {
	attr      contract.Attribution
	diag      *sources.Diagnostics
	extID     string
	sessionID string

	stateStart string
	stateEnd   string
	parentID   string
	fileTS     string

	minTS   time.Time
	maxTS   time.Time
	hasTS   bool
	lastTS  string
	firstTS string

	stepTurns  []contract.Turn
	usageTurns []contract.Turn
	actions    []contract.ActionEvent
	prompts    *sources.PromptScanner
	seq        int
	modelProv  string
	modelSlug  string
	activity   bool

	actionLimitReported bool
	turnLimitReported   bool
}

func newSessionBuilder(attr contract.Attribution, diag *sources.Diagnostics, sessionID, start, end, parent string) *sessionBuilder {
	return &sessionBuilder{
		attr:       attr,
		diag:       diag,
		extID:      sessionID,
		sessionID:  sources.SessionID(slug, sessionID),
		stateStart: start,
		stateEnd:   end,
		parentID:   parent,
		prompts:    sources.NewPromptScanner(),
	}
}

func (b *sessionBuilder) reportActionLimit() {
	if b.actionLimitReported {
		return
	}
	b.actionLimitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional kimi-code actions skipped")
}

func (b *sessionBuilder) reportTurnLimit() {
	if b.turnLimitReported {
		return
	}
	b.turnLimitReported = true
	b.diag.AddCount("parse-limit-reached", 1, "additional kimi-code turns skipped")
}

func (b *sessionBuilder) touchTS(ts string) {
	if ts == "" {
		return
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return
	}
	t = t.UTC()
	if !b.hasTS || t.Before(b.minTS) {
		b.minTS = t
		b.firstTS = t.Format(time.RFC3339Nano)
	}
	if !b.hasTS || t.After(b.maxTS) {
		b.maxTS = t
	}
	b.hasTS = true
	b.lastTS = ts
}

func (b *sessionBuilder) appendAction(a contract.ActionEvent) {
	if len(b.actions) >= maxActions {
		b.reportActionLimit()
		return
	}
	b.actions = append(b.actions, a)
	b.seq++
}

func (b *sessionBuilder) appendTurn(dst *[]contract.Turn, t contract.Turn) {
	if len(*dst) >= maxTurns {
		b.reportTurnLimit()
		last := &(*dst)[len(*dst)-1]
		last.InputTokens += t.InputTokens
		last.OutputTokens += t.OutputTokens
		last.CacheReadTokens += t.CacheReadTokens
		last.CacheWriteTokens += t.CacheWriteTokens
		return
	}
	*dst = append(*dst, t)
}

func (b *sessionBuilder) finalize() *contract.Session {
	if !b.activity {
		return nil
	}
	var startT, endT time.Time
	addTS := func(s string) {
		if s == "" {
			return
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return
		}
		t = t.UTC()
		if startT.IsZero() || t.Before(startT) {
			startT = t
		}
		if endT.IsZero() || t.After(endT) {
			endT = t
		}
	}
	addTS(b.stateStart)
	addTS(b.stateEnd)
	if b.hasTS {
		if startT.IsZero() || b.minTS.Before(startT) {
			startT = b.minTS
		}
		if endT.IsZero() || b.maxTS.After(endT) {
			endT = b.maxTS
		}
	}
	if startT.IsZero() {
		addTS(b.fileTS)
	}
	if startT.IsZero() {
		return nil
	}
	if endT.IsZero() {
		endT = startT
	}
	startedTS := startT.UTC().Format(time.RFC3339Nano)
	endedTS := endT.UTC().Format(time.RFC3339Nano)
	turns := b.stepTurns
	if len(turns) == 0 {
		turns = b.usageTurns
	}
	if len(turns) == 0 {
		turns = []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(b.modelProv, 200),
			ModelSlug:     redact.Cap(b.modelSlug, 200),
		}}
	}
	sess := contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.extID, 200),
		Attribution:       b.attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           b.actions,
		PromptSecrets:     b.prompts.Hits(),
	}
	if b.parentID != "" && b.parentID != b.extID {
		sess.ParentSessionID = sources.SessionID(slug, b.parentID)
	}
	return &sess
}

type callMeta struct {
	name      string
	kind      string
	class     string
	turnID    string
	callID    string
	startedAt time.Time
	hasStart  bool
}

type wireParser struct {
	b           *sessionBuilder
	agentID     string
	isMain      bool
	sourcePath  string
	calls       map[string]callMeta
	callAliases map[string]string
	seenCalls   map[string]bool
	seenResults map[string]bool
	callSeq     int
}

func (p *wireParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *wireParser) consume(rec map[string]any) {
	typ := strings.ToLower(strings.TrimSpace(sources.Str(rec, "type")))
	if typ == "" || typ == "metadata" {
		return
	}
	ts := tsFromAny(rec["time"])
	if ts == "" {
		ts = tsFromAny(rec["timestamp"])
	}
	if ts != "" {
		p.b.touchTS(ts)
	}
	eventTS := firstNonEmpty(ts, p.b.lastTS, p.b.firstTS, p.b.stateStart, p.b.stateEnd, p.b.fileTS)
	if eventTS == "" {
		return
	}
	switch typ {
	case "turn.prompt", "turn.steer":
		p.b.activity = true
		if p.isMain && promptRecordEligible(rec) {
			p.scanPromptContent(rec, sources.Sub(rec, "message"), rec["input"])
		}
	case "context.append_message", "agent.message.appended":
		if msg := sources.Sub(rec, "message"); msg != nil {
			p.handleMessage(rec, msg, eventTS)
		}
	case "context.append_loop_event":
		if ev := sources.Sub(rec, "event"); ev != nil {
			p.handleLoopEvent(ev, eventTS)
		}
	case "usage.record":
		if usage := sources.Sub(rec, "usage"); usage != nil {
			p.b.activity = true
			p.appendUsageTurn(rec, usage, eventTS)
		}
	}
}

func (p *wireParser) scanPromptContent(rec, msg map[string]any, content any) {
	if !p.isMain {
		return
	}
	for _, part := range promptTextParts(content) {
		cleaned := strings.TrimSpace(stripReminderBlocks(part))
		if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) || looksLikeRawJSON(cleaned) {
			continue
		}
		p.b.prompts.ScanText(cleaned)
	}
}

func (p *wireParser) handleMessage(rec, msg map[string]any, eventTS string) {
	p.b.activity = true
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	msgID := firstNonEmpty(
		strings.TrimSpace(sources.Str(msg, "id")),
		strings.TrimSpace(sources.Str(rec, "messageId")),
		strings.TrimSpace(sources.Str(rec, "message_id")),
	)
	switch role {
	case "user":
		if p.isMain && promptMessageEligible(rec, msg) {
			p.scanPromptContent(rec, msg, msg["content"])
		}
	case "assistant":
		tcs, _ := msg["toolCalls"].([]any)
		if len(tcs) == 0 {
			tcs, _ = msg["tool_calls"].([]any)
		}
		for _, item := range tcs {
			tc, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p.addToolCallFromMap(tc, eventTS, msgID)
		}
		if blocks, ok := msg["content"].([]any); ok {
			for _, item := range blocks {
				block, ok := item.(map[string]any)
				if !ok {
					continue
				}
				bt := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
				if bt == "toolcall" || bt == "tool_call" || bt == "tool_use" {
					p.addToolCallFromMap(block, eventTS, msgID)
				}
			}
		}
	case "tool":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(msg, "toolCallId")),
			strings.TrimSpace(sources.Str(msg, "tool_call_id")),
		)
		p.addToolResult(callID, msg, nil, eventTS, msgID)
	}
}

func (p *wireParser) addToolCallFromMap(tc map[string]any, eventTS, turnID string) {
	name := strings.TrimSpace(sources.Str(tc, "name"))
	args := tc["arguments"]
	if fn := sources.Sub(tc, "function"); fn != nil {
		if name == "" {
			name = strings.TrimSpace(sources.Str(fn, "name"))
		}
		if args == nil {
			args = fn["arguments"]
		}
	}
	if args == nil {
		if input, ok := tc["input"]; ok {
			args = input
		}
	}
	if name == "" {
		return
	}
	callID := strings.TrimSpace(sources.Str(tc, "id"))
	p.addToolCall(name, callID, args, eventTS, turnID)
}

func (p *wireParser) handleLoopEvent(ev map[string]any, eventTS string) {
	et := strings.ToLower(strings.TrimSpace(sources.Str(ev, "type")))
	p.b.activity = true
	switch et {
	case "tool.call":
		name := strings.TrimSpace(sources.Str(ev, "name"))
		if name == "" {
			name = strings.TrimSpace(sources.Str(ev, "toolName"))
		}
		if name == "" {
			name = strings.TrimSpace(sources.Str(ev, "tool_name"))
		}
		if name == "" {
			return
		}
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(ev, "toolCallId")),
			strings.TrimSpace(sources.Str(ev, "tool_call_id")),
		)
		args := ev["args"]
		if raw := strings.TrimSpace(sources.Str(ev, "argsRaw")); raw != "" {
			args = raw
		}
		uuid := strings.TrimSpace(sources.Str(ev, "uuid"))
		key := p.addToolCall(name, callID, args, eventTS, eventTurnID(ev))
		if uuid != "" && key != "" {
			p.callAliases[strings.ToLower(uuid)] = key
		}
	case "tool.result":
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(ev, "toolCallId")),
			strings.TrimSpace(sources.Str(ev, "tool_call_id")),
		)
		if callID == "" {
			if parent := strings.TrimSpace(sources.Str(ev, "parentUuid")); parent != "" {
				if key, ok := p.callAliases[strings.ToLower(parent)]; ok {
					if meta, ok := p.calls[key]; ok {
						callID = meta.callID
					}
				}
			}
		}
		details := sources.Sub(ev, "result")
		if details == nil {
			details = map[string]any{}
		}
		p.addToolResult(callID, details, ev, eventTS, eventTurnID(ev))
	case "step.end":
		provider := strings.TrimSpace(sources.Str(ev, "provider"))
		model := strings.TrimSpace(sources.Str(ev, "model"))
		if provider != "" {
			p.b.modelProv = provider
		}
		if model != "" {
			p.b.modelSlug = model
		}
		if usage := sources.Sub(ev, "usage"); usage != nil {
			id := strings.TrimSpace(sources.Str(ev, "uuid"))
			if id == "" {
				id = fmt.Sprintf("step_%d", len(p.b.stepTurns))
			}
			in, out, cr, cw := tokensFromUsage(usage)
			p.b.appendTurn(&p.b.stepTurns, contract.Turn{
				TurnID:           redact.Cap(id, 200),
				TS:               eventTS,
				ModelProvider:    redact.Cap(provider, 200),
				ModelSlug:        redact.Cap(model, 200),
				InputTokens:      in,
				OutputTokens:     out,
				CacheReadTokens:  cr,
				CacheWriteTokens: cw,
			})
		}
	}
}

func eventTurnID(ev map[string]any) string {
	return firstNonEmpty(
		strings.TrimSpace(sources.Str(ev, "stepUuid")),
		strings.TrimSpace(sources.Str(ev, "step_uuid")),
		strings.TrimSpace(sources.Str(ev, "turnId")),
		strings.TrimSpace(sources.Str(ev, "turn_id")),
	)
}

func (p *wireParser) appendUsageTurn(rec map[string]any, usage map[string]any, eventTS string) {
	provider := strings.TrimSpace(sources.Str(rec, "provider"))
	model := strings.TrimSpace(sources.Str(rec, "model"))
	if provider != "" && p.b.modelProv == "" {
		p.b.modelProv = provider
	}
	if model != "" {
		p.b.modelSlug = model
	}
	in, out, cr, cw := tokensFromUsage(usage)
	p.b.appendTurn(&p.b.usageTurns, contract.Turn{
		TurnID:           fmt.Sprintf("usage_%d", len(p.b.usageTurns)),
		TS:               eventTS,
		ModelProvider:    redact.Cap(provider, 200),
		ModelSlug:        redact.Cap(model, 200),
		InputTokens:      in,
		OutputTokens:     out,
		CacheReadTokens:  cr,
		CacheWriteTokens: cw,
	})
}

func (p *wireParser) addToolCall(name, callID string, rawArgs any, eventTS, turnID string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			p.callSeq++
			candidate := fmt.Sprintf("kimi:call:%s:%d", p.agentID, p.callSeq)
			if !p.seenCalls[strings.ToLower(candidate)] {
				callID = candidate
				break
			}
		}
		if callID == "" {
			return ""
		}
	}
	key := strings.ToLower(callID)
	if p.seenCalls[key] {
		return key
	}
	p.seenCalls[key] = true
	normName := normalizeKimiToolName(name)
	safeInput := kimiToolInput(name, rawArgs)
	kind, class, input, signals := sources.Classify(normName, safeInput)
	started, _ := time.Parse(time.RFC3339Nano, eventTS)
	meta := callMeta{
		name: name, kind: kind, class: class, turnID: turnID, callID: callID,
		startedAt: started, hasStart: !started.IsZero(),
	}
	p.calls[key] = meta
	a := contract.ActionEvent{
		EventID:     sources.EventID(p.b.sessionID, "wire", p.b.seq),
		SessionID:   p.b.sessionID,
		TurnID:      redact.Cap(redact.Text(turnID), 200),
		Seq:         p.b.seq,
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
	}
	if !p.isMain {
		a.SubAgentID = redact.Cap(p.agentID, 200)
	}
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	p.b.appendAction(a)
	return key
}

func (p *wireParser) addToolResult(callID string, details, rec map[string]any, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if p.seenResults[key] {
		return
	}
	meta, ok := p.calls[key]
	if !ok {
		return
	}
	p.seenResults[key] = true
	outcome := inspectKimiOutcome(meta, details, rec, eventTS)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	resultTurn := firstNonEmpty(meta.turnID, turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(p.b.sessionID, "wire", p.b.seq),
		SessionID:  p.b.sessionID,
		TurnID:     redact.Cap(redact.Text(resultTurn), 200),
		Seq:        p.b.seq,
		TS:         eventTS,
		ToolName:   redact.Cap(redact.Text(meta.name), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(redact.Text(meta.callID), 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   outcome.decision,
	}
	if !p.isMain {
		a.SubAgentID = redact.Cap(p.agentID, 200)
	}
	if outcome.exitCode != nil {
		v := *outcome.exitCode
		a.ExitCode = &v
	}
	if outcome.duration != nil {
		v := *outcome.duration
		a.DurationMS = &v
	}
	p.b.appendAction(a)
}

// ── prompt gating ────────────────────────────────────────────────────

func promptRecordEligible(rec map[string]any) bool {
	if rec == nil {
		return false
	}
	if strings.TrimSpace(sources.Str(rec, "agentId")) != "" &&
		!strings.EqualFold(strings.TrimSpace(sources.Str(rec, "agentId")), "main") {
		return false
	}
	if !eligibleFlagMap(rec, nil) {
		return false
	}
	if trigger := strings.ToLower(strings.TrimSpace(sources.Str(rec, "trigger"))); trigger != "" {
		switch trigger {
		case "normal", "user", "manual":
		default:
			return false
		}
	}
	return humanOrigin(originFrom(rec, nil))
}

func promptMessageEligible(rec, msg map[string]any) bool {
	if msg == nil {
		return false
	}
	if strings.ToLower(strings.TrimSpace(sources.Str(msg, "role"))) != "user" {
		return false
	}
	if rec != nil {
		if agent := strings.TrimSpace(sources.Str(rec, "agentId")); agent != "" && !strings.EqualFold(agent, "main") {
			return false
		}
		if trigger := strings.ToLower(strings.TrimSpace(sources.Str(rec, "trigger"))); trigger != "" {
			switch trigger {
			case "normal", "user", "manual":
			default:
				return false
			}
		}
		if !eligibleFlagMap(rec, msg) {
			return false
		}
	}
	if !eligibleFlagMap(msg, nil) {
		return false
	}
	if agent := strings.TrimSpace(sources.Str(msg, "agentId")); agent != "" && !strings.EqualFold(agent, "main") {
		return false
	}
	if origin := originFrom(rec, msg); !humanOrigin(origin) {
		return false
	}
	return true
}

func eligibleFlagMap(m, other map[string]any) bool {
	if m == nil {
		return true
	}
	if strings.TrimSpace(sources.Str(m, "visibility")) != "" {
		return false
	}
	for _, key := range []string{
		"hiddenFromUserViews", "hidden_from_user_views", "hidden", "is_hidden", "isHidden",
		"synthetic", "is_synthetic", "isSynthetic", "auto_generated", "autoGenerated",
		"is_auto", "isAuto", "is_automated", "isAutomated", "automated", "auto", "automatic",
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
	if v, exists := m["operatorMessage"]; exists && v != nil {
		return false
	}
	if v, exists := m["runtimeContext"]; exists && v != nil {
		return false
	}
	if truthyValue(m["runtimeContextCarrier"]) {
		return false
	}
	for _, key := range []string{"hookEventName", "hook_event_name", "hookStatus", "hook_status", "customType", "custom_type"} {
		if strings.TrimSpace(sources.Str(m, key)) != "" {
			return false
		}
	}
	if prov := sources.Sub(m, "provenance"); prov != nil && len(prov) > 0 {
		switch strings.ToLower(strings.TrimSpace(sources.Str(prov, "kind"))) {
		case "", "external_user", "user":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "source"))); source != "" {
		switch source {
		case "web", "desktop", "cli", "cli_tui", "cli_exec", "cli_acp", "slack", "jira",
			"linear", "microsoft-teams", "google-chat", "sessions_api", "api", "sdk",
			"ios", "imessage", "user", "human", "manual":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(sources.Str(m, "userMessageSource"))); source != "" {
		switch source {
		case "web", "desktop", "cli", "cli_tui", "cli_exec", "cli_acp", "slack", "jira",
			"linear", "microsoft-teams", "google-chat", "sessions_api", "api", "sdk",
			"ios", "imessage", "user", "human", "manual":
		default:
			return false
		}
	}
	if meta := sources.Sub(m, "attributes"); meta != nil {
		if !eligibleFlagMap(meta, nil) {
			return false
		}
	}
	_ = other
	return true
}

func originFrom(rec, msg map[string]any) map[string]any {
	if msg != nil {
		if origin := sources.Sub(msg, "origin"); origin != nil {
			return origin
		}
		if attrs := sources.Sub(msg, "attributes"); attrs != nil {
			if origin := sources.Sub(attrs, "origin"); origin != nil {
				return origin
			}
		}
	}
	if rec != nil {
		if origin := sources.Sub(rec, "origin"); origin != nil {
			return origin
		}
	}
	return nil
}

func humanOrigin(origin map[string]any) bool {
	if origin == nil {
		return true
	}
	kind := strings.ToLower(strings.TrimSpace(sources.Str(origin, "kind")))
	if kind == "" || kind == "user" || kind == "human" || kind == "external_user" {
		return true
	}
	return false
}

func promptTextParts(content any) []string {
	switch v := content.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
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
				if strings.TrimSpace(sources.Str(it, "visibility")) != "" ||
					truthyValue(it["hidden"]) || truthyValue(it["synthetic"]) ||
					truthyValue(it["autoGenerated"]) || truthyValue(it["auto_generated"]) {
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
		bt := strings.ToLower(strings.TrimSpace(sources.Str(v, "type")))
		if bt == "" || bt == "text" || bt == "input_text" {
			if !truthyValue(v["hidden"]) && !truthyValue(v["synthetic"]) {
				if s := sources.Str(v, "text"); strings.TrimSpace(s) != "" {
					return []string{s}
				}
				if s := sources.Str(v, "content"); strings.TrimSpace(s) != "" {
					return []string{s}
				}
			}
		}
	}
	return nil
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

func looksLikeRawJSON(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return false
	}
	var v any
	return json.Unmarshal([]byte(t), &v) == nil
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

// ── safe scalar inputs ──────────────────────────────────────────────

func normalizeKimiToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return ""
	}
	if lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") ||
		strings.HasPrefix(lower, "getmcptools") || strings.HasPrefix(lower, "listmcp") ||
		strings.HasPrefix(lower, "readmcp") {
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
	case "bash", "shell", "terminal", "exec", "execute", "run", "run_command",
		"run_terminal_cmd", "bash_tool", "shell_command":
		return "bash"
	case "read", "read_file", "view", "cat", "readlints", "read_lints":
		return "read"
	case "write", "write_file", "create", "create_file":
		return "write"
	case "apply_patch", "applypatch", "patch":
		return "apply_patch"
	case "edit", "edit_file", "multiedit", "multi_edit", "str_replace", "strreplace",
		"replace", "replace_file", "delete":
		return "edit"
	case "grep", "search", "sourcegraph", "semantic_search", "semantic_index":
		return "grep"
	case "glob", "ls", "list", "list_dir", "list_files", "find":
		return "glob"
	case "web_search", "websearch", "x_search", "xsearch":
		return "web_fetch"
	case "fetch", "webfetch", "web_fetch", "fetch_url", "fetchurl", "read_url_content":
		return "FetchURL"
	case "task", "agent", "subagent", "delegate", "create_agent", "spawn_agent":
		return "Task"
	case "askuser", "ask_user", "question":
		return "AskUser"
	case "skill":
		return "Skill"
	}
	return trimmed
}

var kimiSafeInputKeys = []string{
	"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
	"working_directory", "workingDirectory", "cwd", "workdir", "directory",
	"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
	"target_file", "targetFile", "notebook_path", "notebookPath",
	"url", "uri", "query", "queries", "search_term", "searchTerm", "search_query",
	"searchQuery", "pattern", "patterns", "regex", "include", "glob", "glob_pattern",
	"globPattern", "filePattern", "description", "name", "title", "id", "target",
	"agent_type", "agentType", "subagent_type", "subagentType", "server", "serverName",
	"tool", "tool_name", "toolName", "resource", "resource_uri", "skill", "skill_name",
	"skillName", "mode", "operation", "task_id", "taskId", "session_id", "shell_id",
	"artifact_id", "question", "questionnaire", "questions", "document_id", "documentId",
	"symbol", "offset", "limit",
}

var kimiMCPSafeKeys = []string{
	"query", "queries", "search_term", "searchTerm", "path", "paths", "file_path",
	"filePath", "url", "uri", "pattern", "patterns", "regex", "glob", "description",
	"name", "id", "target", "command", "cmd", "cwd", "workdir", "directory", "mode",
	"title", "server", "serverName", "tool", "tool_name", "toolName", "resource",
	"resource_uri", "operation", "skill", "document_id", "documentId",
}

func kimiArgsMap(v any) (map[string]any, string) {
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

func kimiScalarValue(v any) string {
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
			if s := kimiScalarValue(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func kimiCommandValue(v any) string {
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

func kimiPatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func kimiToolInput(name string, raw any) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := normalizeKimiToolName(name)
	args, rawString := kimiArgsMap(raw)
	if norm == "bash" {
		if args != nil {
			for _, key := range []string{"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command"} {
				base := kimiCommandValue(args[key])
				if base == "" {
					continue
				}
				if arr, ok := args["args"].([]any); ok && len(arr) > 0 {
					tokens := []string{base}
					allScalars := true
					for _, raw := range arr {
						s := kimiScalarValue(raw)
						if s == "" {
							allScalars = false
							break
						}
						tokens = append(tokens, s)
					}
					if allScalars {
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
		return strings.TrimSpace(rawString)
	}
	if norm == "apply_patch" || strings.Contains(lower, "apply_patch") ||
		strings.Contains(lower, "applypatch") || lower == "patch" {
		if args != nil {
			for _, key := range []string{"path", "file_path", "filePath"} {
				if s := kimiScalarValue(args[key]); s != "" {
					return s
				}
			}
			for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
				if s, ok := args[key].(string); ok {
					if p := kimiPatchHeaderPath(s); p != "" {
						return p
					}
				}
			}
			return ""
		}
		return kimiPatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		switch norm {
		case "read", "grep", "glob", "FetchURL", "web_fetch", "Task", "AskUser":
			return rawString
		default:
			return ""
		}
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := kimiScalarValue(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch norm {
	case "read":
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case "write", "edit":
		if p := kimiPatchPath(args); p != "" {
			return p
		}
		return get("file_path", "filePath", "path", "paths", "absolute_path", "absolutePath",
			"target_file", "targetFile")
	case "grep":
		return get("pattern", "patterns", "query", "regex", "include", "path", "directory")
	case "glob":
		return get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path",
			"paths", "directory", "include")
	case "FetchURL", "web_fetch":
		if strings.Contains(lower, "search") {
			return get("query", "queries", "search_term", "searchTerm", "search_query", "searchQuery", "url", "uri")
		}
		return get("url", "uri", "file_path", "filePath", "path", "query", "queries")
	case "Task":
		return get("description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	case "AskUser":
		if qs, ok := args["questions"].([]any); ok {
			for _, rawQ := range qs {
				if q, ok := rawQ.(map[string]any); ok {
					if s := firstNonEmpty(sources.Str(q, "question"), sources.Str(q, "title")); strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		return get("question", "questionnaire", "title", "name", "description")
	case "Skill":
		return get("skill", "skill_name", "skillName", "name", "title")
	}
	if strings.HasPrefix(norm, "mcp") {
		for _, key := range kimiMCPSafeKeys {
			if s := kimiScalarValue(args[key]); s != "" {
				return s
			}
		}
		for _, container := range []string{"arguments", "args", "params", "parameters", "input"} {
			if nested, _ := kimiArgsMap(args[container]); len(nested) > 0 {
				for _, key := range kimiMCPSafeKeys {
					if s := kimiScalarValue(nested[key]); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	for _, key := range kimiSafeInputKeys {
		if s := kimiScalarValue(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func kimiPatchPath(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"patch", "patchContent", "patch_content", "input", "diff"} {
		if s, ok := m[key].(string); ok {
			if p := kimiPatchHeaderPath(s); p != "" {
				return p
			}
		}
	}
	return ""
}

// ── tool result outcomes ────────────────────────────────────────────

type kimiOutcome struct {
	exitCode     *int
	duration     *int64
	decision     string
	hasError     bool
	denied       bool
	blocked      bool
	timedOut     bool
	cancelled    bool
	background   bool
	inProgress   bool
	acknowledged bool
	success      bool
	text         string
}

func inspectKimiOutcome(meta callMeta, details, rec map[string]any, resultTS string) kimiOutcome {
	var out kimiOutcome
	var explicitExit *int
	var explicitDuration *int64
	var applyMap func(map[string]any, int)
	applyMap = func(m map[string]any, depth int) {
		if m == nil || depth > 8 {
			return
		}
		for _, key := range []string{"exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
			if raw, ok := m[key]; ok && raw != nil {
				if v, ok := intField(raw); ok {
					cv := v
					explicitExit = &cv
				}
			}
		}
		for _, key := range []string{"durationMs", "duration_ms", "elapsedMs", "elapsed_ms", "totalDurationMs", "duration"} {
			if raw, ok := m[key]; ok && raw != nil {
				if n, ok := nonNegInt64(raw); ok && n <= maxDurationMS {
					dv := n
					explicitDuration = &dv
				}
			}
		}
		for _, key := range []string{"durationSeconds", "duration_seconds", "wall_time_seconds", "wallTimeSeconds"} {
			if raw, ok := m[key]; ok && raw != nil {
				if f, ok := floatValueOK(raw); ok && f >= 0 {
					ms := int64(math.Round(f * 1000))
					if ms >= 0 && ms <= maxDurationMS {
						dv := ms
						explicitDuration = &dv
					}
				}
			}
		}
		for _, key := range []string{"isError", "is_error", "error", "hasError", "has_error"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.hasError = true
			}
		}
		if v, ok := m["success"].(bool); ok {
			if !v {
				out.hasError = true
			} else {
				out.success = true
			}
		}
		for _, key := range []string{"user_rejected", "userRejected", "rejected", "denied", "permissionDenied", "permission_denied"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.denied = true
			}
		}
		for _, key := range []string{"interrupted", "aborted", "cancelled", "canceled"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.cancelled = true
			}
		}
		for _, key := range []string{"timedOut", "timed_out", "timeout"} {
			if truthyValue(m[key]) || mapValueOptional(m[key]) != nil {
				out.timedOut = true
			}
		}
		for _, key := range []string{"background", "isBackground", "is_background", "runInBackground", "run_in_background", "backgrounded"} {
			if truthyValue(m[key]) {
				out.background = true
			}
		}
		for _, key := range []string{"status", "outcome", "state"} {
			if s := statusStringValue(m, key); s != "" {
				out.applyStatusString(s)
			}
		}
		for _, key := range []string{"acknowledgement_type", "acknowledgementType", "acknowledgment_type", "acknowledgmentType"} {
			if s := statusStringValue(m, key); s != "" {
				out.applyAckString(s)
			}
		}
		for _, key := range []string{"metadata", "value", "result", "output", "content", "attributes", "toolUseResult", "tool_result", "error"} {
			if nested := sources.Sub(m, key); nested != nil {
				applyMap(nested, depth+1)
			}
		}
	}
	applyMap(details, 0)
	applyMap(rec, 0)

	text := kimiResultText(details, rec)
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

	var exit *int
	if explicitExit != nil {
		exit = clampInt32(*explicitExit)
	} else if out.denied {
		v := 1
		exit = &v
	} else if out.timedOut || out.cancelled || out.background || out.inProgress || out.acknowledged {
		exit = nil
	} else if meta.kind == "bash" {
		if code, ok := lastExitCodeFromText(text); ok {
			exit = clampInt32(code)
		} else if noExitAcknowledgement(lower) {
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
	if explicitDuration != nil && *explicitDuration >= 0 && *explicitDuration <= maxDurationMS {
		v := *explicitDuration
		duration = &v
	} else if meta.hasStart {
		if ended, err := time.Parse(time.RFC3339Nano, resultTS); err == nil && !ended.Before(meta.startedAt) {
			if d := ended.Sub(meta.startedAt).Milliseconds(); d > 0 && d <= maxDurationMS {
				v := d
				duration = &v
			}
		}
	}
	out.exitCode = exit
	out.duration = duration
	if out.denied {
		out.decision = "deny"
	} else if out.blocked {
		out.decision = "block"
	}
	return out
}

func (o *kimiOutcome) applyStatusString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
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
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "acknowledg"):
		o.inProgress = true
		o.acknowledged = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"), strings.Contains(l, "accept"), strings.Contains(l, "approve"):
		o.success = true
	}
}

func (o *kimiOutcome) applyAckString(s string) {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return
	}
	switch {
	case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
		o.denied = true
	case strings.Contains(l, "block"):
		o.blocked = true
	case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
		o.cancelled = true
	case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
		o.timedOut = true
	case strings.Contains(l, "background"), strings.Contains(l, "async"):
		o.background = true
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		o.hasError = true
	case strings.Contains(l, "done"), strings.Contains(l, "complete"), strings.Contains(l, "success"),
		strings.Contains(l, "succeed"):
		o.success = true
	case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
		strings.Contains(l, "running"), strings.Contains(l, "pending"),
		strings.Contains(l, "queued"), strings.Contains(l, "waiting"),
		strings.Contains(l, "progress"), strings.Contains(l, "started"),
		strings.Contains(l, "start"), strings.Contains(l, "acknowledg"),
		strings.Contains(l, "received"), strings.Contains(l, "submitted"),
		strings.Contains(l, "accept"), strings.Contains(l, "approve"),
		l == "ack", l == "ok":
		o.inProgress = true
		o.acknowledged = true
	}
}

func statusStringValue(m map[string]any, key string) string {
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
		return firstNonEmpty(sources.Str(x, "status"), sources.Str(x, "state"),
			sources.Str(x, "value"), sources.Str(x, "name"), sources.Str(x, "type"))
	}
	return ""
}

func kimiResultText(details, rec map[string]any) string {
	var b strings.Builder
	keys := []string{"output", "content", "text", "error", "message", "stderr", "stdout", "combined", "body"}
	appendMap := func(m map[string]any) {
		if m == nil {
			return
		}
		for _, key := range keys {
			if b.Len() >= maxResultText {
				return
			}
			if v, ok := m[key]; ok && v != nil {
				appendResultValue(&b, v)
			}
		}
	}
	appendMap(details)
	if rec != nil {
		appendMap(rec)
		if msg := sources.Sub(rec, "message"); msg != nil {
			appendMap(msg)
		}
	}
	out := b.String()
	if len(out) > maxResultText {
		out = out[:maxResultText]
	}
	return out
}

func appendResultValue(b *strings.Builder, v any) {
	if b.Len() >= maxResultText {
		return
	}
	switch x := v.(type) {
	case string:
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		remaining := maxResultText - b.Len()
		if remaining <= 0 {
			return
		}
		if len(x) > remaining {
			x = x[:remaining]
		}
		b.WriteString(x)
	case []any:
		for _, item := range x {
			appendResultValue(b, item)
			if b.Len() >= maxResultText {
				return
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "output"} {
			if s, ok := x[key].(string); ok && s != "" {
				appendResultValue(b, s)
			}
		}
	}
}

func lastExitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exit_status", "exitStatus"} {
				if v, ok := intField(m[key]); ok {
					return v, true
				}
			}
		}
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

func noExitAcknowledgement(lower string) bool {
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

func clampInt32(v int) *int {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return nil
	}
	cv := v
	return &cv
}

func nonNegInt64(v any) (int64, bool) {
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

func floatValueOK(v any) (float64, bool) {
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

func tokensFromUsage(u map[string]any) (input, output, cacheRead, cacheWrite int64) {
	input = nonNeg(numField(u, "inputOther", "input_other", "input"))
	output = nonNeg(numField(u, "output"))
	cacheRead = nonNeg(numField(u, "inputCacheRead", "input_cache_read", "cacheRead"))
	cacheWrite = nonNeg(numField(u, "inputCacheCreation", "input_cache_creation", "cacheWrite"))
	return
}

func numField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				return int64(n)
			case int64:
				return n
			case int:
				return int64(n)
			case json.Number:
				if i, err := n.Int64(); err == nil {
					return i
				}
			}
		}
	}
	return 0
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func intField(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int64:
		if n < -2147483648 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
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
			return tsFromAny(f)
		}
	case float64:
		if tm, ok := epochFloat(t); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
	case int64:
		if tm, ok := epochInt(t); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
	case int:
		if tm, ok := epochInt(int64(t)); ok {
			return tm.UTC().Format(time.RFC3339Nano)
		}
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

func epochInt(n int64) (time.Time, bool) {
	if n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		return time.Unix(0, n).UTC(), true
	case n >= 1e14:
		return time.Unix(0, n*1000).UTC(), true
	case n >= 1e12:
		return time.UnixMilli(n).UTC(), true
	default:
		return time.Unix(n, 0).UTC(), true
	}
}

func epochFloat(n float64) (time.Time, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return time.Time{}, false
	}
	switch {
	case n >= 1e17:
		ns := int64(math.Round(n))
		return time.Unix(ns/1e9, ns%1e9).UTC(), true
	case n >= 1e14:
		us := int64(math.Round(n))
		return time.Unix(us/1e6, (us%1e6)*1000).UTC(), true
	case n >= 1e12:
		whole := math.Floor(n)
		ms := int64(whole)
		fracNS := int64(math.Round((n - whole) * 1e6))
		return time.Unix(ms/1000, (ms%1000)*1e6+fracNS).UTC(), true
	default:
		sec := int64(n)
		nsec := int64(math.Round((n - float64(sec)) * 1e9))
		if nsec >= 1e9 {
			sec++
			nsec -= 1e9
		}
		return time.Unix(sec, nsec).UTC(), true
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parentExternalID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, ".jsonl")
	raw = strings.TrimSuffix(raw, ".zst")
	if i := strings.LastIndexAny(raw, `/\`); i >= 0 {
		raw = raw[i+1:]
	}
	return raw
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
