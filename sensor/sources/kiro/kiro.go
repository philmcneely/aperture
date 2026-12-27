// Package kiro reads Kiro IDE workspace chat sessions
// (globalStorage/kiro.kiroagent/workspace-sessions/<workspace>/).
//
// Layout:
//   - workspace-sessions/<base64-workspace>/sessions.json: per-workspace
//     index (sessionId/title/dateCreated epoch-ms string/workspaceDirectory);
//   - workspace-sessions/<base64-workspace>/<session-id>.json: session state
//     with selectedModel and history[] entries (message.role/content/id,
//     executionId, promptLogs, editorState/contextItems);
//   - sibling kiro.kiroagent/<profile-hash>/<dir-hash>/<execution-hash>:
//     execution docs (executionId/chatSessionId/startTime/endTime/status/
//     actions[]) with tool actions (runCommand, readFiles, readCode, create,
//     replace, invokeSubAgent, say, model, subagent_response) and optional
//     subExecutionId for sub-agent nesting.
//
// Prompt-secret scanning is limited to visible non-image text blocks (or
// legacy string content) of user history entries. Assistant content,
// promptLogs completions, editorState/contextItems, execution input prompt
// replays, tool arguments' file contents/edit hunks, tool outputs,
// subagent reports, and raw JSON are never prompt-scanned or emitted.
//
// Assistant history entries emit zero-token turns with model/provider
// inference (Kiro IDE persists no token counters locally; execution
// usageSummary credits are never converted into tokens). executionId links
// supply per-turn timestamps and tool-call counts; sessions without assistant
// entries emit a zero-token session_rollup. Execution actions become classified
// actions with native action IDs and safe scalar inputs only (commands,
// paths, patterns/queries/names/descriptions; file contents, diffs, prompts,
// and outputs excluded), with call-only actions for Pending/Accepted/Running
// states and paired call/results for terminal states. Structured output
// exitCode/exit_code or in-memory exit-code text fallback is parsed; shell
// foreground success emits 0, failed/error/denied/rejected 1,
// cancelled/background/timeout acknowledgements invent no exit code, and
// durations come from explicit emittedAt/endTime timestamps. Sub-agent actions
// tagged with a subExecutionId become child sessions with ParentSessionId/
// SubAgentId lineage (child action SubAgentId). Symlinked/non-regular roots,
// workspace/session/execution artifacts are refused; malformed session/
// execution JSON, read failures, symlink refusals, and parse limits emit
// content-free diagnostics.
package kiro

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

const slug = "kiro"

const (
	maxWorkspaceFiles     = 2000
	maxExecutionFiles     = 5000
	maxSessions           = 500
	maxExecutionBytes     = 16 * 1024 * 1024
	maxSessionBytes       = 16 * 1024 * 1024
	maxTurns              = 2000
	maxActions            = 5000
	maxDurationMS         = 31_536_000_000
	maxExitCodeText       = 256 * 1024
	maxExitCodeMatch      = 64
	maxExecutionWalkDepth = 3
)

var kiroExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("kiro.sessions") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type sessionDoc struct {
	SessionID     string `json:"sessionId"`
	SelectedModel string `json:"selectedModel"`
	History       []struct {
		Message struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
			ID      string `json:"id"`
		} `json:"message"`
		ExecutionID string            `json:"executionId"`
		PromptLogs  []json.RawMessage `json:"promptLogs"`
	} `json:"history"`
}

type executionRecord struct {
	path string
	doc  executionDoc
}

type executionDoc struct {
	ExecutionID   string           `json:"executionId"`
	ChatSessionID string           `json:"chatSessionId"`
	Status        string           `json:"status"`
	StartTime     json.RawMessage  `json:"startTime"`
	EndTime       json.RawMessage  `json:"endTime"`
	Actions       []map[string]any `json:"actions"`
}

type actionBuilder struct {
	sessionID   string
	externalID  string
	parentID    string
	subAgentID  string
	sourcePath  string
	attribution contract.Attribution
	diag        *sources.Diagnostics
	actions     []contract.ActionEvent
	startedAt   string
	endedAt     string
	fallbackTS  string
	seq         int
	toolCalls   int
	actionLimit bool
}

type sessionBuilder struct {
	parent     *actionBuilder
	children   map[string]*actionBuilder
	childOrder []string
	prompts    *sources.PromptScanner
	promptScan bool
	fallbackTS string
}

type indexInfo struct {
	dateCreatedMS int64
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	execFilesSeen := 0
	for _, root := range paths.ResolveAll("kiro.sessions") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Kiro sessions root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-kiro-artifact", 1, "symlinked or non-regular Kiro sessions root refused")
			continue
		}
		agentRoot := filepath.Dir(root)
		execs := loadExecutions(agentRoot, diag, &execFilesSeen, reportLimit)
		workspaces, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-kiro-store", 1, "Kiro workspace sessions directory could not be read")
			continue
		}
		sort.Slice(workspaces, func(i, j int) bool { return workspaces[i].Name() < workspaces[j].Name() })
		filesSeen := 0
		for _, ws := range workspaces {
			if strings.HasPrefix(ws.Name(), ".") || !ws.IsDir() {
				continue
			}
			wsDir := filepath.Join(root, ws.Name())
			wsInfo, err := os.Lstat(wsDir)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Kiro workspace directory could not be inspected")
				continue
			}
			if wsInfo.Mode()&os.ModeSymlink != 0 || !wsInfo.IsDir() {
				diag.AddCount("unsafe-kiro-artifact", 1, "symlinked or non-regular Kiro workspace directory refused")
				continue
			}
			idx := loadWorkspaceIndex(filepath.Join(wsDir, "sessions.json"), diag)
			entries, err := os.ReadDir(wsDir)
			if err != nil {
				diag.AddCount("unreadable-kiro-store", 1, "Kiro workspace directory could not be read")
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, f := range entries {
				if f.IsDir() || strings.HasPrefix(f.Name(), ".") || !isSessionFile(f.Name()) {
					continue
				}
				fp := filepath.Join(wsDir, f.Name())
				fi, err := os.Lstat(fp)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "Kiro session file could not be inspected")
					continue
				}
				if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
					diag.AddCount("unsafe-kiro-artifact", 1, "symlinked or non-regular Kiro session file refused")
					continue
				}
				if fi.ModTime().UnixMilli() < opts.SinceMillis {
					continue
				}
				if filesSeen >= maxWorkspaceFiles {
					reportLimit("additional Kiro session files skipped")
					break
				}
				filesSeen++
				sessions := scanSessionFile(fp, fi.ModTime().UnixMilli(), idx, execs, opts, diag, reportLimit)
				for i := range sessions {
					sess := &sessions[i]
					if beforeSince(sess, opts.SinceMillis) {
						continue
					}
					if len(out) >= maxSessions {
						reportLimit("additional Kiro sessions skipped")
						return out, nil
					}
					out = append(out, *sess)
				}
			}
		}
	}
	return out, nil
}

func isSessionFile(name string) bool {
	lower := strings.ToLower(name)
	if lower == "sessions.json" || lower == "sessions.json.zst" || lower == "sessions.json.zstd" {
		return false
	}
	return strings.HasSuffix(lower, ".json") ||
		strings.HasSuffix(lower, ".json.zst") ||
		strings.HasSuffix(lower, ".json.zstd")
}

func loadWorkspaceIndex(fp string, diag *sources.Diagnostics) map[string]indexInfo {
	out := map[string]indexInfo{}
	info, err := os.Lstat(fp)
	if err != nil {
		return out
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-kiro-artifact", 1, "symlinked or non-regular Kiro sessions index refused")
		return out
	}
	data, err := sources.ReadFileBounded(fp, 4*1024*1024)
	if err != nil {
		return out
	}
	var list []struct {
		SessionID   string `json:"sessionId"`
		DateCreated any    `json:"dateCreated"`
	}
	if json.Unmarshal(data, &list) != nil {
		return out
	}
	for _, item := range list {
		id := strings.TrimSpace(item.SessionID)
		if id == "" {
			continue
		}
		if ms, ok := parseEpochMS(item.DateCreated); ok {
			out[id] = indexInfo{dateCreatedMS: ms}
		}
	}
	return out
}

func loadExecutions(agentRoot string, diag *sources.Diagnostics, filesSeen *int, reportLimit func(string)) map[string]*executionRecord {
	out := map[string]*executionRecord{}
	if agentRoot == "" {
		return out
	}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxExecutionWalkDepth || *filesSeen >= maxExecutionFiles {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			if e.IsDir() {
				if depth == 0 && (e.Name() == "workspace-sessions" || e.Name() == "dev_data") {
					continue
				}
				info, err := os.Lstat(full)
				if err != nil {
					continue
				}
				if info.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-kiro-artifact", 1, "symlinked Kiro execution directory refused")
					continue
				}
				walk(full, depth+1)
				continue
			}
			info, err := os.Lstat(full)
			if err != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-kiro-artifact", 1, "symlinked or non-regular Kiro execution file refused")
				continue
			}
			if info.Size() > maxExecutionBytes {
				continue
			}
			data, err := sources.ReadFileBounded(full, maxExecutionBytes)
			if err != nil {
				continue
			}
			if !strings.Contains(string(data), `"executionId"`) && !strings.Contains(string(data), `"actions"`) {
				continue
			}
			var doc executionDoc
			if json.Unmarshal(data, &doc) != nil {
				// Unrelated files may be malformed; only count JSON-looking exports.
				if strings.HasPrefix(strings.TrimSpace(string(data)), "{") && strings.Contains(string(data), `"actions"`) {
					diag.AddCount("malformed-kiro-execution", 1, "Kiro execution JSON skipped")
				}
				continue
			}
			if strings.TrimSpace(doc.ExecutionID) == "" {
				continue
			}
			if *filesSeen >= maxExecutionFiles {
				reportLimit("additional Kiro execution files skipped")
				return
			}
			*filesSeen = *filesSeen + 1
			out[doc.ExecutionID] = &executionRecord{path: full, doc: doc}
		}
	}
	walk(agentRoot, 0)
	return out
}

func scanSessionFile(fp string, mtimeMS int64, idx map[string]indexInfo, execs map[string]*executionRecord, opts sources.ScanOpts, diag *sources.Diagnostics, reportLimit func(string)) []contract.Session {
	fallbackTS := msToRFC3339(mtimeMS)
	if mtimeMS <= 0 {
		fallbackTS = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := sources.ReadFileBounded(fp, maxSessionBytes)
	if err != nil {
		lower := strings.ToLower(fp)
		if strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd") {
			diag.AddCount("zstd-decode-failed", 1, "compressed Kiro session skipped")
		} else {
			diag.AddCount("unreadable-file", 1, "Kiro session file skipped")
		}
		return nil
	}
	var doc sessionDoc
	if json.Unmarshal(data, &doc) != nil {
		diag.AddCount("malformed-session-json", 1, "Kiro session JSON skipped")
		return nil
	}
	if len(doc.History) == 0 && len(doc.SessionID) == 0 {
		diag.AddCount("malformed-session-json", 1, "Kiro session JSON skipped")
		return nil
	}
	extID := strings.TrimSpace(doc.SessionID)
	if extID == "" {
		extID = strings.TrimSuffix(strings.TrimSuffix(filepath.Base(fp), ".zst"), ".json")
		extID = strings.TrimSuffix(extID, ".zstd")
	}
	if extID == "" {
		return nil
	}
	sessionID := sources.SessionID(slug, extID)
	parentBuilder := &actionBuilder{
		sessionID: sessionID, externalID: extID, sourcePath: fp,
		attribution: opts.Attribution, diag: diag, fallbackTS: fallbackTS,
	}
	sb := &sessionBuilder{
		parent: parentBuilder, children: map[string]*actionBuilder{},
		prompts: sources.NewPromptScanner(), promptScan: true, fallbackTS: fallbackTS,
	}

	// Locate every distinct execution associated with this session.
	seenExec := map[string]bool{}
	var execList []*executionRecord
	addExec := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seenExec[id] {
			return
		}
		if rec, ok := execs[id]; ok {
			seenExec[id] = true
			execList = append(execList, rec)
		}
	}
	for _, h := range doc.History {
		addExec(h.ExecutionID)
	}
	var other []*executionRecord
	for id, rec := range execs {
		if rec != nil && strings.TrimSpace(rec.doc.ChatSessionID) == extID {
			if !seenExec[id] {
				seenExec[id] = true
				other = append(other, rec)
			}
		}
	}
	sort.Slice(other, func(i, j int) bool {
		si, _ := parseEpochMS(other[i].doc.StartTime)
		sj, _ := parseEpochMS(other[j].doc.StartTime)
		if si != sj {
			return si < sj
		}
		return other[i].doc.ExecutionID < other[j].doc.ExecutionID
	})
	execList = append(execList, other...)

	execStartMS := int64(0)
	execEndMS := int64(0)
	execToolCounts := map[string]int{}
	for _, rec := range execList {
		start, _ := parseEpochMS(rec.doc.StartTime)
		end, _ := parseEpochMS(rec.doc.EndTime)
		if start > 0 {
			if execStartMS == 0 || start < execStartMS {
				execStartMS = start
			}
		}
		if end > 0 {
			if end > execEndMS {
				execEndMS = end
			}
		}
		fallback := fallbackTS
		if end > 0 {
			fallback = msToRFC3339(end)
		} else if start > 0 {
			fallback = msToRFC3339(start)
		}
		count := processExecutionActions(sb, rec, fallback, reportLimit)
		execToolCounts[rec.doc.ExecutionID] = count
	}

	model := strings.TrimSpace(doc.SelectedModel)
	provider, modelSlug := providerAndSlug(model)
	started, ended := sessionBounds(idx[extID], mtimeMS, execStartMS, execEndMS)
	var turns []contract.Turn
	for i, h := range doc.History {
		role := strings.ToLower(strings.TrimSpace(h.Message.Role))
		if role == "user" {
			if sb.promptScan {
				if text := visibleHistoryText(h.Message.Content); strings.TrimSpace(text) != "" {
					sb.prompts.ScanText(text)
				}
			}
			continue
		}
		if role != "assistant" {
			continue
		}
		ts := msToRFC3339(execEndMS)
		if execEndMS <= 0 {
			ts = msToRFC3339(execStartMS)
			if execStartMS <= 0 {
				ts = fallbackTS
			}
		}
		if rec, ok := execs[h.ExecutionID]; ok && rec != nil {
			st, _ := parseEpochMS(rec.doc.StartTime)
			en, _ := parseEpochMS(rec.doc.EndTime)
			if en > 0 {
				ts = msToRFC3339(en)
			} else if st > 0 {
				ts = msToRFC3339(st)
			}
		}
		if ts == "" {
			ts = fallbackTS
		}
		if len(turns) >= maxTurns {
			reportLimit("additional Kiro turns skipped")
			break
		}
		turnID := redact.Cap(firstNonEmpty(strings.TrimSpace(h.Message.ID), "assistant:"+strconv.Itoa(i)), 200)
		turn := contract.Turn{
			TurnID:        turnID,
			TS:            ts,
			ModelProvider: provider,
			ModelSlug:     redact.Cap(redact.Text(modelSlug), 200),
		}
		if count := execToolCounts[h.ExecutionID]; count > 0 {
			tc := count
			turn.ToolCallCount = &tc
		}
		turns = append(turns, turn)
	}
	if len(turns) == 0 {
		ts := msToRFC3339(execEndMS)
		if ts == "" {
			ts = msToRFC3339(execStartMS)
			if ts == "" {
				ts = fallbackTS
			}
		}
		turn := contract.Turn{TurnID: "session_rollup", TS: ts}
		if parentBuilder.toolCalls > 0 {
			tc := parentBuilder.toolCalls
			turn.ToolCallCount = &tc
		}
		turns = []contract.Turn{turn}
	}
	parentSession := buildSession(parentBuilder, model, provider, modelSlug, started, ended, turns, sb.prompts.Hits())
	out := []contract.Session{*parentSession}
	for _, childKey := range sb.childOrder {
		child := sb.children[childKey]
		if child == nil || child.toolCalls == 0 {
			continue
		}
		cStart, cEnd := child.startedAt, child.endedAt
		if cStart == "" {
			cStart = started
		}
		if cEnd == "" {
			cEnd = ended
		}
		if parseTSMS(cEnd) < parseTSMS(cStart) {
			cEnd = cStart
		}
		cturn := contract.Turn{TurnID: "session_rollup", TS: cEnd}
		tc := child.toolCalls
		cturn.ToolCallCount = &tc
		out = append(out, contract.Session{
			SessionID:         child.sessionID,
			ExternalSessionID: redact.Cap(child.externalID, 200),
			Attribution:       child.attribution,
			StartedAt:         cStart,
			EndedAt:           cEnd,
			ParentSessionID:   sessionID,
			SubAgentID:        redact.Cap(child.subAgentID, 200),
			Turns:             []contract.Turn{cturn},
			Actions:           child.actions,
		})
	}
	return out
}

func buildSession(b *actionBuilder, model, provider, modelSlug, started, ended string, turns []contract.Turn, secrets []contract.PromptSecretHit) *contract.Session {
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         b.sessionID,
		ExternalSessionID: redact.Cap(b.externalID, 200),
		Attribution:       b.attribution,
		StartedAt:         started,
		EndedAt:           ended,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     secrets,
	}
}

func sessionBounds(idx indexInfo, mtimeMS, execStartMS, execEndMS int64) (string, string) {
	startMS := idx.dateCreatedMS
	if execStartMS > 0 && (startMS == 0 || execStartMS < startMS) {
		startMS = execStartMS
	}
	if startMS <= 0 {
		startMS = mtimeMS
	}
	endMS := execEndMS
	if endMS <= 0 {
		endMS = mtimeMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	return msToRFC3339(startMS), msToRFC3339(endMS)
}

func processExecutionActions(sb *sessionBuilder, rec *executionRecord, fallbackTS string, reportLimit func(string)) int {
	if rec == nil {
		return 0
	}
	integralCalls := 0
	for _, action := range rec.doc.Actions {
		actionType := strings.TrimSpace(stringValue(action["actionType"]))
		if actionType == "" {
			continue
		}
		lowerType := strings.ToLower(actionType)
		if lowerType == "say" || lowerType == "model" || lowerType == "subagent_response" {
			continue
		}
		subID := strings.TrimSpace(firstNonEmpty(stringValue(action["subExecutionId"]), stringValue(action["subExecutionID"])))
		target := sb.parent
		if subID != "" {
			target = sb.getChild(subID, rec.path, fallbackTS)
		}
		if target == nil {
			continue
		}
		actionID := strings.TrimSpace(firstNonEmpty(stringValue(action["actionId"]), stringValue(action["id"])))
		if actionID == "" {
			actionID = target.sessionID + ":call:" + strconv.Itoa(target.seq)
		}
		callID := redact.Cap(redact.Text(actionID), 200)
		if target.hasCall(callID) {
			continue
		}
		inputMap := asMap(action["input"])
		outputMap := asMap(action["output"])
		classifyName, input, toolName := actionTool(actionType, inputMap)
		if toolName == "" {
			continue
		}
		kind, class, redactedInput, signals := sources.Classify(classifyName, input)
		startMS, _ := parseEpochMS(action["emittedAt"])
		endMS, _ := parseEpochMS(action["endTime"])
		callTS := fallbackTS
		if startMS > 0 {
			callTS = msToRFC3339(startMS)
		} else if endMS > 0 {
			callTS = msToRFC3339(endMS)
		}
		target.noteTS(callTS)
		target.sourcePath = rec.path
		if len(target.actions) >= maxActions {
			if !target.actionLimit {
				target.actionLimit = true
				target.diag.AddCount("parse-limit-reached", 1, "additional Kiro actions skipped")
			}
			target.toolCalls++
			if target == sb.parent {
				integralCalls++
			}
			continue
		}
		seq := target.seq
		call := contract.ActionEvent{
			EventID:     sources.EventID(target.sessionID, "kiro", seq),
			SessionID:   target.sessionID,
			Seq:         seq,
			TS:          callTS,
			ToolName:    redact.Cap(redact.Text(toolName), 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  callID,
			SubAgentID:  target.subAgentID,
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   &contract.SourceRef{SourcePath: redact.Cap(target.sourcePath, 1024)},
		}
		if kind == "fetch" {
			call.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			call.TargetPath = sources.TargetPath(redactedInput)
		}
		target.actions = append(target.actions, call)
		target.seq++
		target.toolCalls++
		if target == sb.parent {
			integralCalls++
		}
		status, terminal := actionTerminalState(action, outputMap)
		if !terminal {
			continue
		}
		resultTS := callTS
		if endMS > 0 {
			resultTS = msToRFC3339(endMS)
		} else if startMS > 0 {
			resultTS = msToRFC3339(startMS)
		}
		target.noteTS(resultTS)
		var duration *int64
		if startMS > 0 && endMS > startMS && endMS-startMS <= maxDurationMS {
			v := endMS - startMS
			duration = &v
		}
		outputText := actionOutputText(outputMap, action["output"])
		exit := kiroResultExit(outputMap, outputText, kind == "bash", status)
		if len(target.actions) >= maxActions {
			if !target.actionLimit {
				target.actionLimit = true
				target.diag.AddCount("parse-limit-reached", 1, "additional Kiro actions skipped")
			}
			continue
		}
		eventType := "tool.result"
		if kind == "bash" {
			eventType = "command.result"
		}
		rseq := target.seq
		result := contract.ActionEvent{
			EventID:    sources.EventID(target.sessionID, "kiro", rseq),
			SessionID:  target.sessionID,
			Seq:        rseq,
			TS:         resultTS,
			ToolName:   call.ToolName,
			Kind:       kind,
			ToolClass:  class,
			EventType:  eventType,
			ToolCallID: callID,
			SubAgentID: target.subAgentID,
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(target.sourcePath, 1024)},
			ExitCode:   exit,
			DurationMS: duration,
		}
		target.actions = append(target.actions, result)
		target.seq++
	}
	return integralCalls
}

func (sb *sessionBuilder) getChild(subID, path, fallbackTS string) *actionBuilder {
	key := strings.ToLower(subID)
	if c := sb.children[key]; c != nil {
		return c
	}
	parent := sb.parent
	extID := redact.Cap(parent.externalID+":"+subID, 200)
	c := &actionBuilder{
		sessionID:   sources.SessionID(slug, parent.externalID+"#"+subID),
		externalID:  extID,
		parentID:    parent.sessionID,
		subAgentID:  redact.Cap(subID, 200),
		sourcePath:  path,
		attribution: parent.attribution,
		diag:        parent.diag,
		fallbackTS:  fallbackTS,
	}
	sb.children[key] = c
	sb.childOrder = append(sb.childOrder, key)
	return c
}

func (b *actionBuilder) hasCall(callID string) bool {
	for _, a := range b.actions {
		if strings.EqualFold(a.ToolCallID, callID) && a.EventType != "tool.result" && a.EventType != "command.result" {
			return true
		}
	}
	return false
}

func (b *actionBuilder) noteTS(ts string) {
	if ts == "" {
		return
	}
	ms := parseTSMS(ts)
	if b.startedAt == "" || ms < parseTSMS(b.startedAt) {
		b.startedAt = ts
	}
	if b.endedAt == "" || ms > parseTSMS(b.endedAt) {
		b.endedAt = ts
	}
}

func actionTool(actionType string, input map[string]any) (classifyName, inputText, toolName string) {
	lower := strings.ToLower(strings.TrimSpace(actionType))
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := scalarString(input[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch lower {
	case "runcommand", "run_command", "terminal", "bash", "shell":
		return "Bash", get("command", "cmd", "script"), actionType
	case "readfiles", "read_files", "readcode", "read_code":
		return "Read", get("paths", "files", "file", "path", "filePath", "target_file"), actionType
	case "create", "write", "createfile", "create_file":
		return "Write", get("file", "path", "filePath", "target_file"), actionType
	case "replace", "edit", "editfile", "edit_file":
		return "Edit", get("file", "path", "filePath", "target_file"), actionType
	case "invokesubagent", "invoke_subagent", "task", "agent":
		return "Agent", get("description", "name", "agentName", "agent_name", "mode"), actionType
	}
	return actionType, genericInput(input), actionType
}

func genericInput(input map[string]any) string {
	for _, key := range []string{
		"command", "cmd", "path", "file", "files", "paths", "file_path", "filePath",
		"url", "uri", "query", "pattern", "glob", "name", "description", "mode",
		"server", "tool", "tool_name", "language", "directory", "dir_path",
	} {
		if s := scalarString(input[key]); s != "" {
			return s
		}
	}
	return ""
}

func actionTerminalState(action, outputMap map[string]any) (string, bool) {
	state := strings.ToLower(strings.TrimSpace(stringValue(action["actionState"])))
	switch state {
	case "pendingaction", "pending", "accepted", "running", "started":
		return "running", false
	case "success", "succeeded", "completed", "complete", "done":
		return "success", true
	case "failed", "failure", "error":
		return "error", true
	case "denied", "rejected", "rejected-by-user":
		return "rejected", true
	case "cancelled", "canceled", "aborted", "stopped":
		return "cancelled", true
	}
	if state != "" {
		return state, true
	}
	if len(outputMap) > 0 || hasContent(action["output"]) {
		if hasContent(outputMap["error"]) {
			return "error", true
		}
		return "success", true
	}
	return "", false
}

func actionOutputText(outputMap map[string]any, output any) string {
	var out string
	if s, ok := output.(string); ok {
		out = s
	}
	if outputMap != nil {
		for _, key := range []string{"output", "response", "result", "message", "error", "content", "stdout", "stderr"} {
			if s := scalarString(outputMap[key]); s != "" {
				out += "\n" + s
			}
		}
	}
	if len(out) > maxExitCodeText {
		out = out[:maxExitCodeText]
	}
	return out
}

func kiroResultExit(outputMap map[string]any, output string, isShell bool, status string) *int {
	if outputMap != nil {
		for _, key := range []string{"exitCode", "exit_code", "exitCodeV2", "returnCode", "returncode"} {
			if n, ok := intFromAny(outputMap[key]); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
				v := int(n)
				return &v
			}
		}
	}
	switch status {
	case "cancelled", "canceled", "timeout", "timed_out", "timedout", "interrupted", "background":
		return nil
	case "error", "failed", "failure", "rejected", "denied":
		if isShell {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
		}
		v := 1
		return &v
	default:
		if isShell {
			if code, ok := lastExitCode(output); ok {
				return &code
			}
			if noExitAcknowledgement(strings.ToLower(output)) {
				return nil
			}
			v := 0
			return &v
		}
		return nil
	}
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := kiroExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatch)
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
	for _, marker := range []string{
		"command running in background", "running in background", "moved to background",
		"timed out", "command timed out", "terminated by signal",
		"process terminated by signal", "command was interrupted", "interrupted",
		"canceled", "cancelled", "killed", "exit code: <undefined",
		"exit code is undefined", "exit status: unknown",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func visibleHistoryText(content any) string {
	switch x := content.(type) {
	case string:
		return x
	case []any:
		var out strings.Builder
		for _, raw := range x {
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(stringValue(block["type"])))
			if typ != "" && typ != "text" {
				continue
			}
			if s, ok := block["text"].(string); ok && strings.TrimSpace(s) != "" {
				out.WriteString(s)
				out.WriteByte('\n')
			}
		}
		return out.String()
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(stringValue(x["type"])))
		if typ == "" || typ == "text" {
			if s, ok := x["text"].(string); ok {
				return s
			}
		}
	}
	return ""
}

func providerAndSlug(model string) (provider, modelSlug string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "kiro", ""
	}
	if i := strings.Index(model, "/"); i > 0 {
		return model[:i], model[i+1:]
	}
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "claude"):
		return "anthropic", model
	case strings.HasPrefix(l, "gpt"), strings.HasPrefix(l, "o1"), strings.HasPrefix(l, "o3"), strings.HasPrefix(l, "o4"):
		return "openai", model
	case strings.Contains(l, "gemini"):
		return "google", model
	case strings.Contains(l, "qwen"):
		return "qwen", model
	case strings.Contains(l, "deepseek"):
		return "deepseek", model
	default:
		return "kiro", model
	}
}

func parseEpochMS(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 {
			return 0, false
		}
		if x < 1e12 {
			x *= 1000
		}
		return int64(math.Round(x)), true
	case int64:
		if x <= 0 {
			return 0, false
		}
		if x < 1e12 {
			x *= 1000
		}
		return x, true
	case int:
		return parseEpochMS(float64(x))
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return parseEpochMS(f)
		}
	case json.RawMessage:
		var v any
		if json.Unmarshal(x, &v) == nil {
			return parseEpochMS(v)
		}
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseEpochMS(f)
		}
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return tm.UnixMilli(), true
		}
	}
	return 0, false
}

func parseTSMS(ts string) int64 {
	if ts == "" {
		return 0
	}
	if tm, err := time.Parse(time.RFC3339, ts); err == nil {
		return tm.UnixMilli()
	}
	return 0
}

func msToRFC3339(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	tm, err := time.Parse(time.RFC3339, sess.EndedAt)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		var parts []string
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return ""
			}
			if strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, " ")
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return ""
		}
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return ""
}

func intFromAny(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) || x < math.MinInt64 || x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func hasContent(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case bool:
		return x
	}
	return true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func stringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}
