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
// sessions: user text blocks (images excluded) and ordinary role=user message
// entries are scanned; subagent-session prompts, custom messages, compaction
// and branch summaries, injected reminder/image payloads, reasoning/thinking,
// assistant text, tool arguments' file contents/descriptions, tool results,
// bash output, and session titles are never scanned or emitted. Append-only
// tree history is audited as recorded; rewound/abandoned branches are not
// hidden. Symlinked/non-regular artifacts and roots are refused and malformed
// metadata/JSONL emits content-free diagnostics.
package tau

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "tau"

const (
	maxSessions       = 2000
	maxEntriesPerSess = 50_000
	maxTurns          = 2000
	maxActions        = 5000
	maxSidecarBytes   = 1024 * 1024
	maxDurationMS     = 31_536_000_000
)

var exitCodeRe = regexp.MustCompile(`(?i)(?:(?:Command|Process) exited with code|Exit code)\s*:?\s*(-?\d+)`)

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
	var out []contract.Session
	seen := map[string]bool{}
	count := 0
	for _, root := range tauRoots() {
		if count >= maxSessions {
			break
		}
		if !realDir(root) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "Tau sessions directory could not be read")
			continue
		}
		for _, entry := range entries {
			if count >= maxSessions {
				opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Tau sessions skipped")
				break
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(root, name)
			if entry.IsDir() {
				if entry.Type()&os.ModeSymlink != 0 || !realDir(full) {
					continue
				}
				projectEntries, err := os.ReadDir(full)
				if err != nil {
					opts.Diagnostics.AddCount("unreadable-directory", 1, "Tau project session directory could not be read")
					continue
				}
				for _, pe := range projectEntries {
					if count >= maxSessions {
						opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Tau sessions skipped")
						break
					}
					pname := pe.Name()
					if strings.HasPrefix(pname, ".") {
						continue
					}
					pfull := filepath.Join(full, pname)
					if pe.IsDir() {
						if pe.Type()&os.ModeSymlink != 0 || !realDir(pfull) || !strings.HasSuffix(pname, ".subagents") {
							continue
						}
						subEntries, err := os.ReadDir(pfull)
						if err != nil {
							opts.Diagnostics.AddCount("unreadable-directory", 1, "Tau subagent session directory could not be read")
							continue
						}
						for _, se := range subEntries {
							if count >= maxSessions {
								opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Tau sessions skipped")
								break
							}
							sname := se.Name()
							if se.IsDir() || strings.HasPrefix(sname, ".") || !strings.HasSuffix(sname, ".jsonl") {
								continue
							}
							sfp := filepath.Join(pfull, sname)
							if se.Type()&os.ModeSymlink != 0 || !regularFile(sfp) {
								if se.Type()&os.ModeSymlink != 0 {
									opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau subagent transcript refused")
								}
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
							sess := parseSessionFile(sfp, stem, full, true, sidecar, opts.Attribution, opts.Diagnostics)
							if sess == nil || beforeSince(sess, opts.SinceMillis) {
								continue
							}
							key := strings.ToLower(sess.ExternalSessionID)
							if key != "" && seen[key] {
								continue
							}
							if key != "" {
								seen[key] = true
							}
							count++
							out = append(out, *sess)
						}
						continue
					}
					if !strings.HasSuffix(pname, ".jsonl") || pname == "index.jsonl" || pname == "archive.jsonl" {
						continue
					}
					if pe.Type()&os.ModeSymlink != 0 || !regularFile(pfull) {
						if pe.Type()&os.ModeSymlink != 0 {
							opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau session transcript refused")
						}
						continue
					}
					if sources.FileMTimeMS(pfull) < opts.SinceMillis {
						continue
					}
					stem := strings.TrimSuffix(pname, ".jsonl")
					if stem == "" || stem == "index" || stem == "archive" {
						continue
					}
					sess := parseSessionFile(pfull, stem, full, false, "", opts.Attribution, opts.Diagnostics)
					if sess == nil || beforeSince(sess, opts.SinceMillis) {
						continue
					}
					key := strings.ToLower(sess.ExternalSessionID)
					if key != "" && seen[key] {
						continue
					}
					if key != "" {
						seen[key] = true
					}
					count++
					out = append(out, *sess)
				}
				continue
			}
			if !strings.HasSuffix(name, ".jsonl") || name == "index.jsonl" || name == "archive.jsonl" {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 || !regularFile(full) {
				if entry.Type()&os.ModeSymlink != 0 {
					opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Tau session transcript refused")
				}
				continue
			}
			if sources.FileMTimeMS(full) < opts.SinceMillis {
				continue
			}
			stem := strings.TrimSuffix(name, ".jsonl")
			if stem == "" || stem == "index" || stem == "archive" {
				continue
			}
			sess := parseSessionFile(full, stem, "", false, "", opts.Attribution, opts.Diagnostics)
			if sess == nil || beforeSince(sess, opts.SinceMillis) {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if key != "" && seen[key] {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			count++
			out = append(out, *sess)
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
	sourcePath string
	ts         time.Time
}

type pendingResult struct {
	exit     *int
	duration *int64
	tm       time.Time
	ts       string
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	actions    []contract.ActionEvent
	calls      map[string]callMeta
	seenCalls  map[string]bool
	resultSeen map[string]bool
	pending    map[string]pendingResult
	seq        int
	callSeq    int
	toolCalls  int
}

func newActionBuilder(sessionID, sourcePath string) *actionBuilder {
	return &actionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		calls:      map[string]callMeta{},
		seenCalls:  map[string]bool{},
		resultSeen: map[string]bool{},
		pending:    map[string]pendingResult{},
	}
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

	b := newActionBuilder(sessionID, fp)
	prompts := sources.NewPromptScanner()
	var turns []contract.Turn
	sawContent := false
	recordCount := 0

	_ = sources.EachLineWithDiagnostics(fp, diag, func(rec map[string]any) bool {
		if recordCount >= maxEntriesPerSess {
			diag.AddCount("message-limit-reached", 1, "additional Tau session entries skipped")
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
			processMessage(msg, entryID, extID, idx, tm, ts, isSubagent, &provider, &model, b, prompts, &turns, &sawContent, diag)
		case "compaction", "branch_summary":
			if usage := sources.Sub(rec, "usage"); usage != nil {
				if counts, ok := parseUsage(usage); ok && len(turns) < maxTurns {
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

func processMessage(msg map[string]any, entryID, extID string, idx int, tm time.Time, ts string, isSubagent bool, provider, model *string, b *actionBuilder, prompts *sources.PromptScanner, turns *[]contract.Turn, sawContent *bool, diag *sources.Diagnostics) {
	role := strings.ToLower(strings.TrimSpace(sources.Str(msg, "role")))
	switch role {
	case "user":
		if strings.TrimSpace(sources.Str(msg, "custom_type")) != "" || strings.TrimSpace(sources.Str(msg, "customType")) != "" {
			return
		}
		if isSubagent {
			return
		}
		if text := tauVisibleUserText(msg["content"]); strings.TrimSpace(text) != "" {
			prompts.ScanText(text)
			*sawContent = true
		} else if tauContentPresent(msg["content"]) {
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
					b.addCall(name, sources.Str(block, "id"), tauArgsInput(block["arguments"]), tm, ts)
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
				b.addCall(name, sources.Str(call, "id"), tauArgsInput(call["arguments"]), tm, ts)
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
			if ok && len(*turns) < maxTurns {
				turnID := entryID
				if turnID == "" {
					turnID = fmt.Sprintf("%s:turn:%d", extID, idx)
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
		)
		if strings.TrimSpace(callID) == "" {
			return
		}
		exit := extractExitCode(msg)
		duration := extractDuration(msg)
		b.addResult(callID, exit, duration, tm, ts)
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
		if assigned, ok := b.addCall("bash", callID, command, tm, ts); ok {
			var exit *int
			if code, ok := intValue(msg["exitCode"]); ok {
				v := code
				exit = &v
			} else if code, ok := intValue(msg["exit_code"]); ok {
				v := code
				exit = &v
			}
			b.addResult(assigned, exit, nil, tm, ts)
		}
	case "", "custom", "branchsummary", "compactionsummary", "branch_summary", "compaction_summary":
		return
	default:
		return
	}
}

func (b *actionBuilder) addCall(name, callID, rawInput string, tm time.Time, ts string) (string, bool) {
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
		return callID, true
	}
	kind, class, input, signals := sources.Classify(name, rawInput)
	a := contract.ActionEvent{
		EventID:     sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:   b.sessionID,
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
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
	b.actions = append(b.actions, a)
	b.seq++
	meta := callMeta{tool: name, kind: kind, class: class, callID: callID, sourcePath: b.sourcePath, ts: tm}
	b.calls[key] = meta
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, exit *int, duration *int64, tm time.Time, ts string) {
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
			b.pending[key] = pendingResult{exit: exit, duration: duration, tm: tm, ts: ts}
		}
		return
	}
	b.emitResult(meta, key, pendingResult{exit: exit, duration: duration, tm: tm, ts: ts})
}

func (b *actionBuilder) emitResult(meta callMeta, key string, rr pendingResult) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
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
	if rr.exit != nil {
		v := *rr.exit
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

func tauVisibleUserText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, raw := range v {
			block, ok := raw.(map[string]any)
			if !ok {
				if s, ok := raw.(string); ok {
					parts = append(parts, s)
				}
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ != "" && typ != "text" && typ != "input_text" {
				continue
			}
			if text := sources.Str(block, "text"); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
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

func tauArgsInput(v any) string {
	switch t := v.(type) {
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" {
			return ""
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return tauArgsInput(m)
			}
			if s, ok := parsed.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return raw
	case map[string]any:
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command", "argv"} {
			if val, ok := t[key]; ok {
				if s := tauCommandValue(val); s != "" {
					return s
				}
			}
		}
		for _, key := range []string{
			"absolute_path", "file_path", "filePath", "path", "paths", "notebook_path",
			"target_file", "url", "uri", "query", "pattern", "prompt", "question",
			"description", "summary",
		} {
			switch val := t[key].(type) {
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
				if s := sources.Str(item, "command"); s != "" {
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

func extractExitCode(msg map[string]any) *int {
	var maps []map[string]any
	if details := sources.Sub(msg, "details"); details != nil {
		maps = append(maps, details)
	}
	if data := sources.Sub(msg, "data"); data != nil {
		maps = append(maps, data)
	}
	for _, m := range maps {
		for _, key := range []string{"exit_code", "exitCode"} {
			if code, ok := intValue(m[key]); ok {
				v := code
				return &v
			}
		}
	}
	text := tauContentText(msg["content"])
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	m := matches[len(matches)-1]
	if len(m) != 2 {
		return nil
	}
	code, err := strconv.Atoi(strings.TrimSpace(m[1]))
	if err != nil || code < -2147483648 || code > 2147483647 {
		return nil
	}
	v := code
	return &v
}

func extractDuration(msg map[string]any) *int64 {
	details := sources.Sub(msg, "details")
	if details == nil {
		details = sources.Sub(msg, "data")
	}
	if details == nil {
		return nil
	}
	if dur, ok := floatValue(details["duration_seconds"]); ok && dur >= 0 {
		ms := int64(math.Round(dur * 1000))
		if ms >= 0 && ms <= maxDurationMS {
			v := ms
			return &v
		}
	}
	if dur, ok := floatValue(details["durationSeconds"]); ok && dur >= 0 {
		ms := int64(math.Round(dur * 1000))
		if ms >= 0 && ms <= maxDurationMS {
			v := ms
			return &v
		}
	}
	if dur, ok := floatValue(details["duration_ms"]); ok && dur >= 0 {
		ms := int64(math.Round(dur))
		if ms >= 0 && ms <= maxDurationMS {
			v := ms
			return &v
		}
	}
	if dur, ok := floatValue(details["durationMs"]); ok && dur >= 0 {
		ms := int64(math.Round(dur))
		if ms >= 0 && ms <= maxDurationMS {
			v := ms
			return &v
		}
	}
	return nil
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
