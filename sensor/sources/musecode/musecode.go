// Package musecode reads Muse Code event-sourced session logs under the
// XDG data root (or MUSE_SESSIONS_DIR):
//
//	sessions/YYYY/MM/DD/<session-id>/session.jsonl
//	sessions/YYYY/MM/DD/<session-id>/subagent/<child-id>/session.jsonl
//
// Each line is a retained permission frame, a retained marker, or an envelope
// with a microsecond recorded_at timestamp. Conversation activity lives in
// runtime.session payloads (run events: started prompts, committed assistant
// text/tool calls, tool result batches, model_completed usage, and approval
// automated_review_completed usage). System prompts, reasoning text, assistant
// text, and tool output are never scanned or emitted; only genuine top-level
// user prompts are prompt-secret scanned. Subagent logs inherit parent lineage
// from the directory tree and skip prompt scanning because their task prompt
// is runtime-generated.
package musecode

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
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "muse-code"

const (
	maxSessions     = 2000
	maxActions      = 5000
	maxTurns        = 2000
	maxLogBytes     = 64 * 1024 * 1024
	maxLogLines     = 200_000
	maxResultText   = 256 * 1024
	maxDurationMS   = 31_536_000_000
	maxSubagentDeep = 8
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
	for _, root := range paths.ResolveAll("muse.sessions") {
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
	for _, root := range paths.ResolveAll("muse.sessions") {
		scanRoot(root, opts, seen, &out, &count)
	}
	return out, nil
}

func scanRoot(root string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int) {
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "muse sessions root could not be inspected")
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked or non-regular muse sessions root refused")
		return
	}
	years, err := os.ReadDir(root)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-directory", 1, "muse sessions root could not be read")
		return
	}
	for _, year := range years {
		if strings.HasPrefix(year.Name(), ".") {
			continue
		}
		yearDir := filepath.Join(root, year.Name())
		yinfo, err := os.Lstat(yearDir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "muse year directory could not be inspected")
			}
			continue
		}
		if yinfo.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked muse year directory refused")
			continue
		}
		if !yinfo.IsDir() || !isDigits(year.Name(), 4) {
			continue
		}
		months, err := os.ReadDir(yearDir)
		if err != nil {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "muse year directory could not be read")
			continue
		}
		for _, month := range months {
			if strings.HasPrefix(month.Name(), ".") {
				continue
			}
			monthDir := filepath.Join(yearDir, month.Name())
			minfo, err := os.Lstat(monthDir)
			if err != nil {
				if !os.IsNotExist(err) {
					opts.Diagnostics.AddCount("unreadable-file", 1, "muse month directory could not be inspected")
				}
				continue
			}
			if minfo.Mode()&os.ModeSymlink != 0 {
				opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked muse month directory refused")
				continue
			}
			if !minfo.IsDir() || !isDigits(month.Name(), 2) {
				continue
			}
			days, err := os.ReadDir(monthDir)
			if err != nil {
				opts.Diagnostics.AddCount("unreadable-directory", 1, "muse month directory could not be read")
				continue
			}
			for _, day := range days {
				if strings.HasPrefix(day.Name(), ".") {
					continue
				}
				dayDir := filepath.Join(monthDir, day.Name())
				dinfo, err := os.Lstat(dayDir)
				if err != nil {
					if !os.IsNotExist(err) {
						opts.Diagnostics.AddCount("unreadable-file", 1, "muse day directory could not be inspected")
					}
					continue
				}
				if dinfo.Mode()&os.ModeSymlink != 0 {
					opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked muse day directory refused")
					continue
				}
				if !dinfo.IsDir() || !isDigits(day.Name(), 2) {
					continue
				}
				sessionDirs, err := os.ReadDir(dayDir)
				if err != nil {
					opts.Diagnostics.AddCount("unreadable-directory", 1, "muse day directory could not be read")
					continue
				}
				for _, sessionDir := range sessionDirs {
					externalID := strings.TrimSpace(sessionDir.Name())
					if externalID == "" || strings.HasPrefix(externalID, ".") {
						continue
					}
					dir := filepath.Join(dayDir, externalID)
					sinfo, err := os.Lstat(dir)
					if err != nil {
						if !os.IsNotExist(err) {
							opts.Diagnostics.AddCount("unreadable-file", 1, "muse session directory could not be inspected")
						}
						continue
					}
					if sinfo.Mode()&os.ModeSymlink != 0 {
						opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked muse session directory refused")
						continue
					}
					if !sinfo.IsDir() {
						continue
					}
					if *count >= maxSessions {
						opts.Diagnostics.AddCount("session-limit-reached", 1, "additional muse sessions skipped")
						opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional muse sessions skipped")
						return
					}
					*count++
					logPath := filepath.Join(dir, "session.jsonl")
					if info, ok := inspectMuseLog(logPath, opts.Diagnostics); ok {
						if info.Size() > maxLogBytes {
							opts.Diagnostics.AddCount("parse-limit-reached", 1, "muse session log exceeds size limit")
						} else {
							key := strings.ToLower(externalID)
							if !seen[key] {
								sess := parseSessionLog(logPath, externalID, "", opts)
								if sess != nil && !beforeSince(sess, opts.SinceMillis) {
									seen[key] = true
									*out = append(*out, *sess)
								}
							}
						}
					}
					scanSubagents(dir, externalID, opts, seen, out, count, 1)
				}
			}
		}
	}
}

func inspectMuseLog(logPath string, diag *sources.Diagnostics) (os.FileInfo, bool) {
	info, err := os.Lstat(logPath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "muse session log could not be inspected")
		}
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		diag.AddCount("unsafe-musecode-artifact", 1, "symlinked muse session log refused")
		return nil, false
	}
	if !info.Mode().IsRegular() {
		diag.AddCount("unsafe-musecode-artifact", 1, "non-regular muse session log refused")
		return nil, false
	}
	return info, true
}

func scanSubagents(parentDir, parentExternalID string, opts sources.ScanOpts, seen map[string]bool, out *[]contract.Session, count *int, depth int) {
	subRoot := filepath.Join(parentDir, "subagent")
	if depth > maxSubagentDeep {
		if _, err := os.Lstat(subRoot); err == nil {
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "muse subagent nesting limit reached")
		}
		return
	}
	sinfo, err := os.Lstat(subRoot)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "muse subagent directory could not be inspected")
		}
		return
	}
	if sinfo.Mode()&os.ModeSymlink != 0 || !sinfo.IsDir() {
		opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked or non-regular muse subagent directory refused")
		return
	}
	entries, err := os.ReadDir(subRoot)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-directory", 1, "muse subagent directory could not be read")
		return
	}
	for _, entry := range entries {
		childID := strings.TrimSpace(entry.Name())
		if childID == "" || strings.HasPrefix(childID, ".") {
			continue
		}
		childDir := filepath.Join(subRoot, childID)
		cinfo, err := os.Lstat(childDir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-file", 1, "muse subagent session directory could not be inspected")
			}
			continue
		}
		if cinfo.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked muse subagent session directory refused")
			continue
		}
		if !cinfo.IsDir() {
			continue
		}
		logPath := filepath.Join(childDir, "session.jsonl")
		if info, ok := inspectMuseLog(logPath, opts.Diagnostics); ok {
			if info.Size() > maxLogBytes {
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "muse session log exceeds size limit")
			} else {
				if *count >= maxSessions {
					opts.Diagnostics.AddCount("session-limit-reached", 1, "additional muse sessions skipped")
					opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional muse sessions skipped")
					return
				}
				*count++
				key := strings.ToLower(childID)
				if !seen[key] {
					sess := parseSessionLog(logPath, childID, parentExternalID, opts)
					if sess != nil && !beforeSince(sess, opts.SinceMillis) {
						seen[key] = true
						*out = append(*out, *sess)
					}
				}
			}
		}
		scanSubagents(childDir, childID, opts, seen, out, count, depth+1)
	}
}

func isDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func parseSessionLog(logPath, externalID, parentExternalID string, opts sources.ScanOpts) *contract.Session {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	info, err := os.Lstat(logPath)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-file", 1, "muse session log could not be inspected")
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		opts.Diagnostics.AddCount("unsafe-musecode-artifact", 1, "symlinked or non-regular muse session log refused")
		return nil
	}
	if info.Size() > maxLogBytes {
		opts.Diagnostics.AddCount("parse-limit-reached", 1, "muse session log exceeds size limit")
		return nil
	}
	fileTS := ""
	if ms := sources.FileMTimeMS(logPath); ms > 0 {
		fileTS = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	p := newSessionParser(externalID, parentExternalID, fileTS, logPath, opts)
	lineCount := 0
	limitReported := false
	_ = sources.EachLineWithDiagnostics(logPath, opts.Diagnostics, func(rec map[string]any) bool {
		if lineCount >= maxLogLines {
			if !limitReported {
				limitReported = true
				opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional muse session log records skipped")
			}
			return false
		}
		lineCount++
		p.consume(rec)
		return true
	})
	return p.finalize()
}

type museModel struct {
	model    string
	provider string
}

type museCall struct {
	name      string
	kind      string
	class     string
	callID    string
	turnID    string
	startedAt time.Time
	hasStart  bool
}

type musePendingResult struct {
	maps       []map[string]any
	text       string
	recordTime time.Time
	eventTS    string
	turnID     string
}

type sessionParser struct {
	attr          contract.Attribution
	diag          *sources.Diagnostics
	sessionID     string
	extID         string
	sourcePath    string
	parentExtID   string
	subAgentID    string
	scanPrompts   bool
	fileTS        string
	prompts       *sources.PromptScanner
	turns         []contract.Turn
	actions       []contract.ActionEvent
	calls         map[string]museCall
	pending       map[string]musePendingResult
	seenCalls     map[string]bool
	seenResults   map[string]bool
	lastCall      museCall
	effectStarts  map[string]time.Time
	runModels     map[string]museModel
	reviewModels  map[string]museModel
	latestReview  museModel
	metadataModel string
	metadataProv  string
	currentModel  string
	currentProv   string
	gitBranch     string
	seenTurnIDs   map[string]bool

	startTime     time.Time
	endTime       time.Time
	hasTS         bool
	lastEventTime time.Time
	lastTS        string
	lineSeq       int
	seq           int
	callSeq       int
	toolCalls     int
	actionLimit   bool
	turnLimit     bool
	sawContent    bool
	sawEnvelope   bool
	sawFrame      bool
}

func newSessionParser(externalID, parentExternalID, fileTS, sourcePath string, opts sources.ScanOpts) *sessionParser {
	if opts.Diagnostics == nil {
		opts.Diagnostics = sources.NewDiagnostics()
	}
	subAgentID := ""
	if parentExternalID != "" {
		subAgentID = externalID
	}
	return &sessionParser{
		attr:         opts.Attribution,
		diag:         opts.Diagnostics,
		sessionID:    sources.SessionID(slug, externalID),
		extID:        externalID,
		sourcePath:   sourcePath,
		parentExtID:  parentExternalID,
		subAgentID:   subAgentID,
		scanPrompts:  parentExternalID == "",
		fileTS:       fileTS,
		prompts:      sources.NewPromptScanner(),
		calls:        map[string]museCall{},
		pending:      map[string]musePendingResult{},
		seenCalls:    map[string]bool{},
		seenResults:  map[string]bool{},
		effectStarts: map[string]time.Time{},
		runModels:    map[string]museModel{},
		reviewModels: map[string]museModel{},
		seenTurnIDs:  map[string]bool{},
	}
}

func (p *sessionParser) consume(rec map[string]any) {
	p.lineSeq++
	if _, ok := rec["retained_frame"]; ok {
		p.sawFrame = true
		return
	}
	if _, ok := rec["retained_marker"]; ok {
		p.sawFrame = true
		return
	}
	payload := sources.Sub(rec, "payload")
	stream := sources.Sub(rec, "stream")
	payloadType := strings.TrimSpace(sources.Str(rec, "payload_type"))
	if payload == nil || stream == nil || payloadType == "" {
		return
	}
	if streamKind := strings.TrimSpace(sources.Str(stream, "kind")); streamKind != "" && streamKind != "session" {
		return
	}
	recordTime, eventTS, hasTime := p.observeRecordTime(rec)
	if !hasTime {
		recordTime = p.lastEventTime
		eventTS = firstNonEmpty(p.lastTS, p.fileTS)
	}
	p.sawEnvelope = true
	seq, _ := museInteger(rec["sequence"])
	recID := strings.TrimSpace(sources.Str(rec, "id"))
	payloadKind := strings.TrimSpace(sources.Str(payload, "kind"))

	switch payloadType {
	case "runtime.session.metadata":
		p.consumeMetadata(payload)
	case "run.model.configured":
		p.consumeRunModel(payload)
	case "session.workspace_branch.observed":
		p.consumeBranch(payload)
	case "runtime.model_reconfigure.completed":
		p.consumeReconfigure(payload)
	case "tool_batch.effect.started":
		record := factRecord(payload)
		if callID := strings.TrimSpace(sources.Str(record, "call_id")); callID != "" && !recordTime.IsZero() {
			p.effectStarts[callID] = recordTime
		}
	case "runtime.session":
		switch payloadKind {
		case "run":
			p.consumeRun(payload, rec, recordTime, eventTS, recID, seq)
		case "approval":
			p.consumeApproval(payload, recordTime, eventTS, recID, seq)
		}
	case "user_shell.command":
		record := factRecord(payload)
		callID := firstNonEmpty(strings.TrimSpace(sources.Str(record, "command_id")), strings.TrimSpace(sources.Str(record, "call_id")))
		commandText := firstNonEmpty(strings.TrimSpace(sources.Str(record, "command_text")), strings.TrimSpace(sources.Str(record, "command")))
		if commandText != "" {
			turnID := firstNonEmpty(strings.TrimSpace(sources.Str(record, "id")), recID)
			p.addCall("user_shell", callID, commandText, recordTime, eventTS, turnID)
		}
	case "user_shell.result":
		record := factRecord(payload)
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(record, "command_id")),
			strings.TrimSpace(sources.Str(record, "call_id")),
			strings.TrimSpace(sources.Str(record, "tool_call_id")),
		)
		text := firstNonEmpty(
			strings.TrimSpace(sources.Str(record, "visible_output")),
			strings.TrimSpace(sources.Str(record, "output")),
			strings.TrimSpace(sources.Str(record, "text")),
		)
		p.addResult(callID, "user_shell", []map[string]any{record}, text, recordTime, eventTS, recID)
	}
}

func (p *sessionParser) observeRecordTime(rec map[string]any) (time.Time, string, bool) {
	us, ok := museInteger(rec["recorded_at"])
	if !ok || us <= 0 {
		return time.Time{}, "", false
	}
	t := time.Unix(us/1_000_000, (us%1_000_000)*1000).UTC()
	ts := t.Format(time.RFC3339Nano)
	if !p.hasTS || t.Before(p.startTime) {
		p.startTime = t
	}
	if !p.hasTS || t.After(p.endTime) {
		p.endTime = t
	}
	p.hasTS = true
	p.lastEventTime = t
	p.lastTS = ts
	return t, ts, true
}

func factRecord(payload map[string]any) map[string]any {
	if payload == nil {
		return nil
	}
	if record := sources.Sub(payload, "record"); record != nil {
		return record
	}
	return payload
}

func (p *sessionParser) consumeMetadata(payload map[string]any) {
	record := factRecord(payload)
	if model := strings.TrimSpace(sources.Str(record, "model_id")); model != "" {
		p.metadataModel = model
		p.currentModel = model
	}
	if provider := strings.TrimSpace(sources.Str(record, "provider_id")); provider != "" {
		p.metadataProv = provider
		p.currentProv = provider
	}
}

func (p *sessionParser) consumeRunModel(payload map[string]any) {
	record := factRecord(payload)
	model := strings.TrimSpace(sources.Str(record, "model_id"))
	provider := strings.TrimSpace(sources.Str(record, "provider_id"))
	runID := ""
	if stream := sources.Sub(record, "run_stream"); stream != nil {
		runID = strings.TrimSpace(sources.Str(stream, "id"))
	}
	if runID != "" && (model != "" || provider != "") {
		p.runModels[runID] = museModel{model: model, provider: provider}
	}
	if model != "" {
		p.currentModel = model
	}
	if provider != "" {
		p.currentProv = provider
	}
}

func (p *sessionParser) consumeBranch(payload map[string]any) {
	record := factRecord(payload)
	ref := sources.Sub(record, "reference")
	if ref == nil {
		p.gitBranch = ""
		return
	}
	if strings.TrimSpace(sources.Str(ref, "kind")) == "branch" {
		p.gitBranch = strings.TrimSpace(sources.Str(ref, "name"))
	} else {
		p.gitBranch = ""
	}
}

func (p *sessionParser) consumeReconfigure(payload map[string]any) {
	record := factRecord(payload)
	effective := sources.Sub(record, "effective")
	if effective == nil {
		effective = record
	}
	if model := strings.TrimSpace(sources.Str(effective, "model_id")); model != "" {
		p.currentModel = model
	}
	if provider := strings.TrimSpace(sources.Str(effective, "provider_id")); provider != "" {
		p.currentProv = provider
	}
}

func (p *sessionParser) consumeRun(payload, rec map[string]any, recordTime time.Time, eventTS, recID string, seq int64) {
	runID := strings.TrimSpace(sources.Str(payload, "run_id"))
	ev := sources.Sub(payload, "event")
	if ev == nil {
		return
	}
	switch strings.TrimSpace(sources.Str(ev, "kind")) {
	case "started":
		prompt := strings.TrimSpace(sources.Str(ev, "prompt"))
		if prompt == "" {
			return
		}
		p.sawContent = true
		if promptEligibleMuse(payload, ev, rec) {
			p.scanPromptText(prompt)
		}
	case "inbox_item_queued":
		source := sources.Sub(ev, "source")
		if strings.TrimSpace(sources.Str(source, "source")) != "user_steer" {
			return
		}
		body := sources.Sub(ev, "payload")
		prompt := firstNonEmpty(
			strings.TrimSpace(sources.Str(body, "prompt")),
			strings.TrimSpace(sources.Str(body, "body")),
			strings.TrimSpace(sources.Str(ev, "body")),
		)
		if prompt == "" {
			return
		}
		p.sawContent = true
		if promptEligibleMuse(payload, ev, body, source, rec) {
			p.scanPromptText(prompt)
		}
	case "assistant_message_committed":
		if strings.TrimSpace(sources.Str(ev, "text")) != "" {
			p.sawContent = true
		}
	case "model_completed", "automated_review_completed":
		p.consumeInference(ev, runID, recID, seq, recordTime, eventTS)
	case "assistant_tool_calls_committed":
		turnID := firstNonEmpty(strings.TrimSpace(sources.Str(ev, "message_id")), recID)
		p.consumeToolCalls(ev, recordTime, eventTS, turnID)
	case "tool_result_batch_committed":
		p.consumeResultsArray(ev["results"], recordTime, eventTS, recID)
	case "tool_result", "tool_result_committed":
		p.consumeSingleResult(ev, recordTime, eventTS, recID)
	case "tool_results_committed":
		if arr, ok := ev["results"].([]any); ok {
			p.consumeResultsArray(arr, recordTime, eventTS, recID)
		} else {
			p.consumeSingleResult(ev, recordTime, eventTS, recID)
		}
	case "provider_tool_call_completed":
		callID := firstNonEmpty(strings.TrimSpace(sources.Str(ev, "call_id")), strings.TrimSpace(sources.Str(ev, "id")))
		name := firstNonEmpty(
			strings.TrimSpace(sources.Str(ev, "name")),
			strings.TrimSpace(sources.Str(ev, "tool_name")),
			"provider_tool",
		)
		p.addCall(name, callID, museToolInput(firstValue(ev, "action", "args", "input"), name), recordTime, eventTS, recID)
		text := firstNonEmpty(
			strings.TrimSpace(sources.Str(ev, "text")),
			strings.TrimSpace(sources.Str(ev, "output")),
			strings.TrimSpace(sources.Str(ev, "result")),
		)
		p.addResult(callID, name, []map[string]any{ev}, text, recordTime, eventTS, recID)
	}
}

func (p *sessionParser) consumeApproval(payload map[string]any, recordTime time.Time, eventTS, recID string, seq int64) {
	ev := sources.Sub(payload, "event")
	if ev == nil {
		return
	}
	runID := strings.TrimSpace(sources.Str(payload, "run_id"))
	switch strings.TrimSpace(sources.Str(ev, "kind")) {
	case "automated_review_started":
		model, provider := museModelFrom(ev["model"])
		if model == "" && provider == "" {
			return
		}
		info := museModel{model: model, provider: provider}
		reviewID := strings.TrimSpace(sources.Str(ev, "review_id"))
		if reviewID != "" {
			p.reviewModels[reviewID] = info
		}
		p.latestReview = info
	case "automated_review_completed":
		p.consumeInference(ev, runID, recID, seq, recordTime, eventTS)
	}
}

func (p *sessionParser) consumeInference(ev map[string]any, runID, recID string, seq int64, recordTime time.Time, eventTS string) {
	eventKind := strings.TrimSpace(sources.Str(ev, "kind"))
	var model, provider string
	if eventKind == "automated_review_completed" {
		model, provider = museModelFrom(ev["model"])
		if model == "" && provider == "" {
			if reviewID := strings.TrimSpace(sources.Str(ev, "review_id")); reviewID != "" {
				if info, ok := p.reviewModels[reviewID]; ok {
					model, provider = info.model, info.provider
				}
			}
		}
		if model == "" {
			model = p.latestReview.model
		}
		if provider == "" {
			provider = p.latestReview.provider
		}
	} else {
		if info, ok := p.runModels[runID]; ok {
			model, provider = info.model, info.provider
		}
		if model == "" {
			evModel, evProvider := museModelFrom(ev["model"])
			model = evModel
			if provider == "" {
				provider = evProvider
			}
		}
	}
	if model == "" {
		model = p.currentModel
	}
	if provider == "" {
		provider = p.currentProv
	}
	if provider == "" {
		provider = p.metadataProv
	}
	if provider == "" && strings.HasPrefix(strings.ToLower(model), "muse") {
		provider = "meta"
	}
	if model != "" {
		p.currentModel = model
	}
	if provider != "" {
		p.currentProv = provider
	}
	usage := sources.Sub(ev, "usage")
	if usage == nil {
		p.diag.AddCount("malformed-usage-tokens", 1, "muse inference usage missing")
		return
	}
	input, output, cacheRead, cacheWrite, ok := museUsageTokens(usage)
	if !ok {
		p.diag.AddCount("malformed-usage-tokens", 1, "muse inference usage token counts are malformed")
		return
	}
	ts := firstNonEmpty(eventTS, p.lastTS, p.fileTS)
	if ts == "" {
		return
	}
	turnID := fmt.Sprintf("model_%d", seq)
	if seq <= 0 {
		turnID = fmt.Sprintf("model_line_%d", p.lineSeq)
	}
	if recID != "" && seq <= 0 {
		turnID = recID
	}
	if p.seenTurnIDs[turnID] {
		base := turnID
		for i := 1; ; i++ {
			candidate := fmt.Sprintf("%s_%d", base, i)
			if !p.seenTurnIDs[candidate] {
				turnID = candidate
				break
			}
		}
	}
	p.seenTurnIDs[turnID] = true
	if len(p.turns) >= maxTurns {
		if !p.turnLimit {
			p.turnLimit = true
			p.diag.AddCount("parse-limit-reached", 1, "additional muse turns skipped")
		}
		last := &p.turns[len(p.turns)-1]
		last.InputTokens += input
		last.OutputTokens += output
		last.CacheReadTokens += cacheRead
		last.CacheWriteTokens += cacheWrite
		return
	}
	p.turns = append(p.turns, contract.Turn{
		TurnID:           redact.Cap(turnID, 200),
		TS:               ts,
		ModelProvider:    cleanProvider(provider, model),
		ModelSlug:        cleanModel(model),
		InputTokens:      input,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	})
}

func (p *sessionParser) sourceRef() *contract.SourceRef {
	if strings.TrimSpace(p.sourcePath) == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}
}

func (p *sessionParser) reportActionLimit() {
	if p.actionLimit {
		return
	}
	p.actionLimit = true
	p.diag.AddCount("parse-limit-reached", 1, "additional muse actions skipped")
}

func (p *sessionParser) consumeToolCalls(ev map[string]any, recordTime time.Time, eventTS, turnID string) {
	raw, exists := ev["tool_calls"]
	if !exists || raw == nil {
		return
	}
	calls, ok := raw.([]any)
	if !ok {
		p.diag.AddCount("malformed-tool-calls", 1, "muse tool_calls field is not an array")
		return
	}
	for _, item := range calls {
		call, ok := item.(map[string]any)
		if !ok {
			p.diag.AddCount("malformed-tool-calls", 1, "muse tool call entry is not an object")
			continue
		}
		name := strings.TrimSpace(sources.Str(call, "name"))
		if name == "" {
			p.diag.AddCount("malformed-tool-calls", 1, "muse tool call missing name")
			continue
		}
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(call, "call_id")),
			strings.TrimSpace(sources.Str(call, "id")),
		)
		p.addCall(name, callID, museToolInput(call["args"], name), recordTime, eventTS, turnID)
	}
}

func (p *sessionParser) consumeResultsArray(raw any, recordTime time.Time, eventTS, turnID string) {
	if raw == nil {
		return
	}
	results, ok := raw.([]any)
	if !ok {
		p.diag.AddCount("malformed-tool-results", 1, "muse tool results field is not an array")
		return
	}
	for _, item := range results {
		result, ok := item.(map[string]any)
		if !ok {
			p.diag.AddCount("malformed-tool-results", 1, "muse tool result entry is not an object")
			continue
		}
		callID := firstNonEmpty(
			strings.TrimSpace(sources.Str(result, "tool_call_id")),
			strings.TrimSpace(sources.Str(result, "call_id")),
		)
		text := firstNonEmpty(
			museStringValue(result["text"]),
			museStringValue(result["output"]),
			museStringValue(result["visible_output"]),
		)
		p.addResult(callID, "", []map[string]any{result}, text, recordTime, eventTS, turnID)
	}
}

func (p *sessionParser) consumeSingleResult(ev map[string]any, recordTime time.Time, eventTS, turnID string) {
	callID := firstNonEmpty(
		strings.TrimSpace(sources.Str(ev, "tool_call_id")),
		strings.TrimSpace(sources.Str(ev, "call_id")),
	)
	text := firstNonEmpty(
		museStringValue(ev["text"]),
		museStringValue(ev["output"]),
		museStringValue(ev["visible_output"]),
	)
	p.addResult(callID, "", []map[string]any{ev}, text, recordTime, eventTS, turnID)
}

func (p *sessionParser) addCall(name, callID, rawInput string, recordTime time.Time, eventTS, turnID string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for attempts := 0; attempts < 1_000_000; attempts++ {
			p.callSeq++
			callID = fmt.Sprintf("muse:call:%d", p.callSeq)
			if !p.seenCalls[strings.ToLower(callID)] {
				break
			}
		}
	}
	key := strings.ToLower(callID)
	if p.seenCalls[key] {
		return
	}
	p.seenCalls[key] = true
	kind, class, input, signals := sources.Classify(classifyToolName(name), rawInput)
	meta := museCall{
		name: name, kind: kind, class: class, callID: callID, turnID: turnID,
		startedAt: recordTime, hasStart: !recordTime.IsZero(),
	}
	p.calls[key] = meta
	p.lastCall = meta
	p.toolCalls++
	p.sawContent = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
	} else {
		a := contract.ActionEvent{
			EventID:     sources.EventID(p.sessionID, "transcript", p.seq),
			SessionID:   p.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
			Seq:         p.seq,
			TS:          eventTS,
			ToolName:    redact.Cap(name, 200),
			Kind:        kind,
			ToolClass:   class,
			Input:       input,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  redact.Cap(callID, 200),
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   p.sourceRef(),
		}
		if p.subAgentID != "" {
			a.SubAgentID = redact.Cap(p.subAgentID, 200)
		}
		if kind == "fetch" {
			a.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			a.TargetPath = sources.TargetPath(input)
		}
		p.actions = append(p.actions, a)
		p.seq++
	}
	if pending, ok := p.pending[key]; ok {
		delete(p.pending, key)
		p.emitResult(meta, key, pending)
	}
}

func (p *sessionParser) addResult(callID, fallbackName string, maps []map[string]any, text string, recordTime time.Time, eventTS, turnID string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if p.seenResults[key] {
		return
	}
	if len(text) > maxResultText {
		text = text[:maxResultText]
	}
	pending := musePendingResult{maps: maps, text: text, recordTime: recordTime, eventTS: eventTS, turnID: turnID}
	if meta, ok := p.calls[key]; ok {
		p.emitResult(meta, key, pending)
		return
	}
	if _, exists := p.pending[key]; !exists {
		p.pending[key] = pending
	}
}

func (p *sessionParser) emitResult(meta museCall, key string, result musePendingResult) {
	if p.seenResults[key] {
		return
	}
	p.seenResults[key] = true
	p.sawContent = true
	if len(p.actions) >= maxActions {
		p.reportActionLimit()
		return
	}
	out := inspectMuseOutcome(result.maps, result.text)
	text := result.text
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
	if museContainsAny(lower, []string{
		"the user has declined", "user declined", "declined by user", "declined by the user",
		"the user has rejected", "user rejected", "rejected by user", "rejected by the user",
		"permission denied", "denied by user", "denied by the user", "user denied",
		"request was rejected", "user denied permission",
	}) {
		out.denied = true
	}
	if museContainsAny(lower, []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"}) {
		out.timedOut = true
	}
	if museContainsAny(lower, []string{
		"command was aborted before completion", "command aborted", "operation aborted",
		"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
	}) {
		out.cancelled = true
	}
	if museContainsAny(lower, []string{"background shell started", "moved to background", "running in background", "backgrounded", "command running in background"}) {
		out.background = true
	}
	decision := out.decision
	if out.denied {
		decision = "deny"
	}
	exit := computeMuseExit(meta.kind, out, text)
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	turnID := firstNonEmpty(meta.turnID, result.turnID)
	a := contract.ActionEvent{
		EventID:    sources.EventID(p.sessionID, "transcript", p.seq),
		SessionID:  p.sessionID,
		TurnID:     redact.Cap(redact.Text(turnID), 200),
		Seq:        p.seq,
		TS:         result.eventTS,
		ToolName:   redact.Cap(meta.name, 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  p.sourceRef(),
		Decision:   decision,
	}
	if p.subAgentID != "" {
		a.SubAgentID = redact.Cap(p.subAgentID, 200)
	}
	if out.explicitDuration != nil && *out.explicitDuration >= 0 && *out.explicitDuration <= maxDurationMS {
		v := *out.explicitDuration
		a.DurationMS = &v
	} else {
		start, hasStart := meta.startedAt, meta.hasStart
		if effectStart, ok := p.effectStarts[meta.callID]; ok {
			start, hasStart = effectStart, true
		}
		if hasStart && !result.recordTime.IsZero() && result.recordTime.After(start) {
			ms := result.recordTime.Sub(start).Milliseconds()
			if ms > 0 && ms <= maxDurationMS {
				v := ms
				a.DurationMS = &v
			}
		}
	}
	if exit != nil {
		v := *exit
		a.ExitCode = &v
	}
	p.actions = append(p.actions, a)
	p.seq++
}

type museOutcome struct {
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

func inspectMuseOutcome(maps []map[string]any, text string) museOutcome {
	out := museOutcome{}
	for _, m := range maps {
		inspectMuseOutcomeMap(m, &out, 0)
	}
	if text != "" {
		appendMuseMarker(&out, text)
	}
	return out
}

func appendMuseMarker(out *museOutcome, text string) {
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

func inspectMuseOutcomeMap(m map[string]any, out *museOutcome, depth int) {
	if m == nil || depth > 5 {
		return
	}
	for key, raw := range m {
		lk := strings.ToLower(strings.TrimSpace(key))
		switch lk {
		case "diff", "patch", "old_string", "new_string", "oldtext", "newtext", "code",
			"code_content", "new_content", "original_content", "prompt", "arguments", "args",
			"command", "cmd", "raw", "reason":
			continue
		case "text", "output", "visible_output", "result", "stdout", "stderr", "message":
			if s := museStringValue(raw); s != "" {
				appendMuseMarker(out, s)
				trimmed := strings.TrimSpace(s)
				if strings.HasPrefix(trimmed, "{") && len(trimmed) <= maxResultText {
					var nested map[string]any
					if json.Unmarshal([]byte(trimmed), &nested) == nil && nested != nil {
						inspectMuseOutcomeMap(nested, out, depth+1)
					}
				}
			}
			continue
		}
		switch lk {
		case "exit_code", "exitcode", "exitstatus", "exit_status", "returncode", "return_code", "exit":
			if n, ok := museSignedInt(raw); ok {
				cv := n
				out.explicitExit = &cv
			}
		case "duration_ms", "durationms", "elapsed_ms", "elapsedms", "elapsed_time_ms", "elapsedtimems",
			"elapsed", "total_duration_ms", "totaldurationms", "duration":
			if f, ok := museFloat(raw); ok && f >= 0 && f <= float64(maxDurationMS) {
				dv := int64(math.Round(f))
				out.explicitDuration = &dv
			}
		case "duration_seconds", "durationseconds", "elapsed_seconds", "elapsedseconds", "wall_time_seconds", "walltimeseconds":
			if f, ok := museFloat(raw); ok && f >= 0 {
				ms := int64(math.Round(f * 1000))
				if ms >= 0 && ms <= maxDurationMS {
					out.explicitDuration = &ms
				}
			}
		case "status", "outcome", "state", "terminal_status", "terminalstatus":
			status := ""
			if s, ok := raw.(string); ok {
				status = strings.ToLower(strings.TrimSpace(s))
			} else if sm := museMap(raw); sm != nil {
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
			if truthyValue(raw) || museMap(raw) != nil {
				out.hasError = true
			}
			if s, ok := raw.(string); ok && s != "" {
				appendMuseMarker(out, s)
			}
		case "success":
			if b, ok := raw.(bool); ok && !b {
				out.hasError = true
			}
		case "user_rejected", "userrejected", "user_denied", "userdenied", "denied", "rejected", "permission_denied", "permissiondenied":
			if truthyValue(raw) || museMap(raw) != nil {
				out.denied = true
				out.decision = "deny"
			}
		case "cancelled", "canceled", "interrupted", "aborted":
			if truthyValue(raw) || museMap(raw) != nil {
				out.cancelled = true
			}
		case "timed_out", "timedout", "timeout":
			if truthyValue(raw) || museMap(raw) != nil {
				out.timedOut = true
			}
		case "background", "is_background", "isbackground", "backgrounded", "runinbackground", "run_in_background":
			if truthyValue(raw) {
				out.background = true
			}
		case "acknowledgement_type", "acknowledgment_type", "acknowledgementtype", "acknowledgmenttype":
			if strings.TrimSpace(museStringValue(raw)) != "" {
				out.acknowledgement = true
			}
		case "acknowledgement", "acknowledgment":
			if truthyValue(raw) || museMap(raw) != nil {
				out.acknowledgement = true
			}
		case "in_progress", "inprogress", "pending":
			if truthyValue(raw) {
				out.inProgress = true
			}
		case "metadata", "tool_user_result", "tooluseresult", "tool_result", "toolresult":
			inspectMuseOutcomeContainer(raw, out, depth+1)
		default:
			if nested := museMap(raw); nested != nil {
				inspectMuseOutcomeMap(nested, out, depth+1)
			}
		}
	}
}

func inspectMuseOutcomeContainer(v any, out *museOutcome, depth int) {
	if v == nil || depth > 5 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		inspectMuseOutcomeMap(t, out, depth)
	case string:
		raw := strings.TrimSpace(t)
		if raw == "" || len(raw) > maxResultText || !strings.HasPrefix(raw, "{") {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			inspectMuseOutcomeMap(m, out, depth)
		}
	}
}

func computeMuseExit(kind string, out museOutcome, text string) *int {
	if out.explicitExit != nil {
		if *out.explicitExit >= math.MinInt32 && *out.explicitExit <= math.MaxInt32 {
			v := *out.explicitExit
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
		if code, ok := museExitCodeFromText(text); ok {
			v := code
			return &v
		}
		if museNoExitAcknowledgement(strings.ToLower(text)) {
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

func museContainsAny(lower string, markers []string) bool {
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

func museNoExitAcknowledgement(lower string) bool {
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

func museFloat(v any) (float64, bool) {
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

func museMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func museStringValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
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

func (p *sessionParser) finalize() *contract.Session {
	if !p.sawEnvelope {
		if !p.sawFrame {
			p.diag.AddCount("malformed-session-header", 1, "muse session log has no envelope records")
		}
		return nil
	}
	if !p.sawContent && len(p.turns) == 0 {
		return nil
	}
	started, ended := p.fileTS, p.fileTS
	if p.hasTS {
		started = p.startTime.UTC().Format(time.RFC3339Nano)
		ended = p.endTime.UTC().Format(time.RFC3339Nano)
	}
	if started == "" && ended == "" {
		p.diag.AddCount("malformed-session-header", 1, "muse session timestamp missing")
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
	turns := p.turns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: cleanProvider(p.currentProv, p.currentModel),
			ModelSlug:     cleanModel(p.currentModel),
		}
		if p.toolCalls > 0 {
			tc := p.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	actions := p.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	sess := &contract.Session{
		SessionID:         p.sessionID,
		ExternalSessionID: redact.Cap(p.extID, 200),
		Attribution:       p.attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(p.gitBranch, 250),
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     p.prompts.Hits(),
	}
	if p.parentExtID != "" && p.parentExtID != p.extID {
		sess.ParentSessionID = sources.SessionID(slug, p.parentExtID)
	}
	if p.subAgentID != "" {
		sess.SubAgentID = redact.Cap(p.subAgentID, 200)
	}
	return sess
}

// ── usage and model parsing ─────────────────────────────────────────

func museUsageTokens(m map[string]any) (input, output, cacheRead, cacheWrite int64, valid bool) {
	if m == nil {
		return 0, 0, 0, 0, false
	}
	fullInput, okInput := museCount(m["input_tokens"])
	output, okOutput := museCount(m["output_tokens"])
	if !okInput || !okOutput {
		return 0, 0, 0, 0, false
	}
	cacheRead, okRead := museAliasCount(m, "cache_read_tokens", "cached_input_tokens", "cached_tokens")
	if !okRead {
		return 0, 0, 0, 0, false
	}
	cacheWrite, okWrite := museOptionalCount(m, "cache_write_tokens")
	if !okWrite {
		return 0, 0, 0, 0, false
	}
	reasoning, okReasoning := museOptionalCount(m, "reasoning_tokens")
	if !okReasoning || cacheRead > fullInput || cacheWrite > fullInput || reasoning > output {
		return 0, 0, 0, 0, false
	}
	if totalRaw, exists := m["total_tokens"]; exists && totalRaw != nil {
		total, ok := museCount(totalRaw)
		if !ok || total != fullInput+output {
			return 0, 0, 0, 0, false
		}
	}
	// Grok/Muse prompt input is the full prompt size; cache reads and writes are
	// subsets, so split them out for Aperture's canonical uncached input.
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
	return input, output, cacheRead, cacheWrite, true
}

func museAliasCount(m map[string]any, keys ...string) (int64, bool) {
	var value int64
	found := false
	for _, key := range keys {
		raw, ok := m[key]
		if !ok || raw == nil {
			continue
		}
		n, ok := museCount(raw)
		if !ok {
			return 0, false
		}
		if found && n != value {
			return 0, false
		}
		value = n
		found = true
	}
	if !found {
		return 0, true
	}
	return value, true
}

func museOptionalCount(m map[string]any, key string) (int64, bool) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return 0, true
	}
	return museCount(raw)
}

func museCount(v any) (int64, bool) {
	n, ok := museInteger(v)
	if !ok || n < 0 {
		return 0, false
	}
	return n, true
}

func museInteger(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n ||
			n < -9_007_199_254_740_991 || n > 9_007_199_254_740_991 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	}
	return 0, false
}

func museSignedInt(v any) (int, bool) {
	switch n := v.(type) {
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
		return 0, false
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n ||
			n < -2147483648 || n > 2147483647 {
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

func museExitCodeFromEvent(m map[string]any) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, key := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
		if code, ok := museSignedInt(m[key]); ok {
			return code, true
		}
	}
	for _, key := range []string{"text", "output", "result", "visible_output"} {
		switch v := m[key].(type) {
		case string:
			if code, ok := museExitCodeFromText(v); ok {
				return code, true
			}
		case map[string]any:
			for _, k := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
				if code, ok := museSignedInt(v[k]); ok {
					return code, true
				}
			}
		}
	}
	return 0, false
}

func museExitCodeFromText(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	if strings.HasPrefix(raw, "{") && len(raw) <= maxResultText {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			for _, key := range []string{"exit_code", "exitCode", "exitStatus", "exit_status", "returncode", "returnCode", "exit"} {
				if code, ok := museSignedInt(m[key]); ok {
					return code, true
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

func museModelFrom(v any) (string, string) {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t), ""
	case map[string]any:
		return strings.TrimSpace(sources.Str(t, "model_id")),
			strings.TrimSpace(sources.Str(t, "provider_id"))
	default:
		return "", ""
	}
}

func cleanModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	return redact.Cap(redact.Text(model), 200)
}

func cleanProvider(provider, model string) string {
	provider = strings.TrimSpace(provider)
	if provider == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), "muse") {
		provider = "meta"
	}
	if provider == "" {
		return ""
	}
	return redact.Cap(redact.Text(provider), 200)
}

// ── tool input and classification ───────────────────────────────────

var (
	museCommandKeys = []string{
		"command", "cmd", "commandline", "commandLine", "command_line", "script",
		"shellcommand", "shell_command", "argv", "commandText", "command_text",
	}
	musePathKeys = []string{
		"path", "paths", "filepath", "filePath", "file_path", "targetpath", "targetPath",
		"targetpath", "target_path", "target", "filename", "file", "absolutepath",
		"absolutePath", "absolute_path", "directorypath", "directoryPath", "directory_path",
		"directory", "dir", "notebook_path", "notebookPath", "resource_uri",
	}
	museURLKeys   = []string{"url", "Url", "uri", "URI", "endpoint", "link"}
	museQueryKeys = []string{
		"query", "queries", "q", "searchquery", "searchQuery", "search_query",
		"pattern", "patterns", "regex", "regexpattern", "regexPattern", "include",
		"glob", "glob_pattern", "globPattern", "search_term", "searchTerm",
		"description", "question", "questionnaire", "title", "name",
	}
	museSafeInputKeys = []string{
		"command", "cmd", "script", "argv", "commandLine", "command_line", "shell_command",
		"working_directory", "workingDirectory", "cwd", "workdir", "directory",
		"path", "paths", "file_path", "filePath", "absolute_path", "absolutePath",
		"target_file", "targetFile", "notebook_path", "notebookPath", "url", "uri",
		"query", "queries", "q", "search_term", "searchTerm", "pattern", "patterns",
		"regex", "include", "glob", "glob_pattern", "globPattern", "filePattern",
		"description", "name", "title", "id", "target", "agent_type", "agentType",
		"subagent_type", "subagentType", "server", "serverName", "tool", "tool_name",
		"toolName", "resource", "resource_uri", "skill", "skill_name", "mode",
		"operation", "question", "questionnaire", "questions", "task_id", "taskId",
		"session_id", "shell_id", "artifact_id", "document_id", "documentId",
	}
	museMCPSafeKeys = []string{
		"query", "queries", "q", "search_term", "searchTerm", "path", "paths",
		"file_path", "filePath", "url", "uri", "pattern", "patterns", "regex",
		"glob", "description", "name", "id", "title", "target", "command", "cmd",
		"cwd", "workdir", "directory", "mode", "resource", "resource_uri",
		"operation", "skill", "server", "serverName", "tool", "tool_name", "toolName",
		"document_id", "documentId", "domain",
	}
)

func museArgsMap(v any) (map[string]any, string) {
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

func museScalarString(v any) string {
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
			if s := museScalarString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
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
	default:
		return ""
	}
}

func museFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := museScalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func museCommandValue(v any) string {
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

func musePatchHeaderPath(text string) string {
	if text == "" {
		return ""
	}
	if m := patchFileRe.FindStringSubmatch(text); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func musePatchPath(args map[string]any) string {
	if args == nil {
		return ""
	}
	if p := museFirstScalar(args, musePathKeys...); p != "" {
		return p
	}
	for _, key := range []string{"patch", "patchText", "patch_text", "patchContent", "patch_content", "input", "diff"} {
		text, ok := args[key].(string)
		if !ok {
			continue
		}
		if p := musePatchHeaderPath(text); p != "" {
			return p
		}
	}
	return ""
}

func museIsPatchTool(lower string) bool {
	return lower == "apply_patch" || lower == "applypatch" || lower == "patch" ||
		strings.Contains(lower, "apply_patch") || strings.Contains(lower, "applypatch")
}

func museIsCommandTool(lower string) bool {
	return lower == "bash" || lower == "bash_input" || lower == "user_shell" ||
		lower == "shell" || lower == "terminal" || lower == "run_command" ||
		lower == "run_terminal_cmd" || lower == "exec" || lower == "execute" ||
		strings.Contains(lower, "bash") || strings.Contains(lower, "shell") ||
		strings.Contains(lower, "terminal") || strings.Contains(lower, "command")
}

func museIsMCPTool(lower string) bool {
	return strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") ||
		strings.HasPrefix(lower, "mcp:") || lower == "mcp" || strings.Contains(lower, "mcp_tool")
}

func museRawScalarAllowed(lower string) bool {
	return museIsCommandTool(lower) || museIsPatchTool(lower) || museIsMCPTool(lower) ||
		strings.Contains(lower, "read") || lower == "view" || lower == "cat" ||
		strings.Contains(lower, "search") || strings.Contains(lower, "grep") ||
		strings.Contains(lower, "glob") || strings.Contains(lower, "list") ||
		strings.Contains(lower, "fetch") || strings.Contains(lower, "web") ||
		strings.Contains(lower, "url") || strings.Contains(lower, "browse") ||
		lower == "find" || lower == "ls"
}

func museToolInput(v any, toolName string) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	args, rawString := museArgsMap(v)
	if museIsPatchTool(lower) {
		if args != nil {
			return musePatchPath(args)
		}
		return musePatchHeaderPath(rawString)
	}
	if args == nil {
		if rawString == "" {
			return ""
		}
		if museRawScalarAllowed(lower) {
			return rawString
		}
		return ""
	}
	if museIsMCPTool(lower) {
		return museMCPInput(args)
	}
	if museIsCommandTool(lower) {
		for _, key := range museCommandKeys {
			if val, ok := args[key]; ok {
				if s := museCommandValue(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	get := func(keys ...string) string { return museFirstScalar(args, keys...) }
	switch {
	case strings.Contains(lower, "web") || strings.Contains(lower, "fetch") || strings.Contains(lower, "url") || strings.Contains(lower, "browse"):
		if strings.Contains(lower, "search") || lower == "x_search" {
			if s := get("query", "queries", "q", "searchquery", "searchQuery", "search_term", "searchTerm", "url", "uri"); s != "" {
				return s
			}
		}
		if s := get("url", "Url", "uri", "URI", "query", "queries", "q", "search_term", "searchTerm"); s != "" {
			return s
		}
		return ""
	case strings.Contains(lower, "read") || lower == "view_file" || lower == "view" || lower == "cat":
		if s := get(musePathKeys...); s != "" {
			return s
		}
		return get("uri", "url", "document_id", "documentId", "symbol", "query", "name")
	case strings.Contains(lower, "write") || strings.Contains(lower, "create_file") || strings.Contains(lower, "add_memory"):
		return get(musePathKeys...)
	case strings.Contains(lower, "edit") || strings.Contains(lower, "replace") || strings.Contains(lower, "patch"):
		if p := musePatchPath(args); p != "" {
			return p
		}
		return get(musePathKeys...)
	case strings.Contains(lower, "grep") || strings.Contains(lower, "search") || strings.Contains(lower, "find") ||
		strings.Contains(lower, "list") || strings.Contains(lower, "glob") || lower == "ls":
		if strings.Contains(lower, "list") || strings.Contains(lower, "glob") || lower == "ls" || strings.Contains(lower, "find") {
			if s := get("pattern", "patterns", "glob", "glob_pattern", "globPattern", "path", "directory", "dir"); s != "" {
				return s
			}
		}
		if s := get("pattern", "patterns", "query", "queries", "regex", "regexpattern", "regexPattern",
			"searchquery", "searchQuery", "search_term", "searchTerm", "include", "glob", "path", "directory"); s != "" {
			return s
		}
		return ""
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
	case strings.Contains(lower, "task") || strings.Contains(lower, "agent") || strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate"):
		return get("description", "name", "title", "agent_type", "agentType", "subagent_type", "subagentType", "task_id", "taskId")
	}
	if s := get(museSafeInputKeys...); s != "" {
		return s
	}
	return ""
}

func museMCPInput(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, key := range museMCPSafeKeys {
		if s := museScalarString(m[key]); s != "" {
			return s
		}
	}
	for _, container := range []string{"arguments", "args", "params", "input", "parameters"} {
		if nested, _ := museArgsMap(m[container]); nested != nil {
			for _, key := range museMCPSafeKeys {
				if s := museScalarString(nested[key]); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func classifyToolName(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(l, "mcp__") || l == "mcp" {
		return name
	}
	switch {
	case l == "bash" || l == "bash_input" || l == "user_shell" || l == "shell" ||
		l == "terminal" || l == "run_command" || l == "run_terminal_cmd" ||
		strings.HasPrefix(l, "bash") || strings.Contains(l, "terminal") || strings.Contains(l, "shell"):
		return "Bash"
	case l == "web_search" || l == "search_web" || l == "web_fetch" || l == "fetch_url" ||
		l == "read_url_content" || l == "browse" || l == "browse_page" || l == "x_search":
		return "FetchURL"
	case l == "read_file" || l == "read_memory" || l == "read_skill" ||
		l == "subagent_read_result" || l == "view_file":
		return "Read"
	case l == "write_file" || l == "add_memory" || l == "create_file":
		return "Write"
	case l == "edit_file" || l == "edit_memory" || l == "replace_file_content" || l == "apply_patch":
		return "Edit"
	case l == "search" || l == "grep" || l == "search_files" || l == "grep_search":
		return "Grep"
	case l == "list_peer_sessions" || l == "work_list" || l == "cron_list" || strings.Contains(l, "glob"):
		return "Glob"
	case strings.Contains(l, "grep"):
		return "Grep"
	case strings.Contains(l, "search"):
		return "Grep"
	case strings.Contains(l, "read"):
		return "Read"
	case strings.Contains(l, "write"):
		return "Write"
	case strings.Contains(l, "edit") || strings.Contains(l, "replace") || strings.Contains(l, "patch"):
		return "Edit"
	default:
		return name
	}
}

func firstValue(m map[string]any, keys ...string) any {
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			return v
		}
	}
	return nil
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

func promptEligibleMuse(maps ...map[string]any) bool {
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

func (p *sessionParser) scanPromptText(text string) {
	if !p.scanPrompts {
		return
	}
	cleaned := strings.TrimSpace(stripReminderBlocks(text))
	if cleaned == "" || strings.HasPrefix(cleaned, "<") || isSystemText(cleaned) || looksLikeRawJSON(cleaned) {
		return
	}
	p.prompts.ScanText(cleaned)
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

func looksLikeRawJSON(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(trimmed))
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
