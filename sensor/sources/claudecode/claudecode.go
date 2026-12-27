// Package claudecode reads Claude Code per-project session JSONL and
// subagent transcripts.
//
// Layout:
//   - ${CLAUDE_CONFIG_DIR:-~/.claude}/projects/<project>/<session>.jsonl
//     (also .jsonl.zst/.jsonl.zstd). Orphaned/superseded transcripts
//     (<session>.orphaned-* / *.superseded-*) are skipped.
//   - <project>/<session>/subagents/**/agent-<agentId>.jsonl (including
//     workflows/<workflow>/ nesting) for subagent child sessions. Sibling
//     tool-results/, mcp-tasks/, metadata/journal files are not transcripts.
//
// Format notes that matter for correctness:
//   - Claude Code re-emits the same assistant API call as multiple JSONL
//     lines (streaming chunks; fresh uuid, SAME requestId, identical
//     usage). Turns are keyed by requestId (falling back to uuid) so
//     re-emissions collapse — summing them inflates tokens ~2.5x.
//   - Tool-call content grows across chunks: unique native call IDs are
//     unioned and ID-less calls use fullest-chunk replacement, never a sum
//     of sums.
//   - Bedrock-routed responses carry msg_bdrk_* message ids.
//   - Prompt-secret scanning is limited to visible human user text in root
//     sessions (string or text blocks). Tool-result carriers, harness
//     envelopes, compaction summaries, task notifications, sidechain lines,
//     subagent prompts, images, assistant content, tool arguments, and tool
//     outputs are never prompt-scanned or emitted.
//   - Tool calls become classified actions with native call IDs and safe
//     scalar inputs only. Tool results pair by tool_use_id with structured
//     exit/duration metadata or in-memory exit-code text fallback; output
//     text is never emitted.
package claudecode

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

const slug = "claude-code"

const (
	maxTranscriptFiles = 5000
	maxSessions        = 500
	maxSubagentDepth   = 6
	maxTranscriptLines = 50000
	maxTurns           = 2000
	maxActions         = 5000
	maxCallsPerMessage = 100
	maxDurationMS      = 31_536_000_000
	maxExitCodeText    = 256 * 1024
	maxExitCodeMatches = 64
)

var claudeExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range paths.ResolveAll("claude-code.projects") {
		info, err := os.Lstat(root)
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

type transcriptFile struct {
	path        string
	mtimeMS     int64
	child       bool
	parentExtID string
	agentID     string
}

type claudeUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

type rawCall struct {
	id     string
	name   string
	args   map[string]any
	lineNo int
}

type claudeTurnEntry struct {
	key          string
	ts           string
	tsMS         int64
	hasTS        bool
	model        string
	provider     string
	usage        claudeUsage
	usagePresent bool
	idOrder      []string
	idCalls      map[string]rawCall
	anonCalls    []rawCall
}

type claudeResultSpec struct {
	callID           string
	lineNo           int
	ts               string
	tsMS             int64
	hasTS            bool
	isError          bool
	content          string // in-memory exit-code fallback only; never emitted
	explicitExit     *int
	explicitDuration *int64
	interrupted      bool
	timedOut         bool
	background       bool
	status           string
}

type claudeCallMeta struct {
	tool       string
	kind       string
	class      string
	input      string
	signals    []string
	callID     string
	rawKey     string
	ts         string
	tsMS       int64
	hasTS      bool
	background bool
	turnID     string
	order      int
}

type pendingAction struct {
	order int
	rank  int
	event contract.ActionEvent
}

type claudeParser struct {
	sourcePath     string
	fallbackTS     string
	promptEligible bool
	child          bool
	subAgentID     string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner

	entries       map[string]*claudeTurnEntry
	order         []string
	results       []claudeResultSpec
	lineCount     int
	limitDiag     bool
	minMS         int64
	maxMS         int64
	lineSessionID string
	gitBranch     string
	modelUsed     string
	sawContent    bool
}

type parseOpts struct {
	fallbackTS     string
	promptEligible bool
	child          bool
	subAgentID     string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner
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
	filesSeen := 0
	seenPaths := map[string]bool{}

	appendSession := func(sess *contract.Session) bool {
		if sess == nil {
			return true
		}
		if beforeSince(sess, opts.SinceMillis) {
			return true
		}
		if len(out) >= maxSessions {
			reportLimit("additional Claude Code sessions skipped")
			return false
		}
		out = append(out, *sess)
		return true
	}

	for _, root := range paths.ResolveAll("claude-code.projects") {
		info, err := os.Lstat(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude Code projects root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-claude-artifact", 1, "symlinked or non-regular Claude Code projects root refused")
			continue
		}
		projects, err := os.ReadDir(root)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude Code projects directory could not be read")
			continue
		}
		sort.Slice(projects, func(i, j int) bool { return projects[i].Name() < projects[j].Name() })
		for _, proj := range projects {
			if strings.HasPrefix(proj.Name(), ".") {
				continue
			}
			projPath := filepath.Join(root, proj.Name())
			projInfo, err := os.Lstat(projPath)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude Code project entry could not be inspected")
				continue
			}
			if projInfo.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-claude-artifact", 1, "symlinked Claude Code project entry refused")
				continue
			}
			if !projInfo.IsDir() {
				continue
			}
			entries, err := os.ReadDir(projPath)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude Code project directory could not be read")
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

			var mainFiles []transcriptFile
			var subFiles []transcriptFile
			for _, entry := range entries {
				name := entry.Name()
				if strings.HasPrefix(name, ".") {
					continue
				}
				path := filepath.Join(projPath, name)
				fileInfo, err := os.Lstat(path)
				if err != nil {
					diag.AddCount("unreadable-file", 1, "Claude Code transcript entry could not be inspected")
					continue
				}
				if fileInfo.Mode()&os.ModeSymlink != 0 {
					diag.AddCount("unsafe-claude-artifact", 1, "symlinked Claude Code transcript artifact refused")
					continue
				}
				if fileInfo.IsDir() {
					subDir := filepath.Join(path, "subagents")
					subInfo, err := os.Lstat(subDir)
					if err != nil {
						if os.IsNotExist(err) {
							continue
						}
						diag.AddCount("unreadable-file", 1, "Claude Code subagents directory could not be inspected")
						continue
					}
					if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
						diag.AddCount("unsafe-claude-artifact", 1, "symlinked or non-regular Claude Code subagents directory refused")
						continue
					}
					subFiles = append(subFiles, discoverSubagentFiles(subDir, name, diag, &filesSeen, reportLimit)...)
					continue
				}
				if !fileInfo.Mode().IsRegular() {
					if isClaudeTranscriptName(name) {
						diag.AddCount("unsafe-claude-artifact", 1, "symlinked or non-regular Claude Code transcript refused")
					}
					continue
				}
				if !isClaudeTranscriptName(name) || isSkippedTranscriptName(name) {
					continue
				}
				mtimeMS := fileInfo.ModTime().UnixMilli()
				if mtimeMS < opts.SinceMillis {
					continue
				}
				if filesSeen >= maxTranscriptFiles {
					reportLimit("additional Claude Code transcript files skipped")
					return out, nil
				}
				filesSeen++
				mainFiles = append(mainFiles, transcriptFile{path: path, mtimeMS: mtimeMS})
			}

			sort.Slice(mainFiles, func(i, j int) bool { return mainFiles[i].path < mainFiles[j].path })
			sort.Slice(subFiles, func(i, j int) bool {
				if subFiles[i].parentExtID != subFiles[j].parentExtID {
					return subFiles[i].parentExtID < subFiles[j].parentExtID
				}
				if subFiles[i].path != subFiles[j].path {
					return subFiles[i].path < subFiles[j].path
				}
				return subFiles[i].agentID < subFiles[j].agentID
			})

			for _, tf := range append(mainFiles, subFiles...) {
				if seenPaths[tf.path] {
					continue
				}
				if tf.mtimeMS < opts.SinceMillis {
					continue
				}
				seenPaths[tf.path] = true
				fallbackTS := msToTS(tf.mtimeMS)
				if tf.mtimeMS <= 0 {
					fallbackTS = time.Now().UTC().Format(time.RFC3339)
				}
				prompts := sources.NewPromptScanner()
				p := parseClaudeFile(tf.path, parseOpts{
					fallbackTS:     fallbackTS,
					promptEligible: !tf.child,
					child:          tf.child,
					subAgentID:     tf.agentID,
					diag:           diag,
					prompts:        prompts,
				})
				if p == nil || !p.sawContent {
					continue
				}
				if !tf.child {
					externalID := strings.TrimSpace(p.lineSessionID)
					if externalID == "" {
						externalID = transcriptBaseName(tf.path)
					}
					if externalID == "" {
						continue
					}
					if !appendSession(buildClaudeSession(p, externalID, "", "", opts.Attribution)) {
						return out, nil
					}
					continue
				}
				if strings.TrimSpace(tf.parentExtID) == "" || strings.TrimSpace(tf.agentID) == "" {
					continue
				}
				externalID := tf.parentExtID + ":" + tf.agentID
				if !appendSession(buildClaudeSession(p, externalID, tf.parentExtID, tf.agentID, opts.Attribution)) {
					return out, nil
				}
			}
			if filesSeen >= maxTranscriptFiles {
				reportLimit("additional Claude Code transcript files skipped")
				return out, nil
			}
		}
	}
	return out, nil
}

func discoverSubagentFiles(dir, parentExtID string, diag *sources.Diagnostics, filesSeen *int, reportLimit func(string)) []transcriptFile {
	var out []transcriptFile
	var walk func(string, int)
	walk = func(current string, depth int) {
		if depth > maxSubagentDepth {
			reportLimit("additional Claude Code subagent directories skipped")
			return
		}
		entries, err := os.ReadDir(current)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude Code subagents directory could not be read")
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || skipSubagentDirName(name) {
				continue
			}
			full := filepath.Join(current, name)
			info, err := os.Lstat(full)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude Code subagent artifact could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-claude-artifact", 1, "symlinked Claude Code subagent artifact refused")
				continue
			}
			if info.IsDir() {
				walk(full, depth+1)
				continue
			}
			if !info.Mode().IsRegular() {
				if isClaudeTranscriptName(name) {
					diag.AddCount("unsafe-claude-artifact", 1, "symlinked or non-regular Claude Code subagent transcript refused")
				}
				continue
			}
			if !isAgentTranscriptName(name) {
				continue
			}
			agentID := agentIDFromName(name)
			if agentID == "" {
				continue
			}
			if *filesSeen >= maxTranscriptFiles {
				reportLimit("additional Claude Code transcript files skipped")
				return
			}
			*filesSeen = *filesSeen + 1
			out = append(out, transcriptFile{
				path:        full,
				mtimeMS:     info.ModTime().UnixMilli(),
				child:       true,
				parentExtID: parentExtID,
				agentID:     agentID,
			})
		}
	}
	walk(dir, 0)
	return out
}

func skipSubagentDirName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "tool-results", "mcp-tasks":
		return true
	}
	return false
}

func isClaudeTranscriptName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.zst") ||
		strings.HasSuffix(lower, ".jsonl.zstd")
}

func isAgentTranscriptName(name string) bool {
	if !isClaudeTranscriptName(name) {
		return false
	}
	base := transcriptBaseName(name)
	return strings.HasPrefix(strings.ToLower(base), "agent-") && len(base) > len("agent-")
}

func isSkippedTranscriptName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, ".orphaned-") || strings.Contains(lower, ".superseded-")
}

func transcriptBaseName(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".jsonl.zstd", ".jsonl.zst", ".jsonl"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

func agentIDFromName(name string) string {
	base := transcriptBaseName(filepath.Base(name))
	if len(base) <= len("agent-") || !strings.HasPrefix(strings.ToLower(base), "agent-") {
		return ""
	}
	return strings.TrimSpace(base[len("agent-"):])
}

func parseClaudeFile(path string, opts parseOpts) *claudeParser {
	prompts := opts.prompts
	if prompts == nil {
		prompts = sources.NewPromptScanner()
	}
	p := &claudeParser{
		sourcePath:     path,
		fallbackTS:     opts.fallbackTS,
		promptEligible: opts.promptEligible,
		child:          opts.child,
		subAgentID:     opts.subAgentID,
		diag:           opts.diag,
		prompts:        prompts,
		entries:        map[string]*claudeTurnEntry{},
	}
	_ = sources.EachLineWithDiagnostics(path, opts.diag, func(m map[string]any) bool {
		return p.processLine(m)
	})
	return p
}

// parseFile preserves the single-file helper used by parser tests and
// benchmarks.
func parseFile(fp string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	fallbackMS := sources.FileMTimeMS(fp)
	if fallbackMS <= 0 {
		fallbackMS = time.Now().UnixMilli()
	}
	p := parseClaudeFile(fp, parseOpts{
		fallbackTS:     msToTS(fallbackMS),
		promptEligible: true,
		diag:           diag,
		prompts:        sources.NewPromptScanner(),
	})
	if p == nil || !p.sawContent {
		return nil
	}
	extID := strings.TrimSpace(p.lineSessionID)
	if extID == "" {
		extID = transcriptBaseName(fp)
	}
	if extID == "" {
		return nil
	}
	return buildClaudeSession(p, extID, "", "", attr)
}

func (p *claudeParser) reportLimit(msg string) {
	if p.limitDiag {
		return
	}
	p.limitDiag = true
	p.diag.AddCount("parse-limit-reached", 1, msg)
}

func (p *claudeParser) processLine(m map[string]any) bool {
	p.lineCount++
	if p.lineCount > maxTranscriptLines {
		p.reportLimit("additional Claude Code JSONL lines skipped")
		return false
	}
	if boolField(m, "is_replay") || boolField(m, "is_synthetic") || boolField(m, "isSynthetic") {
		return true
	}
	if p.lineSessionID == "" {
		p.lineSessionID = strings.TrimSpace(sources.Str(m, "sessionId"))
	}
	if p.gitBranch == "" {
		p.gitBranch = strings.TrimSpace(sources.Str(m, "gitBranch"))
	}
	if !p.child && boolField(m, "isSidechain") {
		return true
	}
	lineType := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	if lineType != "user" && lineType != "assistant" {
		return true
	}
	msg := sources.Sub(m, "message")
	if msg == nil {
		if _, ok := m["content"]; ok {
			msg = m
		} else {
			return true
		}
	}
	ts, tsMS, hasTS := parseLineTimestamp(m)
	displayTS := ts
	if displayTS == "" {
		displayTS = p.fallbackTS
	}
	if hasTS {
		if p.minMS == 0 || tsMS < p.minMS {
			p.minMS = tsMS
		}
		if tsMS > p.maxMS {
			p.maxMS = tsMS
		}
	}
	p.sawContent = true
	switch lineType {
	case "user":
		p.processUserLine(m, msg, displayTS, tsMS, hasTS)
	case "assistant":
		p.processAssistantLine(m, msg, displayTS, tsMS, hasTS)
	}
	return true
}

func (p *claudeParser) processAssistantLine(line, msg map[string]any, ts string, tsMS int64, hasTS bool) {
	key := firstNonEmpty(
		strings.TrimSpace(sources.Str(line, "requestId")),
		strings.TrimSpace(sources.Str(line, "request_id")),
		strings.TrimSpace(sources.Str(line, "uuid")),
		strings.TrimSpace(sources.Str(msg, "id")),
	)
	if key == "" {
		key = "claude-code:line:" + strconv.Itoa(p.lineCount)
	}
	entry := p.entries[key]
	if entry == nil {
		entry = &claudeTurnEntry{
			key:     key,
			ts:      ts,
			idCalls: map[string]rawCall{},
		}
		p.entries[key] = entry
		p.order = append(p.order, key)
	}
	if ts != "" {
		if hasTS || entry.ts == "" {
			entry.ts = ts
		}
	}
	if hasTS {
		entry.ts = ts
		entry.tsMS = tsMS
		entry.hasTS = true
	}
	if model := strings.TrimSpace(sources.Str(msg, "model")); model != "" {
		entry.model = model
		p.modelUsed = model
	}
	if msgID := strings.TrimSpace(sources.Str(msg, "id")); strings.HasPrefix(msgID, "msg_bdrk_") {
		entry.provider = "anthropic-bedrock"
	}
	if entry.provider == "" {
		entry.provider = "anthropic"
	}
	if usageMap := sources.Sub(msg, "usage"); usageMap != nil {
		if usage, present := parseClaudeUsage(usageMap); present {
			entry.usage = usage
			entry.usagePresent = true
		}
	}
	calls := extractClaudeCalls(msg["content"], p.lineCount)
	if len(calls) > 0 {
		prevAnon := len(entry.anonCalls)
		hasID := false
		var anon []rawCall
		for _, call := range calls {
			if call.id != "" {
				hasID = true
				callKey := strings.ToLower(call.id)
				if _, ok := entry.idCalls[callKey]; !ok {
					entry.idOrder = append(entry.idOrder, callKey)
				}
				entry.idCalls[callKey] = call
				continue
			}
			anon = append(anon, call)
		}
		// ID-less calls cannot be unioned safely across streaming chunks;
		// keep the fullest chunk, with equal-size later chunks winning.
		if len(anon) > 0 {
			if len(anon) >= prevAnon {
				entry.anonCalls = anon
			}
		} else if hasID && prevAnon > 0 && len(calls) >= prevAnon {
			// A later identified snapshot supersedes earlier anonymous chunks.
			entry.anonCalls = nil
		}
	}
}

func (p *claudeParser) processUserLine(line, msg map[string]any, ts string, tsMS int64, hasTS bool) {
	content := msg["content"]
	if content == nil {
		return
	}
	promptOK := p.linePromptAllowed(line, content)
	var toolBlocks []map[string]any

	scanText := func(text string) {
		if !promptOK || strings.TrimSpace(text) == "" {
			return
		}
		scanClaudeUserText(text, p.prompts)
	}

	switch c := content.(type) {
	case string:
		scanText(c)
	case []any:
		for _, raw := range c {
			switch item := raw.(type) {
			case string:
				scanText(item)
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				switch typ {
				case "tool_result":
					toolBlocks = append(toolBlocks, item)
				case "text", "":
					if text, ok := item["text"].(string); ok {
						scanText(text)
					}
				}
			}
		}
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(c, "type")))
		switch typ {
		case "tool_result":
			toolBlocks = append(toolBlocks, c)
		case "text", "":
			if text, ok := c["text"].(string); ok {
				scanText(text)
			}
		}
	}

	for i, block := range toolBlocks {
		env := toolUseResultForIndex(line["toolUseResult"], i, len(toolBlocks))
		p.processToolResult(block, env, ts, tsMS, hasTS, p.lineCount)
	}
}

func (p *claudeParser) linePromptAllowed(line map[string]any, content any) bool {
	if !p.promptEligible || p.child || p.prompts == nil {
		return false
	}
	if boolField(line, "isSidechain") || boolField(line, "isMeta") ||
		boolField(line, "isCompactSummary") || boolField(line, "isVisibleInTranscriptOnly") {
		return false
	}
	if strings.TrimSpace(sources.Str(line, "sourceToolUseID")) != "" ||
		strings.TrimSpace(sources.Str(line, "sourceToolAssistantUUID")) != "" {
		return false
	}
	if v, ok := line["toolUseResult"]; ok && v != nil {
		return false
	}
	if promptSource := strings.ToLower(strings.TrimSpace(sources.Str(line, "promptSource"))); promptSource != "" {
		if promptSource != "typed" && promptSource != "queued" {
			return false
		}
	}
	if origin, ok := line["origin"]; ok && origin != nil {
		om, ok := origin.(map[string]any)
		if !ok {
			return false
		}
		if strings.ToLower(strings.TrimSpace(sources.Str(om, "kind"))) != "human" {
			return false
		}
	}
	if contentHasToolResult(content) {
		return false
	}
	return true
}

func contentHasToolResult(content any) bool {
	switch c := content.(type) {
	case []any:
		for _, raw := range c {
			if block, ok := raw.(map[string]any); ok {
				if strings.EqualFold(strings.TrimSpace(sources.Str(block, "type")), "tool_result") {
					return true
				}
			}
		}
	case map[string]any:
		return strings.EqualFold(strings.TrimSpace(sources.Str(c, "type")), "tool_result")
	}
	return false
}

func (p *claudeParser) processToolResult(block map[string]any, envelope any, ts string, tsMS int64, hasTS bool, lineNo int) {
	callID := firstNonEmpty(
		strings.TrimSpace(sources.Str(block, "tool_use_id")),
		strings.TrimSpace(sources.Str(block, "toolUseId")),
	)
	if callID == "" {
		return
	}
	spec := claudeResultSpec{
		callID:  callID,
		lineNo:  lineNo,
		ts:      ts,
		tsMS:    tsMS,
		hasTS:   hasTS,
		isError: boolField(block, "is_error") || boolField(block, "isError"),
		content: flattenClaudeText(block["content"]),
	}
	if envMap, ok := envelope.(map[string]any); ok {
		if code, ok := intField(envMap, "exit_code", "exitCode", "code", "returnCode", "return_code"); ok &&
			code >= math.MinInt32 && code <= math.MaxInt32 {
			v := int(code)
			spec.explicitExit = &v
		}
		if duration, ok := intField(envMap, "durationMs", "totalDurationMs", "duration_ms", "total_duration_ms"); ok &&
			duration > 0 && duration <= maxDurationMS {
			v := duration
			spec.explicitDuration = &v
		}
		if interrupted, ok := envMap["interrupted"].(bool); ok {
			spec.interrupted = interrupted
		}
		if interrupted, ok := envMap["isInterrupted"].(bool); ok && interrupted {
			spec.interrupted = true
		}
		if timedOut, ok := envMap["timedOut"].(bool); ok && timedOut {
			spec.timedOut = true
		}
		if timedOut, ok := envMap["timed_out"].(bool); ok && timedOut {
			spec.timedOut = true
		}
		if background, ok := envMap["background"].(bool); ok && background {
			spec.background = true
		}
		if backgroundID := strings.TrimSpace(sources.Str(envMap, "backgroundTaskId")); backgroundID != "" {
			spec.background = true
		}
		if status, ok := envMap["status"].(string); ok {
			spec.status = strings.ToLower(strings.TrimSpace(status))
		}
		if boolField(envMap, "is_error") || boolField(envMap, "isError") {
			spec.isError = true
		}
		for _, key := range []string{"error", "errorMessage", "error_message"} {
			if s, ok := envMap[key].(string); ok && strings.TrimSpace(s) != "" {
				spec.isError = true
			}
		}
		for _, key := range []string{"stdout", "stderr", "error", "errorMessage", "error_message", "output", "message", "content"} {
			if v, ok := envMap[key]; ok && v != nil {
				if s := flattenClaudeText(v); strings.TrimSpace(s) != "" {
					spec.content += "\n" + s
				}
			}
		}
	} else if envStr, ok := envelope.(string); ok && strings.TrimSpace(envStr) != "" {
		spec.content += "\n" + envStr
	}
	if len(spec.content) > maxExitCodeText {
		spec.content = spec.content[:maxExitCodeText]
	}
	p.results = append(p.results, spec)
}

func extractClaudeCalls(content any, lineNo int) []rawCall {
	arr, ok := content.([]any)
	if !ok {
		return nil
	}
	var out []rawCall
	for _, raw := range arr {
		block, ok := raw.(map[string]any)
		if !ok || !strings.EqualFold(strings.TrimSpace(sources.Str(block, "type")), "tool_use") {
			continue
		}
		name := strings.TrimSpace(sources.Str(block, "name"))
		if name == "" {
			continue
		}
		id := strings.TrimSpace(sources.Str(block, "id"))
		var args map[string]any
		if input, exists := block["input"]; exists && input != nil {
			switch v := input.(type) {
			case map[string]any:
				args = v
			case string:
				args = parseArgs(v)
			}
		}
		out = append(out, rawCall{id: id, name: name, args: args, lineNo: lineNo})
		if len(out) >= maxCallsPerMessage {
			break
		}
	}
	return out
}

func buildClaudeSession(p *claudeParser, externalID, parentExtID, agentID string, attr contract.Attribution) *contract.Session {
	externalID = strings.TrimSpace(externalID)
	if externalID == "" {
		return nil
	}
	sessionID := sources.SessionID(slug, externalID)
	fallbackMS := parseTSMS(p.fallbackTS)
	if fallbackMS <= 0 {
		fallbackMS = time.Now().UnixMilli()
	}
	startMS, endMS := p.minMS, p.maxMS
	if startMS <= 0 {
		startMS = endMS
	}
	if startMS <= 0 {
		startMS = fallbackMS
	}
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedTS, endedTS := msToTS(startMS), msToTS(endMS)
	sourceRef := &contract.SourceRef{SourcePath: redact.Cap(p.sourcePath, 1024)}

	callByKey := map[string]int{}
	var callSpecs []claudeCallMeta
	var pending []pendingAction
	turns := []contract.Turn{}
	nextSynthetic := 0

	for _, key := range p.order {
		entry := p.entries[key]
		if entry == nil {
			continue
		}
		if strings.TrimSpace(entry.ts) == "" {
			entry.ts = p.fallbackTS
		}
		turnID := redact.Cap(entry.key, 200)

		var calls []rawCall
		for _, idKey := range entry.idOrder {
			if call, ok := entry.idCalls[idKey]; ok {
				calls = append(calls, call)
			}
		}
		calls = append(calls, entry.anonCalls...)

		for _, call := range calls {
			if strings.TrimSpace(call.name) == "" {
				continue
			}
			rawCallID := strings.TrimSpace(call.id)
			callKey := strings.ToLower(rawCallID)
			if rawCallID == "" {
				for {
					rawCallID = "claude-code:call:" + strconv.Itoa(nextSynthetic)
					nextSynthetic++
					callKey = strings.ToLower(rawCallID)
					if _, exists := callByKey[callKey]; !exists {
						break
					}
				}
			}
			normalizedName := normalizeClaudeToolName(call.name)
			rawInput := claudeToolInput(call.name, call.args)
			kind, class, redactedInput, signals := sources.Classify(normalizedName, rawInput)
			toolName := redact.Cap(redact.Text(call.name), 200)
			callID := redact.Cap(redact.Text(rawCallID), 200)
			background := isBackgroundCall(call.name, call.args)

			if existingIdx, ok := callByKey[callKey]; ok {
				meta := &callSpecs[existingIdx]
				meta.tool = toolName
				meta.kind = kind
				meta.class = class
				meta.input = redactedInput
				meta.signals = signals
				meta.background = meta.background || background
				if existingIdx < len(pending) && pending[existingIdx].rank == 0 {
					a := &pending[existingIdx].event
					a.ToolName = toolName
					a.Kind = kind
					a.ToolClass = class
					a.Input = redactedInput
					a.RiskSignals = signals
					a.EventType = contract.DefaultEventType(kind)
					a.TargetHost = ""
					a.TargetPath = ""
					if kind == "fetch" {
						a.TargetHost = sources.TargetHost(redactedInput)
					}
					if kind == "read" || kind == "edit" || kind == "write" {
						a.TargetPath = sources.TargetPath(redactedInput)
					}
				}
				if entry.hasTS && entry.ts != "" {
					meta.ts = entry.ts
					meta.tsMS = entry.tsMS
					meta.hasTS = entry.hasTS
				}
				continue
			}

			meta := claudeCallMeta{
				tool: toolName, kind: kind, class: class, input: redactedInput, signals: signals,
				callID: callID, rawKey: callKey, ts: entry.ts, tsMS: entry.tsMS, hasTS: entry.hasTS,
				background: background, turnID: turnID, order: call.lineNo,
			}
			event := contract.ActionEvent{
				TurnID:      turnID,
				TS:          entry.ts,
				ToolName:    toolName,
				Kind:        kind,
				ToolClass:   class,
				Input:       redactedInput,
				RiskSignals: signals,
				EventType:   contract.DefaultEventType(kind),
				ToolCallID:  callID,
				SourceType:  "artifact",
				Confidence:  "high",
				SourceRef:   sourceRef,
			}
			if p.child && strings.TrimSpace(p.subAgentID) != "" {
				event.SubAgentID = redact.Cap(redact.Text(p.subAgentID), 200)
			}
			if kind == "fetch" {
				event.TargetHost = sources.TargetHost(redactedInput)
			}
			if kind == "read" || kind == "edit" || kind == "write" {
				event.TargetPath = sources.TargetPath(redactedInput)
			}
			metaOrder := call.lineNo
			if metaOrder <= 0 {
				metaOrder = p.lineCount
			}
			meta.order = metaOrder
			callByKey[callKey] = len(callSpecs)
			callSpecs = append(callSpecs, meta)
			pending = append(pending, pendingAction{order: metaOrder, rank: 0, event: event})
		}

		if entry.usagePresent {
			if len(turns) >= maxTurns {
				p.reportLimit("additional Claude Code usage turns skipped")
				continue
			}
			provider := entry.provider
			if provider == "" {
				provider = "anthropic"
			}
			turn := contract.Turn{
				TurnID:           turnID,
				TS:               entry.ts,
				ModelProvider:    redact.Cap(redact.Text(provider), 200),
				ModelSlug:        redact.Cap(redact.Text(entry.model), 200),
				InputTokens:      entry.usage.input,
				OutputTokens:     entry.usage.output,
				CacheReadTokens:  entry.usage.cacheRead,
				CacheWriteTokens: entry.usage.cacheWrite,
			}
			tc := len(calls)
			turn.ToolCallCount = &tc
			turns = append(turns, turn)
		}
	}

	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: providerForModel(p.modelUsed),
			ModelSlug:     redact.Cap(redact.Text(p.modelUsed), 200),
		}
		if len(callSpecs) > 0 {
			tc := len(callSpecs)
			rollup.ToolCallCount = &tc
		}
		turns = append(turns, rollup)
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
		p.reportLimit("additional Claude Code turns skipped")
	}

	resultSeen := map[string]bool{}
	for _, rs := range p.results {
		key := strings.ToLower(strings.TrimSpace(rs.callID))
		if key == "" || resultSeen[key] {
			continue
		}
		idx, ok := callByKey[key]
		if !ok {
			continue
		}
		resultSeen[key] = true
		meta := callSpecs[idx]
		eventType := "tool.result"
		if meta.kind == "bash" {
			eventType = "command.result"
		}
		event := contract.ActionEvent{
			TurnID:     meta.turnID,
			TS:         rs.ts,
			ToolName:   meta.tool,
			Kind:       meta.kind,
			ToolClass:  meta.class,
			EventType:  eventType,
			ToolCallID: meta.callID,
			SourceType: "artifact",
			Confidence: "high",
			SourceRef:  sourceRef,
		}
		if p.child && strings.TrimSpace(p.subAgentID) != "" {
			event.SubAgentID = redact.Cap(redact.Text(p.subAgentID), 200)
		}
		if exit := claudeResultExit(meta, rs); exit != nil {
			v := *exit
			event.ExitCode = &v
		}
		if rs.explicitDuration != nil {
			v := *rs.explicitDuration
			event.DurationMS = &v
		} else if meta.hasTS && rs.hasTS {
			if delta := rs.tsMS - meta.tsMS; delta > 0 && delta <= maxDurationMS {
				v := delta
				event.DurationMS = &v
			}
		}
		order := rs.lineNo
		if order <= 0 {
			order = meta.order
		}
		pending = append(pending, pendingAction{order: order, rank: 1, event: event})
	}

	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].order != pending[j].order {
			return pending[i].order < pending[j].order
		}
		return pending[i].rank < pending[j].rank
	})
	actions := []contract.ActionEvent{}
	for _, pa := range pending {
		if len(actions) >= maxActions {
			p.reportLimit("additional Claude Code actions skipped")
			break
		}
		a := pa.event
		a.SessionID = sessionID
		a.Seq = len(actions)
		a.EventID = sources.EventID(sessionID, slug, len(actions))
		actions = append(actions, a)
	}

	sess := &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(externalID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		GitBranch:         redact.Cap(redact.Text(p.gitBranch), 250),
		Turns:             turns,
		Actions:           actions,
	}
	if p.child && strings.TrimSpace(parentExtID) != "" {
		sess.ParentSessionID = sources.SessionID(slug, parentExtID)
		sess.SubAgentID = redact.Cap(redact.Text(agentID), 200)
	}
	if p.promptEligible && !p.child && p.prompts != nil {
		sess.PromptSecrets = p.prompts.Hits()
	}
	return sess
}

// ── result outcomes ─────────────────────────────────────────────────

func claudeResultExit(meta claudeCallMeta, spec claudeResultSpec) *int {
	statusError := spec.status == "error" || spec.status == "failed" || spec.status == "failure" ||
		spec.status == "denied" || spec.status == "rejected"
	if meta.kind == "bash" {
		if spec.explicitExit != nil {
			v := *spec.explicitExit
			return &v
		}
		if code, ok := claudeLastExitCode(spec.content); ok {
			v := code
			return &v
		}
		if meta.background || spec.background || spec.interrupted || spec.timedOut ||
			claudeNoExitStatus(spec.status) || claudeNoExitAcknowledgement(strings.ToLower(spec.content)) {
			return nil
		}
		if spec.isError || statusError {
			v := 1
			return &v
		}
		v := 0
		return &v
	}
	if spec.isError || statusError {
		v := 1
		return &v
	}
	return nil
}

func claudeNoExitStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "background", "backgrounded", "async", "pending",
		"timeout", "timed_out", "timedout", "cancelled", "canceled",
		"interrupted", "signal", "killed", "aborted":
		return true
	}
	return false
}

func claudeLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := claudeExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatches)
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

func claudeNoExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command running in background",
		"running in background",
		"moved to background",
		"timed out",
		"command timed out",
		"terminated by signal",
		"process terminated by signal",
		"command was interrupted",
		"interrupted",
		"canceled",
		"cancelled",
		"killed",
		"exit code: <undefined",
		"exit code is undefined",
		"exit status is undefined",
		"exit status: unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ── prompt gating ───────────────────────────────────────────────────

func stripTagBlocks(text, openTag, closeTag string) string {
	for {
		start := strings.Index(text, openTag)
		if start < 0 {
			return text
		}
		relEnd := strings.Index(text[start:], closeTag)
		if relEnd < 0 {
			return text[:start]
		}
		end := start + relEnd + len(closeTag)
		text = text[:start] + text[end:]
	}
}

func scanClaudeUserText(text string, prompts *sources.PromptScanner) {
	if prompts == nil || strings.TrimSpace(text) == "" {
		return
	}
	cleaned := stripTagBlocks(text, "<system-reminder>", "</system-reminder>")
	cleaned = stripTagBlocks(cleaned, "<local-command-stdout>", "</local-command-stdout>")
	cleaned = stripTagBlocks(cleaned, "<local-command-stderr>", "</local-command-stderr>")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return
	}
	lower := strings.ToLower(cleaned)
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<command-name>", "<command-message>",
		"<command-args>", "<local-command", "[request interrupted", "[task notification",
		"<task-notification", "[system notification - not user input]",
		"<environment_details>", "caveat: the messages below were generated",
	} {
		if strings.HasPrefix(lower, prefix) {
			return
		}
	}
	prompts.ScanText(cleaned)
}

// ── tool input extraction / classification ──────────────────────────

func normalizeClaudeToolName(name string) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mcp__") {
		return raw
	}
	if strings.HasPrefix(lower, "mcp_") {
		return "mcp__" + raw
	}
	switch lower {
	case "bash", "execute", "shell", "terminal", "killbash", "bashoutput":
		return "Bash"
	case "read", "read_file":
		return "Read"
	case "write", "write_file", "create":
		return "Write"
	case "edit", "multiedit", "notebookedit", "edit_file", "search_replace", "replace":
		return "Edit"
	case "grep", "search":
		return "Grep"
	case "glob", "ls", "list", "list_files":
		return "Glob"
	case "webfetch", "fetch":
		return "FetchURL"
	case "websearch", "web_search", "search_web":
		return "Search"
	case "task", "agent", "subagent", "spawn_agent":
		return "Subagent"
	default:
		return raw
	}
}

var claudeSafeInputKeys = []string{
	"command", "cmd", "file_path", "filePath", "notebook_path", "notebookPath", "path",
	"url", "uri", "query", "pattern", "regex", "glob", "description", "subagent_type",
	"subagentType", "question", "title", "name", "id", "shell_id", "bash_id", "task_id",
	"taskId", "skill", "mode", "cwd", "artifact_id", "server", "tool", "tool_name",
	"resource", "resource_uri", "directory",
}

var claudeMCPInputKeys = []string{
	"server", "tool", "tool_name", "resource", "resource_uri", "uri", "url", "path",
	"file_path", "filePath", "query", "pattern", "regex", "glob", "description", "name",
	"id", "title", "mode", "cwd", "command", "cmd", "shell_id", "bash_id", "task_id",
	"taskId", "artifact_id", "directory",
}

func claudeToolInput(rawName string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := claudeScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(rawName))
	switch lower {
	case "bash", "execute", "shell", "terminal":
		return get("command", "cmd")
	case "read", "read_file", "write", "write_file", "create":
		return get("file_path", "filePath", "path")
	case "edit", "multiedit", "notebookedit", "edit_file", "search_replace", "replace":
		return get("file_path", "filePath", "notebook_path", "notebookPath", "path")
	case "glob":
		return get("pattern", "glob", "path", "directory")
	case "grep", "search":
		return get("pattern", "regex", "query", "path")
	case "webfetch", "fetch":
		return get("url", "uri")
	case "websearch", "web_search", "search_web":
		return get("query")
	case "task", "agent", "subagent", "spawn_agent":
		// Never emit the subagent prompt.
		return get("description", "subagent_type", "subagentType", "name")
	case "askuserquestion":
		if questions, ok := args["questions"].([]any); ok {
			for _, raw := range questions {
				if q, ok := raw.(map[string]any); ok {
					if question, ok := q["question"].(string); ok && strings.TrimSpace(question) != "" {
						return question
					}
				}
			}
		}
		return get("question")
	case "skill":
		return get("skill", "name", "command")
	case "bashoutput", "killbash", "kill_shell", "taskoutput":
		return get("shell_id", "bash_id", "task_id", "taskId", "id")
	default:
		if strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp_") {
			for _, key := range claudeMCPInputKeys {
				if s := claudeScalarString(args[key]); s != "" {
					return s
				}
			}
			return ""
		}
		for _, key := range claudeSafeInputKeys {
			if s := claudeScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
}

func claudeScalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case float64:
		if math.IsNaN(s) || math.IsInf(s, 0) || s != math.Trunc(s) {
			return ""
		}
		return strconv.FormatInt(int64(s), 10)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case json.Number:
		return strings.TrimSpace(string(s))
	}
	return ""
}

func isBackgroundCall(name string, args map[string]any) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower != "bash" && !strings.Contains(lower, "bash") && lower != "execute" && lower != "shell" && lower != "terminal" {
		return false
	}
	if b, ok := args["run_in_background"].(bool); ok && b {
		return true
	}
	if b, ok := args["runInBackground"].(bool); ok && b {
		return true
	}
	return false
}

func parseArgs(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return a
	case string:
		raw := strings.TrimSpace(a)
		if raw == "" {
			return nil
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return m
			}
		}
	}
	return nil
}

// ── helpers ─────────────────────────────────────────────────────────

func parseClaudeUsage(m map[string]any) (claudeUsage, bool) {
	if m == nil {
		return claudeUsage{}, false
	}
	present := false
	var u claudeUsage
	read := func(keys ...string) int64 {
		for _, key := range keys {
			raw, ok := m[key]
			if !ok || raw == nil {
				continue
			}
			n, ok := numericValue(raw)
			if !ok {
				continue
			}
			present = true
			if n < 0 {
				return 0
			}
			return n
		}
		return 0
	}
	u.input = read("input_tokens", "inputTokens")
	u.output = read("output_tokens", "outputTokens")
	u.cacheRead = read("cache_read_input_tokens", "cacheReadInputTokens", "cache_read_tokens", "cacheReadTokens")
	u.cacheWrite = read("cache_creation_input_tokens", "cacheCreationInputTokens", "cache_write_tokens", "cacheWriteTokens")
	return u, present
}

func flattenClaudeText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, raw := range x {
			switch item := raw.(type) {
			case string:
				if strings.TrimSpace(item) != "" {
					parts = append(parts, item)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				if typ == "image" || (typ != "" && typ != "text") {
					continue
				}
				if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, s)
					continue
				}
				if content, ok := item["content"]; ok {
					if s := flattenClaudeText(content); strings.TrimSpace(s) != "" {
						parts = append(parts, s)
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(x, "type")))
		if typ == "image" || (typ != "" && typ != "text") {
			return ""
		}
		if s, ok := x["text"].(string); ok {
			return s
		}
		if content, ok := x["content"]; ok {
			return flattenClaudeText(content)
		}
	}
	return ""
}

func toolUseResultForIndex(v any, index, total int) any {
	switch t := v.(type) {
	case map[string]any:
		if total == 1 {
			return t
		}
		return nil
	case []any:
		if index >= 0 && index < len(t) {
			return t[index]
		}
	}
	return nil
}

func parseLineTimestamp(m map[string]any) (string, int64, bool) {
	raw, ok := m["timestamp"]
	if !ok || raw == nil {
		return "", 0, false
	}
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", 0, false
		}
		tm, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			tm, err = time.Parse(time.RFC3339, s)
		}
		if err == nil {
			return tm.UTC().Format(time.RFC3339), tm.UnixMilli(), true
		}
	case float64:
		if n, ok := numericValue(raw); ok && n > 0 {
			if n < 100_000_000_000 {
				n *= 1000
			}
			return msToTS(n), n, true
		}
	}
	return "", 0, false
}

func numericValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		i, err := strconv.ParseInt(s, 10, 64)
		return i, err == nil
	}
	return 0, false
}

func intField(m map[string]any, keys ...string) (int64, bool) {
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			if n, ok := numericValue(raw); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func boolField(m map[string]any, key string) bool {
	if b, ok := m[key].(bool); ok {
		return b
	}
	return false
}

func providerForModel(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return ""
	}
	if i := strings.Index(lower, "/"); i > 0 {
		prefix := lower[:i]
		switch prefix {
		case "anthropic", "openai", "google", "google-vertex", "bedrock", "anthropic-bedrock":
			return prefix
		}
		lower = lower[i+1:]
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"),
		strings.HasPrefix(lower, "o3"), strings.HasPrefix(lower, "o4"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
}

func msToTS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func parseTSMS(ts string) int64 {
	if ts == "" {
		return 0
	}
	if tm, err := time.Parse(time.RFC3339, ts); err == nil {
		return tm.UnixMilli()
	}
	if tm, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return tm.UnixMilli()
	}
	return 0
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	tm, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
