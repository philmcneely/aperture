// Package lettacode reads Letta Code local-backend conversation transcripts.
//
// Letta Code stores local-mode conversations under
// ${LETTA_LOCAL_BACKEND_DIR:-${LETTA_CONFIG_DIR:-$HOME/.letta}/lc-local-backend}/conversations/.
// Each conversation directory contains conversation.json (id, agent_id,
// created/updated bounds, model, subagent/agent-free markers, and metadata)
// and messages.jsonl in the current pi-session-entry-jsonl format (session
// header, message entries, compaction entries) or the legacy
// pi-ai-message-jsonl format (bare LocalMessage rows), with manifest.json
// describing the transcript schema/format. LETTA_CONFIG_DIR is honored only
// when absolute, matching the host's startup validation; local-backend and
// transcript roots otherwise follow the host's config directory resolution.
// Letta Cloud/API server-side conversations and the client-side
// memory-reflection transcripts/ cache are not decoded.
//
// Prompt-secret scanning is limited to genuine human user text in root
// conversations: text blocks on user messages from conversations without
// is_subagent/parent_agent_id/agent_free markers, excluding compaction
// summaries and runtime-injected <system-reminder>, <task-notification>,
// <system-alert>, and skill wrappers. Image/audio/video payloads, assistant
// text/reasoning, tool arguments' file contents, tool results/outputs,
// compaction summaries, subagent/agent-free prompts, and raw JSONL payloads
// are never prompt-scanned or emitted as prompt text.
//
// Assistant messages with token counters become usage turns preserving
// input/output plus cache read/write counters (Letta's pi-ai input counter is
// fresh; cache reads/writes are separate) and per-message tool-call counts.
// Assistant toolCall blocks become classified actions with native call IDs;
// toolResult messages pair by toolCallId with error exit 1, bash exit-code
// text parsing (or success 0 for foreground bash), and derived durations.
// Bash/exec_command/write_stdin shell aliases normalize to bash, web search to
// an egress fetch, and ApplyPatch inputs extract the first affected path.
// Sessions without usage emit a zero-token session_rollup; child subagent
// conversations carry SubAgentId (their parent_agent_id is an agent id, not a
// conversation id, so ParentSessionId is not guessed). Append-only transcript
// history is read as recorded; duplicate message snapshots use the latest
// snapshot. Symlinked/non-regular artifacts are refused and malformed
// manifests/rows/JSONL emit content-free diagnostics.
package lettacode

import (
	"bufio"
	"encoding/json"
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

const slug = "letta-code"

var exitCodeRe = regexp.MustCompile(`(?i)(?:(?:Command|Process) exited with code|Exit code|exited with code)\s*:?\s*(-?\d+)`)

const (
	maxSessions            = 2000
	maxMessagesPerSession  = 50_000
	maxTurns               = 2000
	maxActions             = 5000
	maxConversationBytes   = 2 * 1024 * 1024
	maxManifestBytes       = 1 * 1024 * 1024
	maxTranscriptLineBytes = 32 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	root := conversationsDir()
	return root != "" && realDir(root)
}

// configDir mirrors resolveGlobalConfigDir: absolute LETTA_CONFIG_DIR wins and
// is normalized; a relative override is rejected by the host and leaves no
// scan root here. Otherwise HOME (or the OS home fallback) + .letta.
func configDir() string {
	if override := strings.TrimSpace(os.Getenv("LETTA_CONFIG_DIR")); override != "" {
		if !filepath.IsAbs(override) {
			return ""
		}
		return filepath.Clean(override)
	}
	home := os.Getenv("HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".letta")
}

// localBackendDir mirrors getLocalBackendStorageDir: LETTA_LOCAL_BACKEND_DIR is
// used when non-empty, otherwise <config dir>/lc-local-backend.
func localBackendDir() string {
	if override := os.Getenv("LETTA_LOCAL_BACKEND_DIR"); override != "" {
		return filepath.Clean(override)
	}
	cfg := configDir()
	if cfg == "" {
		return ""
	}
	return filepath.Join(cfg, "lc-local-backend")
}

func conversationsDir() string {
	base := localBackendDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "conversations")
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	root := conversationsDir()
	if root == "" {
		return nil, nil
	}
	info, err := os.Lstat(root)
	if err != nil {
		if !os.IsNotExist(err) {
			opts.Diagnostics.AddCount("unreadable-directory", 1, "Letta Code conversations directory could not be read")
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Letta Code conversations root refused")
		return nil, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		opts.Diagnostics.AddCount("unreadable-directory", 1, "Letta Code conversations directory could not be read")
		return nil, nil
	}
	var out []contract.Session
	for _, entry := range entries {
		if len(out) >= maxSessions {
			opts.Diagnostics.AddCount("session-limit-reached", 1, "additional Letta Code sessions skipped")
			break
		}
		dir := filepath.Join(root, entry.Name())
		st, err := os.Lstat(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				opts.Diagnostics.AddCount("unreadable-directory", 1, "Letta Code conversation directory could not be inspected")
			}
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			opts.Diagnostics.AddCount("unsafe-session-artifact", 1, "symlinked Letta Code conversation artifact refused")
			continue
		}
		if !st.IsDir() {
			continue
		}
		if opts.SinceMillis > 0 && latestMtimeMS(dir) < opts.SinceMillis {
			continue
		}
		if sess := parseConversation(dir, opts); sess != nil {
			out = append(out, *sess)
		}
	}
	return out, nil
}

func latestMtimeMS(dir string) int64 {
	var latest int64
	for _, name := range []string{"conversation.json", "messages.jsonl", "manifest.json"} {
		if info, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			if ms := info.ModTime().UnixMilli(); ms > latest {
				latest = ms
			}
		}
	}
	return latest
}

type conversationRecord struct {
	ID            string   `json:"id"`
	AgentID       string   `json:"agent_id"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
	LastMessageAt string   `json:"last_message_at"`
	Summary       string   `json:"summary"`
	Model         string   `json:"model"`
	Hidden        bool     `json:"hidden"`
	IsSubagent    bool     `json:"is_subagent"`
	ParentAgentID string   `json:"parent_agent_id"`
	AgentFree     bool     `json:"agent_free"`
	Tags          []string `json:"tags"`
}

type manifestRecord struct {
	SchemaVersion int    `json:"schema_version"`
	MessageFormat string `json:"message_format"`
	ProviderStack string `json:"provider_stack"`
	CreatedAt     string `json:"created_at"`
}

type transcriptFormat int

const (
	formatUnknown transcriptFormat = iota
	formatCurrent
	formatLegacy
)

type envelopeRow struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp"`
	Message   json.RawMessage `json:"message"`
}

type rawMessage struct {
	ID        string          `json:"id"`
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	Timestamp float64         `json:"timestamp"`
	Metadata  struct {
		CreatedAt  string          `json:"created_at"`
		UpdatedAt  string          `json:"updated_at"`
		AgentID    string          `json:"agent_id"`
		ConvID     string          `json:"conversation_id"`
		Compaction json.RawMessage `json:"compaction"`
		Provider   struct {
			ProviderID string `json:"provider_id"`
			ModelID    string `json:"model_id"`
		} `json:"provider"`
	} `json:"metadata"`
	Otid          string `json:"otid"`
	API           string `json:"api"`
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	ResponseModel string `json:"responseModel"`
	ResponseID    string `json:"responseId"`
	Usage         rawUse `json:"usage"`
	StopReason    string `json:"stopReason"`
	ErrorMessage  string `json:"errorMessage"`
	ToolCallID    string `json:"toolCallId"`
	ToolName      string `json:"toolName"`
	IsError       bool   `json:"isError"`
}

type rawUse struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheRead  float64 `json:"cacheRead"`
	CacheWrite float64 `json:"cacheWrite"`
}

type rawPart struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallPart struct {
	id    string
	name  string
	input string
}

type compactMessage struct {
	id             string
	role           string
	tsMS           int64
	updatedMS      int64
	fromCompaction bool
	present        bool
	userTexts      []string

	provider      string
	model         string
	responseModel string
	metaProvider  string
	metaModel     string
	inputTokens   int64
	outputTokens  int64
	cacheRead     int64
	cacheWrite    int64
	toolCalls     []toolCallPart

	toolCallID    string
	toolName      string
	isError       bool
	resultExit    int
	resultHasExit bool
	resultBG      bool
}

func parseISOMs(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func msToTS(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

func nonNegInt(v float64) int64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v > float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(v)
}

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]"
}

func parseConversation(dir string, opts sources.ScanOpts) *contract.Session {
	diag := opts.Diagnostics
	convPath := filepath.Join(dir, "conversation.json")
	convData, ok := readArtifact(convPath, maxConversationBytes, diag, "unreadable-session", "Letta Code conversation metadata unreadable")
	if !ok {
		return nil
	}
	var conv conversationRecord
	if err := json.Unmarshal(convData, &conv); err != nil || strings.TrimSpace(conv.ID) == "" {
		diag.AddCount("malformed-session-json", 1, "Letta Code conversation metadata malformed")
		return nil
	}

	convCreatedMS := parseISOMs(conv.CreatedAt)
	var manifestCreatedMS int64
	var format transcriptFormat
	manifestPath := filepath.Join(dir, "manifest.json")
	if _, err := os.Lstat(manifestPath); err == nil {
		data, ok := readArtifact(manifestPath, maxManifestBytes, diag, "malformed-session-manifest", "Letta Code transcript manifest unreadable")
		if !ok {
			return nil
		}
		var man manifestRecord
		if err := json.Unmarshal(data, &man); err != nil {
			diag.AddCount("malformed-session-manifest", 1, "Letta Code transcript manifest malformed")
			return nil
		}
		manifestCreatedMS = parseISOMs(man.CreatedAt)
		if man.ProviderStack != "pi-ai" {
			diag.AddCount("malformed-session-manifest", 1, "Letta Code transcript manifest format unsupported")
			return nil
		}
		switch {
		case man.SchemaVersion == 2 && man.MessageFormat == "pi-session-entry-jsonl":
			format = formatCurrent
		case man.SchemaVersion == 1 && man.MessageFormat == "pi-ai-message-jsonl":
			format = formatLegacy
		default:
			diag.AddCount("malformed-session-manifest", 1, "Letta Code transcript manifest format unsupported")
			return nil
		}
	} else if !os.IsNotExist(err) {
		diag.AddCount("unreadable-session", 1, "Letta Code transcript manifest could not be inspected")
		return nil
	}

	messagesPath := filepath.Join(dir, "messages.jsonl")
	info, err := os.Lstat(messagesPath)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-session", 1, "Letta Code transcript could not be inspected")
		}
		return nil // conversation created without messages yet
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Letta Code transcript refused")
		return nil
	}
	if format == formatUnknown {
		format = sniffTranscriptFormat(messagesPath)
		if format == formatUnknown {
			diag.AddCount("malformed-session-manifest", 1, "Letta Code transcript format could not be determined")
			return nil
		}
	}

	fallbackMS := convCreatedMS
	if fallbackMS <= 0 {
		fallbackMS = manifestCreatedMS
	}
	if fallbackMS <= 0 {
		fallbackMS = info.ModTime().UnixMilli()
	}
	read := readTranscript(messagesPath, format, fallbackMS, diag)
	messages := read.messages

	// Session metadata and unique external id (default conversations are keyed
	// per agent by the host).
	convID := strings.TrimSpace(conv.ID)
	extID := convID
	if convID == "default" {
		if agentID := strings.TrimSpace(conv.AgentID); agentID != "" {
			extID = "default:" + agentID
		} else {
			extID = filepath.Base(dir)
		}
	}
	extID = redact.Cap(redact.Text(extID), 200)
	if extID == "" {
		diag.AddCount("malformed-session-header", 1, "Letta Code conversation id missing")
		return nil
	}
	sessionID := sources.SessionID(slug, extID)

	startMS := minPositive(parseISOMs(conv.CreatedAt), read.headerMS, read.minTS, manifestCreatedMS)
	endMS := maxPositive(parseISOMs(conv.LastMessageAt), parseISOMs(conv.UpdatedAt), read.maxTS)
	if startMS <= 0 {
		diag.AddCount("malformed-session-header", 1, "Letta Code conversation timestamp missing")
		return nil
	}
	if endMS <= 0 {
		endMS = startMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	if opts.SinceMillis > 0 && endMS < opts.SinceMillis {
		return nil
	}
	startedAt, endedAt := msToTS(startMS), msToTS(endMS)

	isChild := conv.IsSubagent || strings.TrimSpace(conv.ParentAgentID) != "" || conv.AgentFree
	promptEligible := !isChild
	subAgentID := ""
	if conv.IsSubagent || strings.TrimSpace(conv.ParentAgentID) != "" {
		subAgentID = extID
	}
	provider, model := splitModelHandle(conv.Model)

	scanner := sources.NewPromptScanner()
	b := &actionBuilder{
		sessionID:  sessionID,
		sourcePath: messagesPath,
		subAgentID: subAgentID,
	}
	var turns []contract.Turn
	sawContent := false
	var lastProvider, lastModel string

	for _, msg := range messages {
		if msg.role == "user" {
			if msg.present {
				sawContent = true
			}
			if promptEligible && !msg.fromCompaction {
				for _, text := range msg.userTexts {
					scanner.ScanText(text)
				}
			}
			continue
		}
		if msg.role == "toolResult" {
			if msg.present {
				sawContent = true
			}
			if msg.toolCallID == "" {
				continue
			}
			b.addResult(msg.toolCallID, msg.isError, msg.resultHasExit, msg.resultExit, msg.resultBG, msg.tsMS, msToTS(msg.tsMS))
			continue
		}
		// assistant message
		if msg.present || msg.inputTokens > 0 || msg.outputTokens > 0 || msg.cacheRead > 0 || msg.cacheWrite > 0 || len(msg.toolCalls) > 0 {
			sawContent = true
		}
		msgProvider := firstNonEmpty(msg.provider, msg.metaProvider, provider)
		msgModel := firstNonEmpty(msg.responseModel, msg.model, msg.metaModel, model)
		if msgProvider != "" {
			provider = msgProvider
			lastProvider = msgProvider
		}
		if msgModel != "" {
			model = msgModel
			lastModel = msgModel
		}
		if msg.inputTokens > 0 || msg.outputTokens > 0 || msg.cacheRead > 0 || msg.cacheWrite > 0 {
			if len(turns) < maxTurns {
				tc := len(msg.toolCalls)
				turns = append(turns, contract.Turn{
					TurnID:           redact.Cap(msg.id, 200),
					TS:               msToTS(msg.tsMS),
					ModelProvider:    redact.Cap(redact.Text(providerOrDefault(msgProvider)), 200),
					ModelSlug:        redact.Cap(redact.Text(msgModel), 200),
					InputTokens:      msg.inputTokens,
					OutputTokens:     msg.outputTokens,
					CacheReadTokens:  msg.cacheRead,
					CacheWriteTokens: msg.cacheWrite,
					ToolCallCount:    &tc,
				})
			} else {
				diag.AddCount("turn-limit-reached", 1, "additional Letta Code usage turns skipped")
			}
		}
		for _, call := range msg.toolCalls {
			b.addCall(call.name, call.id, call.input, msg.tsMS, msToTS(msg.tsMS))
		}
	}

	if !sawContent && len(b.actions) == 0 && scanner.Hits() == nil {
		return nil
	}
	actions := b.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedAt,
			ModelProvider: redact.Cap(redact.Text(providerOrDefault(firstNonEmpty(lastProvider, provider))), 200),
			ModelSlug:     redact.Cap(redact.Text(firstNonEmpty(lastModel, model)), 200),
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
		ExternalSessionID: extID,
		Attribution:       opts.Attribution,
		StartedAt:         startedAt,
		EndedAt:           endedAt,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     scanner.Hits(),
	}
	if subAgentID != "" {
		sess.SubAgentID = redact.Cap(subAgentID, 200)
	}
	return sess
}

func readArtifact(path string, maxBytes int64, diag *sources.Diagnostics, kind, message string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount(kind, 1, message)
		}
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-session-artifact", 1, "symlinked or non-regular Letta Code transcript artifact refused")
		return nil, false
	}
	data, err := sources.ReadFileBounded(path, maxBytes)
	if err != nil {
		diag.AddCount(kind, 1, message)
		return nil, false
	}
	return data, true
}

func sniffTranscriptFormat(path string) transcriptFormat {
	f, err := os.Open(path)
	if err != nil {
		return formatUnknown
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var probe map[string]any
		if json.Unmarshal([]byte(line), &probe) != nil {
			return formatUnknown
		}
		if _, ok := probe["role"]; ok {
			return formatLegacy
		}
		if typ, _ := probe["type"].(string); typ == "session" || typ == "message" || typ == "compaction" {
			return formatCurrent
		}
		if _, ok := probe["message"]; ok {
			return formatCurrent
		}
		return formatUnknown
	}
	return formatUnknown
}

type transcriptReadResult struct {
	messages []*compactMessage
	headerMS int64
	minTS    int64
	maxTS    int64
}

func readTranscript(path string, format transcriptFormat, fallbackMS int64, diag *sources.Diagnostics) transcriptReadResult {
	res := transcriptReadResult{minTS: math.MaxInt64}
	f, err := os.Open(path)
	if err != nil {
		diag.AddCount("unreadable-session", 1, "Letta Code transcript could not be opened")
		return res
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxTranscriptLineBytes)
	var order []*compactMessage
	byID := map[string]int{}
	malformedLines, malformedMessages := 0, 0
	limitHit := false
	entries := 0
	updateBounds := func(ms int64) {
		if ms <= 0 {
			return
		}
		if ms < res.minTS {
			res.minTS = ms
		}
		if ms > res.maxTS {
			res.maxTS = ms
		}
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		entries++
		if entries > maxMessagesPerSession+10_000 {
			limitHit = true
			break
		}
		var raw json.RawMessage
		var entryTS int64
		if format == formatCurrent {
			var row envelopeRow
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				malformedLines++
				continue
			}
			entryTS = parseISOMs(row.Timestamp)
			updateBounds(entryTS)
			switch row.Type {
			case "session":
				if res.headerMS == 0 {
					res.headerMS = entryTS
				}
				continue
			case "compaction":
				continue
			case "message":
				raw = row.Message
			default:
				continue
			}
		} else {
			raw = json.RawMessage(line)
		}
		msg, ok := parseRawMessage(raw, entryTS, fallbackMS)
		if !ok {
			malformedMessages++
			continue
		}
		updateBounds(msg.tsMS)
		updateBounds(msg.updatedMS)
		if msg.fromCompaction {
			continue
		}
		if len(order) >= maxMessagesPerSession {
			limitHit = true
			break
		}
		if idx, seen := byID[msg.id]; seen {
			order[idx] = msg
		} else {
			byID[msg.id] = len(order)
			order = append(order, msg)
		}
	}
	if err := sc.Err(); err != nil && err != bufio.ErrTooLong {
		diag.AddCount("read-error", 1, "Letta Code transcript stream ended early")
	} else if err == bufio.ErrTooLong {
		diag.AddCount("malformed-jsonl-line", 1, "oversized Letta Code transcript line skipped")
	}
	if malformedLines > 0 {
		diag.AddCount("malformed-jsonl-line", malformedLines, "malformed Letta Code transcript lines skipped")
	}
	if malformedMessages > 0 {
		diag.AddCount("malformed-message-row", malformedMessages, "malformed Letta Code message rows skipped")
	}
	if limitHit {
		diag.AddCount("message-limit-reached", 1, "additional Letta Code transcript entries skipped")
	}
	res.messages = order
	if res.minTS == math.MaxInt64 {
		res.minTS = 0
	}
	return res
}

func parseRawMessage(raw []byte, entryTS, fallbackMS int64) (*compactMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var rm rawMessage
	if err := json.Unmarshal(raw, &rm); err != nil {
		return nil, false
	}
	id := strings.TrimSpace(rm.ID)
	role := strings.TrimSpace(rm.Role)
	if id == "" || (role != "user" && role != "assistant" && role != "toolResult") {
		return nil, false
	}
	msg := &compactMessage{id: id, role: role}
	msg.tsMS = parseISOMs(rm.Metadata.CreatedAt)
	if msg.tsMS <= 0 && rm.Timestamp > 0 && !math.IsNaN(rm.Timestamp) && !math.IsInf(rm.Timestamp, 0) {
		msg.tsMS = int64(rm.Timestamp)
	}
	if msg.tsMS <= 0 {
		msg.tsMS = entryTS
	}
	if msg.tsMS <= 0 {
		msg.tsMS = fallbackMS
	}
	msg.updatedMS = parseISOMs(rm.Metadata.UpdatedAt)
	if msg.updatedMS < msg.tsMS {
		msg.updatedMS = msg.tsMS
	}
	msg.provider = strings.TrimSpace(rm.Provider)
	msg.model = strings.TrimSpace(rm.Model)
	msg.responseModel = strings.TrimSpace(rm.ResponseModel)
	msg.metaProvider = strings.TrimSpace(rm.Metadata.Provider.ProviderID)
	msg.metaModel = strings.TrimSpace(rm.Metadata.Provider.ModelID)
	msg.fromCompaction = hasJSONValue(rm.Metadata.Compaction)

	switch role {
	case "user":
		texts, present := parseUserContent(rm.Content)
		msg.present = present
		if !msg.fromCompaction {
			for _, text := range texts {
				if cleaned := stripLeadingReminderBlocks(text); cleaned != "" {
					msg.userTexts = append(msg.userTexts, cleaned)
				}
			}
		}
	case "assistant":
		calls, present := parseAssistantContent(rm.Content)
		msg.present = present
		msg.toolCalls = calls
		msg.inputTokens = nonNegInt(rm.Usage.Input)
		msg.outputTokens = nonNegInt(rm.Usage.Output)
		msg.cacheRead = nonNegInt(rm.Usage.CacheRead)
		msg.cacheWrite = nonNegInt(rm.Usage.CacheWrite)
	case "toolResult":
		text, present := parseResultContent(rm.Content)
		msg.present = present
		msg.toolCallID = strings.TrimSpace(rm.ToolCallID)
		msg.toolName = strings.TrimSpace(rm.ToolName)
		msg.isError = rm.IsError
		if isBackgroundResultText(text) {
			msg.resultBG = true
		}
		if code, ok := lastExitCode(text); ok {
			msg.resultExit = code
			msg.resultHasExit = true
		}
	}
	return msg, true
}

func parseUserContent(raw json.RawMessage) ([]string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, false
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if text == "" {
			return nil, false
		}
		return []string{text}, true
	}
	var parts []rawPart
	if err := json.Unmarshal(raw, &parts); err != nil {
		return nil, false
	}
	var texts []string
	present := false
	for _, part := range parts {
		typ := strings.ToLower(strings.TrimSpace(part.Type))
		if typ == "text" {
			if part.Text != "" {
				present = true
				texts = append(texts, part.Text)
			}
			continue
		}
		if typ != "" {
			present = true // image/audio/video/file payloads are content, never text scanned
		}
	}
	return texts, present
}

func parseAssistantContent(raw json.RawMessage) ([]toolCallPart, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, false
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return nil, text != ""
	}
	var parts []rawPart
	if err := json.Unmarshal(raw, &parts); err != nil {
		return nil, false
	}
	var calls []toolCallPart
	present := false
	for _, part := range parts {
		typ := strings.ToLower(strings.TrimSpace(part.Type))
		switch typ {
		case "text":
			if part.Text != "" {
				present = true
			}
		case "thinking":
			if part.Thinking != "" {
				present = true
			}
		case "toolcall", "tool_call":
			name := strings.TrimSpace(part.Name)
			if name == "" {
				continue
			}
			present = true
			calls = append(calls, toolCallPart{
				id:    strings.TrimSpace(part.ID),
				name:  name,
				input: toolInputFromArgs(name, part.Arguments),
			})
		}
	}
	return calls, present
}

func parseResultContent(raw json.RawMessage) (string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", false
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text, text != ""
	}
	var parts []rawPart
	if err := json.Unmarshal(raw, &parts); err != nil {
		return "", false
	}
	var b strings.Builder
	present := false
	for _, part := range parts {
		typ := strings.ToLower(strings.TrimSpace(part.Type))
		if typ == "text" {
			if part.Text != "" {
				present = true
				if b.Len() < 64*1024 {
					b.WriteString(part.Text)
					b.WriteByte('\n')
				}
			}
			continue
		}
		if typ != "" {
			present = true
		}
	}
	return b.String(), present
}

var reminderBlocks = []struct{ open, close string }{
	{"<system-reminder>", "</system-reminder>"},
	{"<task-notification>", "</task-notification>"},
	{"<system-alert>", "</system-alert>"},
	{"<skill-content>", "</skill-content>"},
	{"<skill_content>", "</skill_content>"},
}

func stripLeadingReminderBlocks(text string) string {
	s := strings.TrimLeft(text, " \t\r\n")
	for {
		stripped := false
		for _, tag := range reminderBlocks {
			if !strings.HasPrefix(s, tag.open) {
				continue
			}
			end := strings.Index(s, tag.close)
			if end < 0 {
				return ""
			}
			s = strings.TrimLeft(s[end+len(tag.close):], " \t\r\n")
			stripped = true
			break
		}
		if !stripped {
			return s
		}
	}
}

func toolInputFromArgs(name string, raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			s = strings.TrimSpace(s)
			if strings.HasPrefix(s, "{") {
				var nested map[string]any
				if json.Unmarshal([]byte(s), &nested) == nil && nested != nil {
					obj = nested
				}
			}
		}
	}
	if obj == nil {
		return ""
	}
	candidates := []map[string]any{obj}
	if op, ok := obj["operation"].(map[string]any); ok {
		candidates = append([]map[string]any{op}, candidates...)
	}
	lowerName := strings.ToLower(name)
	for _, m := range candidates {
		for _, key := range []string{"command", "cmd", "commandLine", "command_line", "shell_command"} {
			if s := commandValue(m[key]); s != "" {
				return s
			}
		}
		if strings.Contains(lowerName, "patch") {
			for _, key := range []string{"input", "patch", "patch_text"} {
				if s, ok := m[key].(string); ok && s != "" {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
		}
		for _, key := range []string{"file_path", "filePath", "absolute_path", "path", "notebook_path", "target_file"} {
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		for _, key := range []string{"file_paths", "paths"} {
			if arr, ok := m[key].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		for _, key := range []string{"url", "uri", "query", "queries", "pattern", "summary", "description", "prompt", "message", "title"} {
			switch v := m[key].(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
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
			s, ok := raw.(string)
			if !ok {
				return ""
			}
			parts = append(parts, s)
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

func extractPatchPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if strings.HasPrefix(line, prefix) {
				if p := strings.TrimSpace(strings.TrimPrefix(line, prefix)); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

func isBackgroundResultText(text string) bool {
	return strings.Contains(text, "Command running in background") ||
		strings.Contains(text, "Command is still running with task ID") ||
		strings.Contains(text, "Foreground command moved to background")
}

func lastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := exitCodeRe.FindAllStringSubmatch(text, -1)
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

type actionMeta struct {
	tool   string
	kind   string
	class  string
	callID string
	tsMS   int64
}

type pendingResult struct {
	isError    bool
	hasExit    bool
	exit       int
	background bool
	tsMS       int64
	ts         string
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	subAgentID string
	actions    []contract.ActionEvent
	seq        int
	callSeq    int
	toolCalls  int
	seenCalls  map[string]bool
	calls      map[string]actionMeta
	pending    map[string]pendingResult
	resultSeen map[string]bool
}

func (b *actionBuilder) addCall(name, rawCallID, rawInput string, tsMS int64, ts string) (string, bool) {
	b.callSeq++
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	callID := strings.TrimSpace(rawCallID)
	if callID == "" {
		callID = "letta-code:call:" + strconv.Itoa(b.callSeq)
	}
	key := strings.ToLower(callID)
	if b.seenCalls == nil {
		b.seenCalls = map[string]bool{}
	}
	if b.seenCalls[key] {
		return callID, false
	}
	b.seenCalls[key] = true
	b.toolCalls++
	if b.calls == nil {
		b.calls = map[string]actionMeta{}
	}
	normalized := classifyToolName(name)
	kind, class, input, signals := sources.Classify(normalized, rawInput)
	meta := actionMeta{tool: name, kind: kind, class: class, callID: callID, tsMS: tsMS}
	b.calls[key] = meta
	if ts == "" {
		ts = msToTS(tsMS)
	}
	if len(b.actions) < maxActions {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			Seq:         b.seq,
			TS:          ts,
			ToolName:    redact.Cap(redact.Text(name), 200),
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
			action.SubAgentID = redact.Cap(b.subAgentID, 200)
		}
		if kind == "fetch" {
			action.TargetHost = sources.TargetHost(input)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			action.TargetPath = sources.TargetPath(input)
		}
		b.actions = append(b.actions, action)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, isError, hasExit bool, exit int, background bool, tsMS int64, ts string) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen == nil {
		b.resultSeen = map[string]bool{}
	}
	if b.resultSeen[key] {
		return
	}
	rr := pendingResult{isError: isError, hasExit: hasExit, exit: exit, background: background, tsMS: tsMS, ts: ts}
	meta, ok := b.calls[key]
	if !ok {
		if b.pending == nil {
			b.pending = map[string]pendingResult{}
		}
		if _, exists := b.pending[key]; !exists {
			b.pending[key] = rr
		}
		return
	}
	b.emitResult(meta, key, rr)
}

func (b *actionBuilder) emitResult(meta actionMeta, key string, rr pendingResult) {
	if b.resultSeen == nil {
		b.resultSeen = map[string]bool{}
	}
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if len(b.actions) >= maxActions {
		return
	}
	ts := rr.ts
	if ts == "" {
		ts = msToTS(rr.tsMS)
	}
	if ts == "" {
		ts = msToTS(meta.tsMS)
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	action := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "messages", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         ts,
		ToolName:   redact.Cap(redact.Text(meta.tool), 200),
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: redact.Cap(meta.callID, 200),
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)},
	}
	if b.subAgentID != "" {
		action.SubAgentID = redact.Cap(b.subAgentID, 200)
	}
	var exitCode *int
	switch {
	case rr.hasExit && meta.kind == "bash":
		v := rr.exit
		exitCode = &v
	case rr.isError:
		v := 1
		exitCode = &v
	case meta.kind == "bash" && !rr.background:
		v := 0
		exitCode = &v
	}
	if exitCode != nil {
		action.ExitCode = exitCode
	}
	if meta.tsMS > 0 && rr.tsMS > meta.tsMS {
		if ms := rr.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			action.DurationMS = &ms
		}
	}
	b.actions = append(b.actions, action)
	b.seq++
}

func classifyToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash", "exec_command", "execcommand", "write_stdin", "writestdin",
		"kill_bash", "killbash", "bashoutput", "bash_output", "shell",
		"shell_command", "shellcommand", "local_shell", "local_shell_call":
		return "bash"
	case "web_search", "websearch", "webfetch", "web_fetch", "fetch_webpage":
		return "web_fetch"
	case "handoff", "list_agents", "listagents", "send_agent_message", "sendagentmessage":
		return "subagent_agent"
	}
	return name
}

func splitModelHandle(handle string) (string, string) {
	handle = strings.TrimSpace(handle)
	if handle == "" {
		return "", ""
	}
	if i := strings.Index(handle, "/"); i > 0 && i < len(handle)-1 {
		return handle[:i], handle[i+1:]
	}
	return "", handle
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func minPositive(values ...int64) int64 {
	var min int64
	for _, v := range values {
		if v > 0 && (min == 0 || v < min) {
			min = v
		}
	}
	return min
}

func maxPositive(values ...int64) int64 {
	var max int64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	return max
}

func providerOrDefault(provider string) string {
	if strings.TrimSpace(provider) == "" {
		return "letta-code"
	}
	return strings.TrimSpace(provider)
}
