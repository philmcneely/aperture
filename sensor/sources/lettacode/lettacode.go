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
// Assistant toolCall blocks become classified actions with native or
// synthesized deduped call IDs, message TurnID/SubAgentId provenance, and safe
// scalar inputs only (commands/argv reduced for shell -lc, paths/URIs,
// patterns/queries/URLs, descriptions, AskUser questions, patch header paths,
// safe MCP scalars; never file contents, edit old/new strings, prompts,
// metadata bodies, summaries, or outputs). ToolResult messages pair by
// toolCallId with structured exit/duration/status/error/denial/cancellation/
// timeout/background/acknowledgement metadata, bash exit-code text/JSON
// fallback, foreground success 0, errors/denials 1, Decision deny on denials,
// explicit durations over timestamp deltas, and no invented exits for
// cancelled/timeout/background/in-progress/acknowledgement states.
// Bash/exec_command/write_stdin shell aliases normalize to bash, web search to
// an egress fetch, and ApplyPatch inputs extract the first affected path.
// Sessions without usage emit a zero-token session_rollup; child subagent
// conversations carry SubAgentId (their parent_agent_id is an agent id, not a
// conversation id, so ParentSessionId is not guessed). Append-only transcript
// history is read as recorded; duplicate message snapshots use the latest
// snapshot. Symlinked/non-regular artifacts are refused and malformed
// manifests/rows/JSONL and parse limits emit content-free diagnostics.
package lettacode

import (
	"bufio"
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
	maxTranscriptBytes     = 128 * 1024 * 1024
	maxTranscriptLineBytes = 32 * 1024 * 1024
	maxDurationMS          = 31_536_000_000
	maxResultText          = 256 * 1024
)

var (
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
		"searchTerm", "glob", "include", "description", "name", "id", "target",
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
			opts.Diagnostics.AddCount("parse-limit-reached", 1, "additional Letta Code sessions skipped")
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
	Visibility    string   `json:"visibility"`
	Synthetic     bool     `json:"synthetic"`
	AutoGenerated bool     `json:"auto_generated"`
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
	CustomType               string          `json:"customType"`
	CustomTypeSnake          string          `json:"custom_type"`
	IsUserVisible            *bool           `json:"isUserVisible"`
	IsUserVisibleSnake       *bool           `json:"is_user_visible"`
	IsVisible                *bool           `json:"isVisible"`
	IsVisibleSnake           *bool           `json:"is_visible"`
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

	toolCallID       string
	toolName         string
	isError          bool
	explicitExit     *int
	explicitDuration *int64
	resultExit       int
	resultHasExit    bool
	resultBG         bool
	resultDenied     bool
	resultTimedOut   bool
	resultCancelled  bool
	resultInProgress bool
	resultAck        bool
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
	if info.Size() > maxTranscriptBytes {
		diag.AddCount("parse-limit-reached", 1, "Letta Code transcript exceeds size limit")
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
		startMS = info.ModTime().UnixMilli()
	}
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
	promptEligible := !isChild && !conv.Hidden && strings.TrimSpace(conv.Visibility) == "" &&
		!conv.Synthetic && !conv.AutoGenerated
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
		diag:       diag,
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
				b.addResult("", pendingResult{})
				continue
			}
			b.addResult(msg.toolCallID, pendingResult{
				isError: msg.isError, explicitExit: msg.explicitExit,
				hasExit: msg.resultHasExit, exit: msg.resultExit,
				denied: msg.resultDenied, timedOut: msg.resultTimedOut,
				cancelled: msg.resultCancelled, inProgress: msg.resultInProgress,
				ack: msg.resultAck, background: msg.resultBG,
				explicitDuration: msg.explicitDuration,
				tsMS:             msg.tsMS, ts: msToTS(msg.tsMS),
			})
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
				diag.AddCount("parse-limit-reached", 1, "additional Letta Code usage turns skipped")
			}
		}
		for _, call := range msg.toolCalls {
			b.addCall(call.name, call.id, call.input, msg.id, msg.tsMS, msToTS(msg.tsMS))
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
	if info.Size() > maxBytes {
		diag.AddCount("parse-limit-reached", 1, "Letta Code transcript artifact exceeds size limit")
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
		diag.AddCount("parse-limit-reached", 1, "additional Letta Code transcript entries skipped")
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
		if !msg.fromCompaction && lettaPromptMessageEligible(rm) {
			for _, text := range texts {
				cleaned := strings.TrimSpace(stripReminderBlocks(text))
				if cleaned == "" || strings.HasPrefix(cleaned, "<") {
					continue
				}
				msg.userTexts = append(msg.userTexts, cleaned)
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
		var rawMap map[string]any
		if json.Unmarshal(raw, &rawMap) != nil {
			rawMap = nil
		}
		out := scanLettaOutcome(rawMap)
		msg.isError = rm.IsError || out.hasError
		msg.explicitExit = out.explicitExit
		msg.explicitDuration = out.explicitDuration
		msg.resultDenied = out.denied
		msg.resultTimedOut = out.timedOut
		msg.resultCancelled = out.cancelled
		msg.resultInProgress = out.inProgress
		msg.resultAck = out.acknowledgement
		msg.resultBG = out.background
		if len(text) > maxResultText {
			text = text[:maxResultText]
		}
		lower := strings.ToLower(text)
		for _, marker := range []string{
			"the user has declined", "user declined", "declined by user", "the user has rejected",
			"user rejected", "rejected by user", "permission denied", "denied by user",
			"user denied", "request was rejected", "user denied permission",
		} {
			if strings.Contains(lower, marker) {
				msg.resultDenied = true
				break
			}
		}
		for _, marker := range []string{"command timed out", "timed out after", "operation timed out", "deadline exceeded", "timeout:"} {
			if strings.Contains(lower, marker) {
				msg.resultTimedOut = true
				break
			}
		}
		for _, marker := range []string{
			"command was aborted before completion", "command aborted", "operation aborted",
			"command cancelled", "command canceled", "was cancelled", "was canceled", "interrupted",
		} {
			if strings.Contains(lower, marker) {
				msg.resultCancelled = true
				break
			}
		}
		for _, marker := range []string{"command running in background", "background shell started", "moved to background", "running in background", "backgrounded"} {
			if strings.Contains(lower, marker) {
				msg.resultBG = true
				break
			}
		}
		for _, marker := range []string{"exit code is undefined", "exit status is unknown", "unknown exit code", "terminated without an exit code"} {
			if strings.Contains(lower, marker) {
				msg.resultAck = true
				break
			}
		}
		if code, ok := lastExitCode(text); ok {
			msg.resultExit = code
			msg.resultHasExit = true
		}
	}
	return msg, true
}

func lettaPromptMessageEligible(rm rawMessage) bool {
	if rm.Hidden || rm.IsHidden || rm.HiddenFromUserViews || rm.HiddenFromUserViewsSnake ||
		strings.TrimSpace(rm.Visibility) != "" ||
		rm.Synthetic || rm.IsSynthetic || rm.IsSyntheticSnake ||
		rm.AutoGenerated || rm.AutoGeneratedCamel || rm.IsAuto || rm.IsAutoSnake ||
		rm.IsAutomated || rm.IsAutomatedSnake ||
		rm.HostAuthored || hasSenderValue(rm.Sender) ||
		strings.TrimSpace(rm.HookEventName) != "" || strings.TrimSpace(rm.HookStatus) != "" ||
		strings.TrimSpace(rm.CustomType) != "" || strings.TrimSpace(rm.CustomTypeSnake) != "" {
		return false
	}
	if (rm.IsUserVisible != nil && !*rm.IsUserVisible) ||
		(rm.IsUserVisibleSnake != nil && !*rm.IsUserVisibleSnake) ||
		(rm.IsVisible != nil && !*rm.IsVisible) ||
		(rm.IsVisibleSnake != nil && !*rm.IsVisibleSnake) {
		return false
	}
	if source := strings.ToLower(strings.TrimSpace(rm.UserMessageSource)); source != "" {
		switch source {
		case "web", "desktop", "cli_tui", "cli_exec", "cli_acp", "slack", "jira", "linear",
			"microsoft-teams", "google-chat", "sessions_api", "api", "sdk", "ios", "imessage":
		default:
			return false
		}
	}
	if source := strings.ToLower(strings.TrimSpace(rm.Source)); source != "" {
		switch source {
		case "system", "automation", "automated", "scheduled", "hook", "tool", "subagent",
			"agent", "synthetic", "background", "api", "sdk", "browser", "todo", "memory",
			"context", "wiki", "readiness", "injected":
			return false
		}
	}
	if origin := lettaOrigin(rm.Origin); origin == "host" || origin == "system" {
		return false
	}
	return true
}

func hasSenderValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "[]" && s != `""`
}

func lettaOrigin(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.ToLower(strings.TrimSpace(s))
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, key := range []string{"source", "kind", "origin"} {
			if v, ok := obj[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return ""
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

func toolInputFromArgs(name string, raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var rawAny any
	if err := json.Unmarshal(raw, &rawAny); err != nil {
		return ""
	}
	m, rawString := lettaArgsMap(rawAny)
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.ToLower(classifyToolName(name))
	isMCP := lower == "mcp" || strings.HasPrefix(lower, "mcp:") || strings.HasPrefix(lower, "mcp__") ||
		strings.HasPrefix(lower, "mcp_") || strings.Contains(lower, "mcptool") || strings.HasPrefix(lower, "getmcptools")
	if isMCP {
		if len(m) == 0 {
			return ""
		}
		for _, obj := range lettaCandidates(m) {
			for _, key := range mcpSafeKeys {
				if s := lettaScalar(obj[key]); s != "" {
					return s
				}
			}
			for _, container := range []string{"arguments", "argumentsJson", "args", "params", "parameters", "input", "operation"} {
				if nested, _ := lettaArgsMap(obj[container]); len(nested) > 0 {
					for _, key := range mcpSafeKeys {
						if s := lettaScalar(nested[key]); s != "" {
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
			return extractPatchPath(rawString)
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
		for _, obj := range lettaCandidates(m) {
			if p := lettaFirstScalar(obj, "path", "file_path", "filePath", "absolute_path", "absolutePath"); p != "" {
				return p
			}
			for _, key := range []string{"input", "patch", "patch_text", "patchText", "patch_content", "patchContent", "diff"} {
				if s, ok := obj[key].(string); ok && s != "" {
					if p := extractPatchPath(s); p != "" {
						return p
					}
				}
			}
		}
		return ""
	}
	if isCommandToolName(lower, norm) {
		for _, obj := range lettaCandidates(m) {
			if s := lettaCommandInput(obj); s != "" {
				return s
			}
		}
		return ""
	}
	if norm == "subagent_agent" || isTaskToolName(lower, norm) {
		return lettaFirstCandidates(lettaCandidates(m), "description", "name", "title", "agent_type", "agentType",
			"subagent_type", "subagentType", "task_id", "taskId")
	}
	if strings.Contains(lower, "ask") || strings.Contains(lower, "question") {
		if s := lettaFirstCandidates(lettaCandidates(m), "questionnaire", "question", "title", "name", "description"); s != "" {
			return s
		}
	}
	switch {
	case isWebToolName(lower, norm):
		queryFirst := strings.Contains(lower, "search")
		for _, obj := range lettaCandidates(m) {
			if queryFirst {
				if s := lettaFirstScalar(obj, "query", "queries", "search_term", "searchTerm", "url", "uri"); s != "" {
					return s
				}
			} else {
				if s := lettaFirstScalar(obj, "url", "uri", "query", "queries"); s != "" {
					return s
				}
			}
		}
	case isSearchToolName(lower, norm):
		for _, obj := range lettaCandidates(m) {
			if s := lettaFirstScalar(obj, "query", "queries", "pattern", "patterns", "regex",
				"search_term", "searchTerm", "glob", "include"); s != "" {
				return s
			}
			if s := lettaFirstScalar(obj, "path", "paths", "file_path", "filePath", "absolute_path",
				"absolutePath", "directory", "dir", "cwd", "workdir"); s != "" {
				return s
			}
		}
	case isReadToolName(lower, norm), norm == "write", norm == "edit":
		for _, obj := range lettaCandidates(m) {
			if s := lettaFirstScalar(obj, "file_path", "filePath", "absolute_path", "absolutePath",
				"path", "paths", "notebook_path", "target_file", "targetFile", "source_path",
				"destination_path", "directory", "dir", "uri", "url"); s != "" {
				return s
			}
			for _, key := range []string{"edits", "files", "file_paths"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if edit, ok := item.(map[string]any); ok {
							if s := lettaFirstScalar(edit, "path", "file_path", "filePath", "target_file"); s != "" {
								return s
							}
						} else if s := lettaScalar(item); s != "" {
							return s
						}
					}
				}
			}
		}
	default:
		for _, obj := range lettaCandidates(m) {
			if s := lettaFirstScalar(obj, genericSafeInputKeys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func lettaArgsMap(v any) (map[string]any, string) {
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

func lettaScalar(v any) string {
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
			if s := lettaScalar(item); s != "" {
				return s
			}
		}
	}
	return ""
}

func lettaFirstScalar(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			if s := lettaScalar(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func lettaCandidates(m map[string]any) []map[string]any {
	if m == nil {
		return nil
	}
	var out []map[string]any
	add := func(v any) {
		if sub, _ := lettaArgsMap(v); len(sub) > 0 {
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

func lettaFirstCandidates(candidates []map[string]any, keys ...string) string {
	for _, obj := range candidates {
		if s := lettaFirstScalar(obj, keys...); s != "" {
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
	return norm == "subagent_agent" || strings.Contains(lower, "task") || strings.Contains(lower, "agent") ||
		strings.Contains(lower, "subagent") || strings.Contains(lower, "delegate") || lower == "handoff"
}

func lettaCommandInput(m map[string]any) string {
	if s := lettaFirstScalar(m, "command_line", "commandLine", "cmd", "shell_command", "shellCommand"); s != "" {
		return s
	}
	if v, ok := m["command"]; ok && v != nil {
		base := commandValue(v)
		if base != "" {
			if arr, ok := m["args"].([]any); ok && len(arr) > 0 {
				tokens := []string{base}
				for _, raw := range arr {
					if s := lettaScalar(raw); s != "" {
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
		if s := commandValue(v); s != "" {
			return s
		}
	}
	if s := lettaFirstScalar(m, "script", "command_text", "commandText"); s != "" {
		return s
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

type lettaOutcome struct {
	explicitExit     *int
	explicitDuration *int64
	hasError         bool
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	acknowledgement  bool
}

func scanLettaOutcome(raw map[string]any) lettaOutcome {
	var out lettaOutcome
	var walk func(any, int)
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
	applyStatus := func(s string) {
		l := strings.ToLower(strings.TrimSpace(s))
		if l == "" {
			return
		}
		switch {
		case strings.Contains(l, "denied"), strings.Contains(l, "rejected"), strings.Contains(l, "declined"):
			out.denied = true
		case strings.Contains(l, "cancel"), strings.Contains(l, "interrupt"), strings.Contains(l, "abort"):
			out.cancelled = true
		case strings.Contains(l, "timeout"), strings.Contains(l, "timed_out"), strings.Contains(l, "timedout"):
			out.timedOut = true
		case strings.Contains(l, "background"), strings.Contains(l, "async"):
			out.background = true
		case strings.Contains(l, "error"), strings.Contains(l, "fail"):
			out.hasError = true
		case strings.Contains(l, "in_progress"), strings.Contains(l, "in-progress"),
			strings.Contains(l, "running"), strings.Contains(l, "pending"),
			strings.Contains(l, "queued"), strings.Contains(l, "waiting"), strings.Contains(l, "progress"),
			strings.Contains(l, "started"):
			out.inProgress = true
		}
	}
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
					"oldtext", "newtext", "old_string", "new_string", "fulloutputpath", "prompt", "body":
					continue
				}
				switch lower {
				case "exit", "exitcode", "exit_code", "exitstatus", "exit_status", "returncode", "return_code":
					if n, ok := signedInt(rawVal); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
						code := int(n)
						out.explicitExit = &code
					}
				case "durationms", "duration_ms", "duration", "elapsedms", "elapsed_ms", "elapsed", "totaldurationms", "latency_ms", "latencyms":
					if n, ok := signedInt(rawVal); ok && n >= 0 && n <= maxDurationMS {
						ms := n
						out.explicitDuration = &ms
					}
				case "durationseconds", "duration_seconds", "elapsedseconds", "elapsed_seconds", "wall_time_seconds", "walltimeseconds":
					if f, ok := floatValue(rawVal); ok && f >= 0 {
						ms := int64(math.Round(f * 1000))
						if ms >= 0 && ms <= maxDurationMS {
							v := ms
							out.explicitDuration = &v
						}
					}
				case "timedout", "timed_out":
					if truthy(rawVal) {
						out.timedOut = true
					}
				case "timeout":
					if truthy(rawVal) || mapValue(rawVal) != nil {
						out.timedOut = true
					}
				case "cancelled", "canceled", "aborted", "interrupted":
					if truthy(rawVal) || mapValue(rawVal) != nil {
						out.cancelled = true
					}
				case "background", "isbackground", "is_background", "backgrounded", "run_in_background":
					if truthy(rawVal) {
						out.background = true
					}
				case "denied", "rejected", "user_rejected", "userrejected", "permissiondenied", "permission_denied":
					if truthy(rawVal) || mapValue(rawVal) != nil {
						out.denied = true
					}
				case "error", "failure", "spawnerror", "spawn_error":
					if truthy(rawVal) || mapValue(rawVal) != nil {
						out.hasError = true
					}
				case "iserror", "is_error":
					if truthy(rawVal) {
						out.hasError = true
					}
				case "success":
					if b, ok := rawVal.(bool); ok && !b {
						out.hasError = true
					}
				case "status", "outcome", "state":
					if s := statusValue(rawVal); s != "" {
						applyStatus(s)
					}
				case "acknowledgement_type", "acknowledgementtype", "acknowledgment_type", "acknowledgmenttype":
					out.acknowledgement = true
					if s := statusValue(rawVal); s != "" {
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
	walk(raw, 0)
	return out
}

func statusValue(v any) string {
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

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func floatValue(v any) (float64, bool) {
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

func signedInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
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

func lastExitCode(text string) (int, bool) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return 0, false
	}
	var obj map[string]any
	if strings.HasPrefix(raw, "{") && json.Unmarshal([]byte(raw), &obj) == nil && obj != nil {
		for _, key := range []string{"exit", "exitCode", "exit_code", "exitStatus", "exit_status", "returncode", "returnCode"} {
			if v, ok := obj[key]; ok {
				if n, ok := signedInt(v); ok && n >= math.MinInt32 && n <= math.MaxInt32 {
					return int(n), true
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

type actionMeta struct {
	tool   string
	kind   string
	class  string
	callID string
	turnID string
	tsMS   int64
}

type pendingResult struct {
	isError          bool
	explicitExit     *int
	hasExit          bool
	exit             int
	denied           bool
	timedOut         bool
	cancelled        bool
	background       bool
	inProgress       bool
	ack              bool
	explicitDuration *int64
	tsMS             int64
	ts               string
}

type actionBuilder struct {
	sessionID  string
	sourcePath string
	subAgentID string
	diag       *sources.Diagnostics
	actions    []contract.ActionEvent
	seq        int
	callSeq    int
	toolCalls  int
	seenCalls  map[string]bool
	calls      map[string]actionMeta
	pending    map[string]pendingResult
	resultSeen map[string]bool
}

func (b *actionBuilder) addCall(name, rawCallID, rawInput, turnID string, tsMS int64, ts string) (string, bool) {
	b.callSeq++
	name = strings.TrimSpace(name)
	if name == "" {
		if b.diag != nil {
			b.diag.AddCount("malformed-tool-call", 1, "Letta Code tool call missing name skipped")
		}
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
	meta := actionMeta{tool: name, kind: kind, class: class, callID: callID, turnID: turnID, tsMS: tsMS}
	b.calls[key] = meta
	if ts == "" {
		ts = msToTS(tsMS)
	}
	if len(b.actions) < maxActions {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "messages", b.seq),
			SessionID:   b.sessionID,
			TurnID:      redact.Cap(redact.Text(turnID), 200),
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
	} else if b.diag != nil {
		b.diag.AddCount("parse-limit-reached", 1, "additional Letta Code actions skipped")
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(meta, key, pending)
	}
	return callID, true
}

func (b *actionBuilder) addResult(callID string, rr pendingResult) {
	callID = strings.TrimSpace(callID)
	if callID == "" {
		if b.diag != nil {
			b.diag.AddCount("malformed-tool-result", 1, "Letta Code tool result missing call id skipped")
		}
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen == nil {
		b.resultSeen = map[string]bool{}
	}
	if b.resultSeen[key] {
		return
	}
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
		if b.diag != nil {
			b.diag.AddCount("parse-limit-reached", 1, "additional Letta Code actions skipped")
		}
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
		TurnID:     redact.Cap(redact.Text(meta.turnID), 200),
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
	case rr.explicitExit != nil && *rr.explicitExit >= math.MinInt32 && *rr.explicitExit <= math.MaxInt32:
		v := *rr.explicitExit
		exitCode = &v
	case rr.denied:
		v := 1
		exitCode = &v
		action.Decision = "deny"
	case rr.timedOut || rr.cancelled || rr.background || rr.inProgress || rr.ack:
		exitCode = nil
	case meta.kind == "bash":
		if rr.hasExit && rr.exit >= math.MinInt32 && rr.exit <= math.MaxInt32 {
			v := rr.exit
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
		action.ExitCode = exitCode
	}
	if rr.explicitDuration != nil && *rr.explicitDuration >= 0 && *rr.explicitDuration <= maxDurationMS {
		v := *rr.explicitDuration
		action.DurationMS = &v
	} else if meta.tsMS > 0 && rr.tsMS > meta.tsMS {
		if ms := rr.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			action.DurationMS = &ms
		}
	}
	b.actions = append(b.actions, action)
	b.seq++
}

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
	switch lower {
	case "bash", "exec_command", "execcommand", "write_stdin", "writestdin",
		"kill_bash", "killbash", "bashoutput", "bash_output", "shell",
		"shell_command", "shellcommand", "local_shell", "local_shell_call":
		return "bash"
	case "web_search", "websearch", "webfetch", "web_fetch", "fetch_webpage",
		"fetch", "fetch_url", "fetchurl", "read_url_content", "x_search", "xsearch":
		return "web_fetch"
	case "handoff", "list_agents", "listagents", "send_agent_message", "sendagentmessage",
		"task", "agent", "subagent", "delegate", "spawn_agent":
		return "subagent_agent"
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
