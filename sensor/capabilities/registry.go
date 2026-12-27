// Package capabilities is the endpoint coverage registry. It records what
// Aperture can do for each supported agent without implying that a product
// name means every host or mode is covered. The same registry generates the
// coverage docs, server/dashboard matrix, CLI output, and checkin telemetry.
package capabilities

// SchemaVersion versions the generated coverage registry contract.
const SchemaVersion = 1

// Surface is one supported agent's declared endpoint capabilities.
type Surface struct {
	Agent          string            `json:"agent"`
	Forensic       bool              `json:"forensic"`
	LiveCapture    bool              `json:"liveCapture"`
	PreAction      bool              `json:"preAction"`
	Managed        bool              `json:"managed"`
	Enforcement    string            `json:"enforcement"` // trust-gated | none
	OS             []string          `json:"os"`
	OSVerification map[string]string `json:"osVerification"` // verified | partial | unverified
	Verification   string            `json:"verification"`   // verified | unverified
	Labels         []string          `json:"labels"`
	HookAdapter    string            `json:"hookAdapter,omitempty"`
	Adapters       []string          `json:"adapters,omitempty"`
	PathBundles    []string          `json:"pathBundles,omitempty"`
	Deferred       []string          `json:"deferred,omitempty"`
	Unsupported    []string          `json:"unsupported,omitempty"`
	TrustGates     []string          `json:"trustGates,omitempty"`
	Notes          []string          `json:"notes,omitempty"`
}

const (
	Verified   = "verified"
	Partial    = "partial"
	Unverified = "unverified"

	EnforcementTrustGated = "trust-gated"
	EnforcementNone       = "none"
)

// RegistryNotes are the shared coverage vocabulary/limits shown with docs
// and the dashboard matrix.
var RegistryNotes = []string{
	"Labels distinguish parser-backed forensic sources, live hook/OTLP capture, pre-action enforcement (enforceable but trust-gated), deferred planned capabilities, unsupported modes, and unverified hosts/paths.",
	"Pre-action enforcement is opt-in and trust-gated: explicit local hook install (or MDM staging), a 0600 local token file, loopback decision endpoint, and ML-DSA-65 signed policy. No raw bearer values are written into agent configs.",
	"OS verification is per-platform: verified means exercised on that OS, partial means directory/location observed but file-level behavior unprobed, unverified means not yet observed on a real host. Windows GUI paths remain unverified; WSL uses Linux path expansion and is not separately verified.",
	"SQLite-backed stores are read through bounded online-backup snapshots (or bounded read-only access for large stores) so live WAL stores read consistently without mutating app data. .zst compressed JSON/JSONL/task artifacts are decompressed with explicit compressed and decompressed size bounds.",
}

var allOS = []string{"darwin", "linux", "windows"}

var defaultTrustGates = []string{
	"explicit local hook install or MDM staging",
	"0600 local token file (no bearer token in agent config)",
	"loopback decision endpoint",
	"ML-DSA-65 signed policy bundle",
}

func defaultOSVerification() map[string]string {
	return map[string]string{"darwin": Verified, "linux": Verified, "windows": Unverified}
}

func verifiedHostOS(windows string) map[string]string {
	return map[string]string{"darwin": Verified, "linux": Verified, "windows": windows}
}

func surface(agent string, forensic, live, preAction, managed bool, verification string) Surface {
	enforcement := EnforcementNone
	if preAction {
		enforcement = EnforcementTrustGated
	}
	s := Surface{
		Agent:          agent,
		Forensic:       forensic,
		LiveCapture:    live,
		PreAction:      preAction,
		Managed:        managed,
		Enforcement:    enforcement,
		OS:             append([]string(nil), allOS...),
		OSVerification: defaultOSVerification(),
		Verification:   verification,
	}
	if preAction {
		s.TrustGates = append([]string(nil), defaultTrustGates...)
		if managed {
			s.TrustGates = append(s.TrustGates, "MDM staging only (no automatic deployment)")
		}
	}
	if !live {
		s.Unsupported = append(s.Unsupported, "live")
	}
	return s
}

func (s Surface) withOSVerification(v map[string]string) Surface {
	out := map[string]string{}
	for _, osName := range allOS {
		if value, ok := v[osName]; ok {
			out[osName] = value
		} else {
			out[osName] = Unverified
		}
	}
	s.OSVerification = out
	return s
}

func (s Surface) withHookAdapter(id string) Surface {
	s.HookAdapter = id
	return s
}

func (s Surface) withAdapters(ids ...string) Surface {
	s.Adapters = append([]string(nil), ids...)
	return s
}

func (s Surface) withPathBundles(bundles ...string) Surface {
	s.PathBundles = append([]string(nil), bundles...)
	return s
}

func (s Surface) withDeferred(features ...string) Surface {
	s.Deferred = append([]string(nil), features...)
	// Deferred live capture is not an unsupported mode.
	if len(s.Unsupported) == 1 && s.Unsupported[0] == "live" {
		s.Unsupported = nil
	}
	return s
}

func (s Surface) withUnsupported(features ...string) Surface {
	s.Unsupported = append([]string(nil), features...)
	return s
}

func (s Surface) withNotes(notes ...string) Surface {
	s.Notes = append([]string(nil), notes...)
	return s
}

func labelsFor(s Surface) []string {
	out := []string{}
	if s.Forensic {
		out = append(out, "parser-backed")
	}
	if s.LiveCapture {
		out = append(out, "live")
	}
	if s.PreAction {
		out = append(out, "enforceable")
	}
	if s.Enforcement == EnforcementTrustGated {
		out = append(out, "trust-gated")
	}
	if s.Managed {
		out = append(out, "managed")
	}
	if len(s.Deferred) > 0 {
		out = append(out, "deferred")
	}
	if len(s.Unsupported) > 0 {
		out = append(out, "unsupported")
	}
	if s.Verification == Unverified {
		out = append(out, "unverified")
	}
	switch s.OSVerification["windows"] {
	case Partial:
		out = append(out, "windows-partial")
	case Unverified:
		out = append(out, "windows-unverified")
	}
	return out
}

const claudeDesktopForensicNote = "Reads Claude Desktop Code-tab and Cowork manifests from claude-code-sessions and local-agent-mode-sessions with bounded recursive discovery, .zst/.zstd variants, symlink/non-regular refusal, and content-free diagnostics. Cowork manifests (vmProcessName/processName/initialMessage/systemPrompt or /sessions cwd) resolve working directories (local_<uuid> or UUID first-eight) for .claude/projects/<encoded-cwd>/<cliSessionId>.jsonl, sibling <cliSessionId>/subagents/agent-*.jsonl, and audit.jsonl fallback. Parses Claude Code-compatible JSONL user/assistant lines (user text/tool_result blocks, assistant text/thinking/tool_use blocks, Anthropic usage deduped by message id/request id with fullest-call semantics, toolUseResult envelopes with Bash code/interrupted/durationMs and Agent agentId/totalDurationMs) and audit Agent SDK-shaped lines with _audit_timestamp (synthetic/replay lines excluded; result usage is only an aggregate session_rollup fallback when no per-message usage turns exist and is never double-counted). Prompt-secret scanning is limited to genuine human user text in root Cowork sessions: main transcript user text blocks (complete <system-reminder>/local-command blocks stripped; command/interrupted/task-notification/synthetic prefixes excluded) and manifest initialMessage; images, assistant text/thinking, tool arguments' file contents/edit hunks/MCP arguments/subagent prompts, tool results and toolUseResult stdout/stderr, system/progress/file-history lines, audit result text, sidechain/subagent prompts, and raw JSONL payloads are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs and safe scalar inputs (Bash command, Read/Write/Edit/MultiEdit paths, Grep/Glob patterns, LS path, WebFetch URL, WebSearch query, Task description/subagent_type without prompt, AskUserQuestion question, MCP safe scalars; never file contents, edit hunks, or subagent prompts). Results pair by tool_use_id with structured exit code/duration or derived call-to-result durations; Bash outcomes preserve structured code and exit-code text fallback, foreground success 0, errored/denied results 1, and background/timeout/signal/interrupted acknowledgements invent no exit code. Sidechain lines in the main transcript are excluded; separate subagent files become child sessions with ParentSessionId/SubAgentId and their prompts are never scanned. Manifest-only and Code-tab metadata emit zero-token session_rollup shells. Malformed manifests/JSONL/usage/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics."

const rooFamilyForensicNote = "Reads shared Cline/Roo/Kilo/Zoo task directories (tasks/<id>/ with bounded .zst/.zstd variants and symlink/non-regular refusal) for api_conversation_history.json (legacy claude_messages.json), ui_messages.json, and history_item.json. Parses Anthropic-style API messages (user text blocks with <environment_details> stripping and <user_message> unwrapping, assistant tool_use blocks with object/JSON-string inputs, user tool_result blocks paired by tool_use_id; isSummary/isTruncationMarker/type:\"reasoning\" excluded) and UI api_req_started/api_req_finished text JSON plus legacy direct token fields (fresh input max(0, tokensIn-cacheWrites-cacheReads), apiProtocol provider when present). Prompt-secret scanning is limited to genuine human user text in root tasks (no parentTaskId and no child rootTaskId): API user text blocks, <user_message> inside tool_result only for paired ask_followup_question/execute_command calls, approval feedback JSON ({\"status\":\"approved\"|\"denied\",\"feedback\":...}), root history_item.task, UI say user_feedback always, and UI first say text only when no API history exists. Ask-followup questions, environment details, images, summaries/truncation markers, top-level reasoning/thinking/assistant text, tool results/outputs, and subagent prompts are never prompt-scanned or emitted. Tool uses become classified actions with native call IDs (execute_command to bash, read_file to read, write_to_file to write, apply_diff/edit/edit_file/search_replace/search_and_replace/apply_patch to edit, search_files/codebase_search to search, list_files to glob/search, new_task to agent, use_mcp_tool/access_mcp_resource/native mcp_* to mcp) with safe scalar inputs only (read_file path(s) including legacy files, tool file paths, apply_patch header path only, search regex/query, list path, MCP server/tool or resource URI without arguments, question, new_task mode only, mode_slug, artifact_id, slash command, skill name, image path, todo list, completion result; no file contents, edit hunks, patches, tool output, or subagent prompts). Results pair by tool_use_id with derived call-to-result durations when message timestamps allow; bash output exits use \"Exit code: N\" fallback, foreground success 0, errored/denied results 1, and running/timeout/signal/undefined acknowledgements invent no exit code. When API history has no tool actions, UI ask/say command, ask/say tool ClineSayTool JSON, and ask use_mcp_server provide call-only fallback actions with synthesized call IDs. Sessions without usage emit a zero-token session_rollup with the tool-call count (and last apiProtocol provider when present). history_item.json parentTaskId/rootTaskId lineage supplies ParentSessionId/SubAgentId (including action SubAgentId); child tasks never have prompts scanned. Malformed JSON/messages/usage/history, compressed/read failures, symlink refusals, and task/session/message/action/turn limits emit content-free diagnostics. Windows paths unverified."

// surfaces is the single source for local inventory, generated coverage
// documentation and shared contract, checkin telemetry, and the server /
// dashboard coverage matrix.
var surfaces = []Surface{
	surface("claude-code", true, true, true, true, Verified).
		withOSVerification(verifiedHostOS(Unverified)).
		withHookAdapter("claude").
		withAdapters("claude-code").
		withPathBundles("claude-code.projects", "claude-code.history", "claude-code.settings", "claude-code.todos").
		withNotes("Windows CLI paths are documented but not yet probed on a real host."),
	surface("claude-desktop", true, false, false, false, Unverified).
		withAdapters("claude-desktop").
		withPathBundles("claude-desktop.sessions", "claude-desktop.config").
		withUnsupported("live").
		withNotes(claudeDesktopForensicNote + " Code-tab manifests under claude-code-sessions (and legacy local-agent-mode-sessions) emit zero-token metadata shells with model/branch metadata; their conversation transcripts are read by the claude-code adapter to avoid double counting, so Code-tab manifests are not prompt-scanned. Windows GUI paths unverified."),
	surface("claude-cowork", true, false, false, false, Unverified).
		withAdapters("claude-desktop").
		withPathBundles("claude-cowork.sessions").
		withUnsupported("live").
		withNotes(claudeDesktopForensicNote + " Cowork audit.jsonl fallback is read as recorded; its HMAC chain is not verified. Windows GUI/VM store paths unverified."),
	surface("codex", true, true, true, true, Verified).
		withOSVerification(verifiedHostOS(Partial)).
		withHookAdapter("codex").
		withAdapters("codex").
		withPathBundles("codex.sessions", "codex.history", "codex.config").
		withNotes("Windows home dotdir verified; session/config files require an authenticated run. User hooks require host trust review; managed system hooks.json is trusted by policy and uses onFailure:block."),
	surface("cursor", true, true, true, true, Unverified).
		withHookAdapter("cursor").
		withAdapters("cursor").
		withPathBundles("cursor.aiTracking", "cursor.globalStorage", "cursor.mcp").
		withNotes("Reads Cursor IDE globalStorage state.vscdb cursorDiskKV composerData:<uuid> spines and bubbleId:<composer>:<bubble> bodies through bounded WAL-safe sqlitesafe snapshots; safe-keyed range scans and SQL length filters bound huge stores, symlink/non-regular databases are refused, and missing schema/store errors emit content-free diagnostics. Composer fullConversationHeadersOnly is authoritative for message order (legacy inline conversation arrays/maps supported as fallback), subagentInfo.parentComposerId becomes ParentSessionId/SubAgentId lineage, gitWorktree/createdOnBranch supplies GitBranch, and titles/summaries/workspace URIs are never emitted. User bubble text is prompt-scanned only for genuine human root-session prompts (attachments/context, richText, images, hidden/tool/thinking bubbles, and subagent prompts excluded); assistant text, thinking, tool arguments/rawArgs/params, results/diffs/output, and raw JSON are never prompt-scanned or emitted as prompts. Assistant response bubbles emit zero-cache turns with per-bubble or composer model provider/slug inference and tokenCount inputTokens/outputTokens (sparse zeros remain zero; no cache counters invented); thinking/tool-only bubbles emit actions instead of model turns, and sessions without turns emit a zero-token session_rollup with tool-call count. toolFormerData calls become classified actions with native call IDs and safe scalar inputs only (commands, paths, queries/patterns/URLs/names; file contents, edit hunks/diffs, patches, prompts, and tool output excluded), paired call/result actions by call ID with structured exitCode/exitCodeV2, bash foreground completed 0 / errors+rejections 1 / exit-code text fallback, no invented exit codes for cancelled/timeout/background acknowledgements, and durations derived only from explicit timingInfo bounds. Windows IDE globalStorage path unverified."),
	surface("cursor-cli", true, true, true, false, Unverified).
		withHookAdapter("cursor").
		withAdapters("cursor-cli").
		withPathBundles("cursor.chats").
		withNotes("Reads the SQLite chat store; shares the Cursor hook adapter (~/.cursor/hooks.json, also honoring project .cursor/hooks.json) with the IDE. Cursor CLI honors preToolUse tool gating and native permission deny responses; headless -p runs currently skip beforeSubmitPrompt, so prompt-secret prevention is not claimed in headless mode. Windows paths unverified."),
	surface("opencode", true, true, true, false, Verified).
		withOSVerification(verifiedHostOS(Partial)).
		withHookAdapter("opencode").
		withAdapters("opencode").
		withPathBundles("opencode.db", "opencode.storage", "opencode.config").
		withNotes("Windows XDG-style directories verified; SQLite session files not probed."),
	surface("gemini-cli", true, true, true, true, Verified).
		withOSVerification(verifiedHostOS(Partial)).
		withHookAdapter("gemini").
		withAdapters("gemini-cli").
		withPathBundles("gemini-cli.chats", "gemini-cli.settings").
		withNotes("Windows home dotdir verified. Host hook crash/timeout is upstream fail-open; generated hook exits 2 on errors."),
	surface("copilot-cli", true, true, true, true, Verified).
		withOSVerification(verifiedHostOS(Partial)).
		withHookAdapter("copilot").
		withAdapters("copilot-cli").
		withPathBundles("copilot-cli.sessions", "copilot-cli.mcp").
		withNotes("Reads GitHub Copilot CLI session event logs under ${COPILOT_HOME:-~/.copilot}/session-state (<session-id>/events.jsonl plus rotated events.*.jsonl/.jsonl.zst parts and legacy flat <session-id>.jsonl) with symlink/non-regular refusal and content-free diagnostics. Parses session.start format version (future versions refused), startTime/context branch/repository, session.resume/model_change/turn_start model updates, assistant.message toolRequests deduped against tool.execution_start/tool.user_requested, and tool.execution_complete pairing by toolCallId; tool actions preserve native ToolNames/IDs with safe scalar inputs only (commands, workdirs, paths, URLs/queries/patterns/names; file contents, patches/diffs, prompts, and tool output excluded), structured shellExecution/shell_exit/terminal exit codes and in-memory exit-code text fallback, shell foreground success 0, errors/denied/rejected 1, no invented exit codes for cancelled/background/timeout acknowledgements, and durations from explicit start/complete timestamps. Prompt-secret scanning is limited to genuine human root user.message content (source absent/user, not autopilot continuation, runtime-notice prefixes excluded); transformedContent, attachments, skill/agent/command/schedule/autopilot sources, assistant text/reasoning, system messages, tool arguments, and tool outputs are never prompt-scanned or emitted. session.usage_record per-call usage is deduped by accounting source+usage id/apiCallId/event id and emits turns with fresh input = inputTokens - cacheRead - cacheWrite (clamped), cache read/write preserved, reasoningTokens never double-added; fallback order is last cumulative session.shutdown modelMetrics snapshot (never double-counted), assistant.message.outputTokens fallback turns, then zero-token session_rollup with tool-call count. Rotated-log checkpoint replays, ephemeral records, and duplicate event IDs are skipped. Subagent-tagged events (top-level agentId) become child sessions with ParentSessionId/SubAgentId lineage (child actions carry SubAgentId) and child prompts are never scanned. Malformed JSONL/events, unsupported versions, read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows home + runtime cache dirs verified; session files not probed on a real Windows host."),
	surface("vscode", true, true, true, true, Unverified).
		withHookAdapter("copilot").
		withAdapters("vscode").
		withPathBundles("vscode.workspaceStorage").
		withNotes("Copilot Chat shares the Copilot hook adapter; editor globalStorage Windows paths unverified."),
	surface("cline", true, true, true, false, Unverified).
		withHookAdapter("cline-ide").
		withAdapters("roo-family").
		withPathBundles("cline-ext.tasks").
		withNotes(rooFamilyForensicNote + " Live PreToolUse + UserPromptSubmit hooks via extensionless executable files in ~/Documents/Cline/Hooks/ (enable Hooks in Cline settings; workspace .clinerules/hooks/ hooks run alongside); host documents Cline hooks as Unix/macOS only, Windows unsupported; PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design."),
	surface("roo", true, false, false, false, Unverified).
		withAdapters("roo-family").
		withPathBundles("roo-ext.tasks").
		withUnsupported("live").
		withNotes(rooFamilyForensicNote + " No live hook adapter is claimed for Roo."),
	surface("cline-standalone", true, true, true, false, Unverified).
		withHookAdapter("cline").
		withAdapters("roo-family").
		withPathBundles("cline-standalone.tasks").
		withNotes(rooFamilyForensicNote + " Standalone Cline CLI tasks plus live PreToolUse + UserPromptSubmit hooks; global hook scripts at ~/.cline/hooks return cancel/errorMessage JSON."),
	surface("kilo", true, true, true, false, Unverified).
		withHookAdapter("kilo").
		withAdapters("roo-family").
		withPathBundles("kilo-ext.tasks").
		withNotes(rooFamilyForensicNote + " Live tool.execute.before plugin at ~/.config/kilo/plugin/aperture-policy.ts (auto-loaded by Kilo CLI and VS Code extension via Bun) fails closed on deny/hold/unreachable. Host chat.message cannot reliably block prompts, so prompt-secret prevention is not claimed. Windows paths unverified."),
	surface("goose", true, true, true, false, Unverified).
		withHookAdapter("goose").
		withAdapters("goose").
		withPathBundles("goose.sessions").
		withNotes("Reads SQLite sessions.db (authoritative) and legacy per-session JSONL; live PreToolUse hook plugin under ~/.agents/plugins/aperture-policy; host UserPromptSubmit is observation-only so prompt-secret blocking is unavailable. Windows desktop paths unverified."),
	surface("zed", true, false, false, false, Unverified).
		withAdapters("zed").
		withPathBundles("zed.threads").
		withUnsupported("live").
		withNotes("Reads Zed agent-panel threads from the threads SQLite store via bounded WAL-safe snapshots with dynamic columns (id, updated_at, created_at, parent_id, data_type, data; summary/folder_paths ignored). Decodes bounded zstd or plain JSON thread blobs across current DbThread 0.3.0/SharedThread 1.0.0 messages (User/Agent/Resume/Compaction, UserMessageContent text/mention/image, AgentMessageContent text/thinking/redacted thinking/tool use with tool_results) and legacy 0.2.0/0.1.0/pre-version segments/text/tool_uses/tool_results shapes; future versions are refused. Prompt-secret scanning is limited to genuine human user text in root sessions (no parent_id/subagent_context parent/depth): current UserMessageContent::Text parts and legacy non-hidden user text/segments only. Mentions (attached files, symbols, rules, threads, diffs, URLs, skills), images, compaction summaries/provider-native compaction, Resume markers, system/thinking/assistant text, tool argument contents (write content, edit hunks, agent/thread prompts), tool results/outputs, draft prompts, detailed summaries, project snapshots, sandbox grants, and raw JSON/DB payloads are never prompt-scanned or emitted as prompt text. Tool uses become classified actions with native call IDs (terminal/sandboxed_terminal to bash, edit_file/write_file/read_file, grep/find_path/list_directory, search_web/fetch to egress fetch, spawn_agent to agent, create_thread/ask_user/skill/diagnostics/apply_code_action/rename_symbol/path operations and MCP mcp: names); built-in inputs reduce to scalar command/path/query/url/pattern/label/title/question inputs without file contents or subagent/thread prompts. Results pair by tool_use_id and parse terminal output failed-with-exit-code text or structured exit_code fallback; foreground terminal success emits exit 0, errored results exit 1, and timeout/user-stopped/unexpected-termination acknowledgements invent no exit code; no per-message timestamps or tool durations exist, so turns/actions use updated_at fallback and no durations are invented. Request token usage maps (current) or legacy arrays become turns preserving fresh input plus cache read/creation counters (Zed input excludes cache) with per-request tool-call counts; cumulative_token_usage remainder tops up to the exact total without double-counting, and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Subagent child threads carry SubAgentId/ParentSessionId from row parent_id or subagent_context and their prompts are never scanned. Malformed JSON/messages/usage/timestamps, unsupported versions, and zstd/read failures emit content-free diagnostics. Windows GUI paths unverified; no live hook adapter is claimed."),
	surface("qwen-code", true, true, true, true, Unverified).
		withHookAdapter("qwen").
		withAdapters("qwen-code").
		withPathBundles("qwen-code.chats").
		withNotes("Reads Qwen Code ChatRecord JSONL under ${QWEN_HOME:-~/.qwen}/projects/<sanitized-cwd> (chats/*.jsonl, chats/archive/*.jsonl, subagents/<parentSessionId>/agent-<agentId>.jsonl) and legacy tmp/*/chats/*.jsonl with bounded chat/archive/subagent traversal, sidecar *.ledger.jsonl/runtime/title exclusion, symlink/non-regular refusal, and content-free diagnostics. Parses ChatRecord records (uuid/parentUuid/sessionId/timestamp/type/subtype/gitBranch/message/usageMetadata/model/toolCallResult; future-unknown subtypes tolerated; system records ignored) with visible non-thought user text parts prompt-scanned only in lineage-free root sessions (thought/inlineData/fileData parts, tool_result functionResponse records, assistant text, tool arguments, tool outputs, system compression/telemetry records, and subagent prompts never scanned or emitted). Assistant usageMetadata emits turns preserving Gemini/Qwen semantics (fresh input = promptTokenCount - cachedContentTokenCount clamped; output = candidatesTokenCount + thoughtsTokenCount; cacheRead = cachedContentTokenCount; no invented cache writes) with model/provider inference and per-record functionCall counts. functionCall parts become classified actions with native call IDs and safe scalar inputs only (commands, paths, URLs, queries/patterns/names; file contents, edit hunks, patches, prompts, and output excluded), paired with tool_result functionResponse parts via toolCallResult.callId, functionResponse id, tool-name/order fallback, and toolCallResult metadata (status/durationMs/error/resultDisplay never emitted except exit parsing); structured exit codes and shell/prefix exit-code text fallback parsed in memory, foreground success 0, error/failed/denied results 1, cancelled/background/timeout acknowledgements invent no exit code, explicit durationMs preserved and durations otherwise derived only from explicit call/result record timestamps. Subagent files become child sessions with ParentSessionId/SubAgentId lineage (child action SubAgentId) and child prompts are never scanned. Sessions without usage emit zero-token session_rollup with tool-call count. Malformed JSONL/records, read failures, symlink refusals, and parse limits emit content-free diagnostics. Live hooks and managed staging delivered; host fixture verification still pending."),
	surface("kiro", true, true, true, false, Unverified).
		withHookAdapter("kiro").
		withAdapters("kiro").
		withPathBundles("kiro.sessions").
		withNotes("Reads Kiro IDE workspace-sessions/<base64-workspace>/ session JSON documents and sibling sessions.json indexes (dateCreated epoch-ms string/workspaceDirectory) plus execution docs under sibling kiro.kiroagent/<profile>/<dir>/<execution-hash> (executionId/chatSessionId/startTime/endTime/status/actions) with bounded traversal, symlink/non-regular refusal, and content-free diagnostics. Parses selectedModel with provider inference into zero-token assistant history turns (executionId links supply per-turn timestamps and tool-call counts; Kiro IDE persists no token counters locally and execution usageSummary credits are never converted to tokens); sessions without assistant entries emit a zero-token session_rollup. Prompt-secret scanning is limited to visible non-image text blocks (or string content) of user history entries; editorState/contextItems, promptLogs completions, assistant content, execution input prompt replays, tool arguments' file contents/edit hunks, tool outputs, subagent reports, and raw JSON are never scanned or emitted. Execution actions become classified actions with native action IDs and safe scalar inputs only (runCommand command, readFiles/readCode path(s), create/replace path, invokeSubAgent description/name without prompt; file contents/diffs/prompts/outputs excluded), with call-only actions for Pending/Accepted/Running states and paired call/results for terminal states with structured output exitCode/exit_code or in-memory exit-code text fallback, shell foreground success 0, failed/error/denied/rejected 1, cancelled/background/timeout acknowledgements without invented exit codes, and durations from explicit emittedAt/endTime timestamps. Sub-agent actions tagged with subExecutionId become child sessions with ParentSessionId/SubAgentId lineage (child action SubAgentId). Malformed session/execution JSON, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via ~/.kiro/hooks/aperture-policy.json; PreToolUse fails closed on errors and UserPromptSubmit prompt-secret prevention fails open on outage by design. Windows GUI paths unverified."),
	surface("openhands", true, true, true, false, Unverified).
		withHookAdapter("openhands").
		withAdapters("openhands").
		withPathBundles("openhands.conversations").
		withNotes("Reads OpenHands event-sourced conversation directories under ~/.openhands/conversations/<id>/events/*.json(.zst) via filename-sequence ordering, bounded reads, symlink/non-regular refusal, and content-free diagnostics. Parses MessageEvent prompt text only for genuine human source=user content (agent/environment/synthetic framework messages, images/attachments, system prompts, condensation summaries, thoughts/reasoning, and raw JSON never prompt-scanned or emitted), ActionEvent tool calls (TerminalAction -> bash command, FileEditorAction -> read/write/edit path only with file_text/old_str/new_str excluded, MCPToolAction -> safe server/tool names, DelegateAction -> agent, Think/Finish/TaskTracker actions ignored) into classified actions with native call IDs and safe scalar inputs only, ObservationEvent / UserRejectObservation / AgentErrorEvent pairing by tool_call_id/action_id/tool_name with structured observation/metadata/extras exit codes, in-memory exit-code text fallback, foreground shell success 0, errors/denials/rejections 1, timeout/cancelled acknowledgements without invented exit codes, and durations derived only from explicit action/observation timestamps; observation outputs are never emitted. ConversationStateUpdateEvent usage_to_metrics.<component> token_usages (or the latest event llm_metrics snapshot, else accumulated_token_usage rollup) become turns preserving prompt/completion/cache read/cache write counters with fresh input = prompt_tokens - cache_read_tokens - cache_write_tokens clamped and reasoning_tokens never double-added; sessions without metrics emit zero-token session_rollup with tool-call count. Naive UTC event timestamps normalize to RFC3339; malformed JSON events, read failures, symlink refusals, and parse limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via ~/.openhands/hooks.json (project .openhands/hooks.json takes precedence when present); PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design. Windows paths unverified."),
	surface("continue", true, false, false, false, Unverified).
		withAdapters("continue").
		withPathBundles("continue.sessions").
		withUnsupported("live").
		withNotes("Reads Continue local chat sessions under ${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions/<session-id>.json with bounded .json.zst/.json.zstd compressed variants and the sessions.json metadata index (dateCreated epoch-ms string supplies the start bound; session file mtime supplies the end bound and event fallback timestamp because Continue persists no per-message timestamps or tool durations). Parses user/assistant/thinking/system/tool history items with string or text/imageUrl content parts, assistant toolCalls and toolCallStates (status/output/parsedArgs) plus legacy standalone tool messages. Compaction items carrying conversationSummary and Continue's synthetic post-compaction user turn \"continue\" are excluded. Prompt-secret scanning is limited to visible human user text in lineage-free root sessions: images, contextItems, editorState duplicates, promptLogs, system/thinking roles, assistant text/reasoning, compaction summaries, synthetic continuation turns, tool arguments' file contents/edit hunks, tool results/outputs, and raw JSON payloads are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with call IDs (Bash/Read/Write/Edit/MultiEdit/Fetch/Search/List/AskQuestion/Skills/Diff/Checklist/CheckBackgroundJob/Exit/ReportFailure/UploadArtifact/Subagent/Status and MCP identities); completed toolCallStates (done/errored/canceled) pair call/result actions, generated/generating/calling states emit call-only actions, and standalone tool messages pair results by call ID with deduplication against toolCallStates. Bash output text supplies exit-code fallback from \"Command failed with exit code N\" and \"Error (exit code N):\" forms, foreground successes emit exit 0, errored/canceled results emit exit 1, background/timeout acknowledgements invent no exit code, and no durations are invented. Assistant usage turns are preferred when present, preserving fresh input plus cache read/write counters and per-message tool-call counts (Continue normalized/Anthropic-shaped cache details are separate from promptTokens and not subtracted; standard OpenAI cached_tokens-only details are subtracted from prompt_tokens); cumulative session usage is only an aggregate session_rollup fallback (never double-counted), and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Model metadata comes from per-message usage or chatModelTitle with provider inference. Continue does not persist session parent/subagent lineage or subagent conversations: Subagent tool calls emit agent actions only. Symlinked/non-regular roots, index, and session artifacts are refused; malformed JSON/index/history items and compressed/read failures emit content-free diagnostics. Upstream Continue contains a Claude-Code-compatible hook subsystem in extensions/cli/src/hooks/, but its firePreToolUse/fireUserPromptSubmit functions have no callers in Continue's tool or prompt execution paths and are not fired by the current host, so live capture/pre-action is unsupported and not claimed. Windows paths unverified."),
	surface("amp", true, true, true, false, Unverified).
		withHookAdapter("amp").
		withAdapters("amp").
		withPathBundles("amp.threads").
		withNotes("Reads Amp local thread JSON documents under ${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads} (Windows localappdata/appdata amp/threads; bounded .json/.json.zst/.json.zstd variants, symlink/non-regular refusal, content-free diagnostics). Parses Anthropic-style message content blocks across legacy/current schema eras: user text (genuine human prompt-secret scanning only in messages that are not tool-result carriers), tool_result blocks paired by toolUseID with preceding assistant tool_use blocks, thinking/redacted-thinking/image blocks excluded, legacy string content fallback, env.initial.trees[0].repository.ref GitBranch (titles/env/raw JSON never emitted), and relationships[] handoff/fork child role ParentSessionId lineage. Assistant usage preserves stored inputTokens/outputTokens/cacheReadInputTokens/cacheCreationInputTokens without totalInputTokens splitting or invented cache buckets plus per-turn tool-call counts and model/provider inference; usageLedger.events is only an aggregate fallback when assistant messages carry no usage (never double-counted), and sessions without usage emit a zero-token session_rollup with tool-call count. tool_use blocks become classified actions with native call IDs and safe scalar inputs only (commands, workdirs, paths, patterns/queries/URLs/names; file contents, edit hunks, prompts, and tool output excluded), with call IDs/kind/class pairing results; structured exitCode/exitCodeV2 preserved, bash foreground completed 0 / error+rejected 1 / exit-code text fallback, cancelled/timeout/background acknowledgements invent no exit code, and durations derived only when call/result messages both have explicit timestamps. Malformed JSON/messages, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Live tool.call + agent.start hooks remain via ~/.config/amp/plugins/aperture-policy.ts (executed by Bun; reload configuration after install/removal; project .amp/plugins/ with the same filename takes precedence when present); tool.call rejects fail closed and agent.start prompt-secret blocking cancels the turn and fails open on outage by design. Windows paths unverified."),
	surface("lmstudio", true, false, false, false, Unverified).
		withAdapters("lmstudio").
		withPathBundles("lmstudio.conversations").
		withUnsupported("live").
		withNotes("Reads LM Studio local conversations from ~/.lmstudio/conversations and legacy ~/.cache/lm-studio/conversations recursively (bounded depth/file limits, .json/.json.zst/.json.zstd variants, symlink/non-regular refusal, content-free diagnostics). Current documents select messages[].versions[currentlySelected] with legacy flat {role,content} fallback. Prompt-secret scanning is limited to genuine human user text blocks in the selected version (text blocks/string content in user messages); file/image references, preprocessed context copies, systemPrompt, chat titles, thinking steps, assistant text, inline structural/channel markers, and tool blocks/outputs are never prompt-scanned or emitted. Assistant multiStep genInfo.stats promptTokensCount/predictedTokensCount become per-assistant usage turns with model slug and per-turn tool-call counts (no per-message timestamps exist, so turns/actions use top-level createdAt/lastMessagedAt bounds with file mtime fallback; no durations are invented); sessions without usage emit a zero-token session_rollup with total tool-call count. Defensive plugin/tool content blocks become classified actions with native/synthesized call IDs and safe scalar inputs only (commands, paths, URLs, queries/patterns/names; file contents, prompts, and tool outputs excluded), paired results by call ID with structured exit codes/durations or Bash text exit-code fallback, foreground success 0, errors 1, and canceled/timeout/interrupted acknowledgements without invented exit codes. Malformed JSON/messages/usage/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows paths unverified; no live hook adapter is claimed."),
	surface("aider", true, false, false, false, Unverified).
		withAdapters("aider").
		withPathBundles("aider.analytics").
		withUnsupported("live").
		withNotes("Reads Aider's opt-in analytics JSONL at ${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl} with symlink/non-regular refusal and content-free diagnostics. Groups events by process lifecycle (launched/cli session/gui session/message_send/exit) into sessions with launch/exit bounds, dropping empty launches and supporting per-turn model changes; logs without lifecycle markers fall back to legacy hourly per-model buckets. message_send events emit zero-cache usage turns with main_model provider/slug inference and prompt_tokens/completion_tokens counters; total_tokens-only records are never split into invented counters and cost/total_cost metadata is ignored. command_run shell events become call-only Bash command.exec actions with empty input because Aider does not record command text, with no invented exit codes or durations. The analytics log intentionally contains no prompt text, file contents, or shell arguments, so prompt-secret scanning does not apply; chat/input history defaults are project-local and LLM history is raw opt-in dumps, neither of which is parsed. Malformed JSONL lines/events, symlink refusals, read errors, and parse limits emit content-free diagnostics. Windows paths unverified; no live hook adapter is claimed."),
	surface("warp", true, false, false, false, Unverified).
		withAdapters("warp").
		withPathBundles("warp.sqlite").
		withUnsupported("live").
		withNotes("Reads Warp desktop agent stores from the macOS app-group container (~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-*/warp.sqlite), platform variants for Preview/Dev/Local/Oss and Linux state/Windows data roots, plus legacy paths, through bounded WAL-safe sqlitesafe snapshots with dynamic-column schema drift handling and symlink/non-regular refusal. Assembles sessions from agent_conversations (conversation_data, summary, last_modified_at), ai_queries (conversation_id, exchange_id, start_ts, input, model_id), and blocks linked via ai_metadata.conversation_id or agent_view_visibility origin_conversation_id. Parses parent_conversation_id lineage (ParentSessionId/SubAgentId and child action SubAgentId), legacy conversation_data.messages arrays, summary.initial_query, and Query.text values inside the ai_queries input JSON array; Query.context/referenced_attachments, server_conversation_token, titles, terminal command output, total-only token_usage/credits/context/tool metadata (no input/output/cache buckets are invented), and child conversation prompts are never prompt-scanned or emitted. Prompt-secret scanning is limited to genuine human prompt text in root sessions. Linked blocks become bash call/result actions with ANSI-stripped commands, safe redacted inputs, exit codes (background commands without invented exit codes), and derived start-to-completed durations; terminal-context blocks and the unlinked commands table are not attributed to agent sessions. Naive SQLite timestamps parse as UTC; sessions emit query turns (provider warp, model slug, zero token buckets) or a zero-token session_rollup with linked tool-call count. Malformed conversation/query/block JSON, symlink refusals, missing schema, and parse limits emit content-free diagnostics. Windows/Linux GUI paths unverified; no live hook adapter is claimed."),
	surface("chatgpt-desktop", true, false, false, false, Unverified).
		withAdapters("chatgpt-desktop").
		withPathBundles("chatgpt-desktop.conversations", "chatgpt-desktop.catalog").
		withUnsupported("live").
		withNotes("Reads the current bundled-app catalog ~/.codex/sqlite/codex-dev.db local_thread_catalog rows with source_kind='chatgpt' through bounded WAL-safe sqlitesafe snapshots with dynamic columns; these sign-in list snapshots carry conversation id and server created/updated epochs but no local transcript, so they become zero-token shell sessions and titles/host ids/cwd/origin metadata are never emitted. Also reads legacy conversations-* caches under ~/Library/Application Support/com.openai.chat, OpenAI/Atlas, XDG config, and Windows appdata/previous MSIX package paths: plaintext v1 JSON files support tree mapping (active branch reconstructed from current_node parent pointers, abandoning edited branches) and flat messages arrays, emitting zero-token assistant turns with model slug metadata (ChatGPT desktop persists no local token usage) and classified tool-call actions (recipient python/browser/dalle normalized; safe empty inputs only; never code/arguments/output) paired with role=tool execution_output results by call id with derived call-to-result durations and no invented exit codes. Prompt-secret scanning is limited to visible human user text on the active branch (role=user, recipient all/empty, content_type text/multimodal_text, non-hidden, string text parts only): system primers, hidden/synthetic user messages, image/attachment parts, titles, assistant text/thoughts, tool code/output, and raw JSON are never prompt-scanned or emitted. Encrypted conversations-v2-*/v3-* .data blobs and other opaque files become presence+mtime inventory shells without decryption or reading; symlinked/non-regular roots/dirs/files/catalog DBs are refused and malformed JSON/messages/catalog rows, missing schema, and parse limits emit content-free diagnostics. Windows/Linux GUI paths unverified; no live hook adapter is claimed."),
	surface("windsurf", true, true, true, true, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("windsurf").
		withAdapters("windsurf").
		withPathBundles("windsurf.transcripts").
		withNotes("Reads ~/.windsurf/transcripts/<trajectory-id>.jsonl (and ~/.codeium/windsurf/transcripts fallback) JSONL written by the post_cascade_response_with_transcript hook, parsing user_input prompts for prompt-secret scanning, code_action path writes, planner_response tool_calls arrays, and generic command/file/search/web/MCP/tool step records into classified actions with call IDs, exit codes, derived durations, optional step timestamps, and model metadata. Planner responses, file contents, command output, search results, and rules are never emitted; per-session rollup turn (transcript carries no verified token counters). Encrypted ~/.codeium/windsurf/cascade/*.pb trajectories and state.vscdb are not decoded; transcript output requires the transcript hook to be configured. Live Cascade hooks (PreToolUse + pre_user_prompt continue/deny via exit code 2; endpoint failures exit 2) and managed staging available; pre_user_prompt secret prevention fails open on endpoint outage by design. Windows paths unverified."),
	surface("kimi-code", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("kimi").
		withAdapters("kimi-code").
		withPathBundles("kimi-code.state").
		withNotes("Reads ~/.kimi-code (or KIMI_CODE_HOME) sessions/<workspaceId>/<sessionId>/ state.json metadata and per-agent agents/<agentId>/wire.jsonl journals (plus legacy root wire.jsonl/subagents layout and imported_sessions): turn.prompt/context.append_message user prompts, context.append_loop_event tool.call/tool.result/step.end events, usage.record fallback tokens, assistant toolCalls (including v1.0 nested function toolCalls), step usage turns with provider/model and cache tokens, forkedFrom/custom parent_session_id lineage, subagent actions marked with SubAgentID, and content-free diagnostics. Prompt-secret scanning is limited to human-origin prompts from the main agent (injected/system/custom/subagent prompts, reasoning, tool results, and shell output excluded). Live PreToolUse + UserPromptSubmit hooks via ~/.kimi-code/config.toml; host hook timeouts/crashes fail open by design (generated PreToolUse exits 2 on deny/hold/unreachable errors; prompt-secret hook fails open on outage). Windows paths unverified."),
	surface("pi", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("pi").
		withAdapters("pi").
		withPathBundles("pi.sessions").
		withNotes("Reads per-session JSONL transcripts under ~/.pi/agent/sessions (session headers, model_change, message text/toolCall/usage, toolResult usage, bashExecution, parentSession lineage); global extension under ~/.pi/agent/extensions gates tool_call and input prompts; tool handler failures fail closed while prompt-secret checks fail open on outage by design. Windows paths unverified."),
	surface("openclaw", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("openclaw").
		withAdapters("openclaw").
		withPathBundles("openclaw.state").
		withNotes("Reads per-agent SQLite transcript stores (~/.openclaw/agents/<agentId>/agent/openclaw-agent.sqlite via OPENCLAW_STATE_DIR/OPENCLAW_HOME or legacy ~/.clawdbot) through bounded WAL-safe snapshots with dynamic columns, including event_zstd payloads, plus legacy/archived JSONL transcripts under agents/<agentId>/sessions (active .jsonl and .deleted/.reset/.bak archives, optionally .zst) and the older flat sessions directory: session headers/lineage, model_change events, usage turns, toolCall/toolResult/bashExecution actions with tool-call ids, exit codes and durations, and content-free diagnostics. Prompt-secret scanning is limited to visible human user prompt text (synthetic/internal/inter-session/runtime-context/custom messages, summaries, reasoning, tool results, and shell output excluded). Native before_tool_call + before_agent_run plugin under ~/.openclaw/extensions/aperture-policy; prompt blocking requires conversation-access approval and fails open on outage by design. Enable/reload when an allowlist is configured. Windows paths unverified."),
	surface("factory-droid", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("droid").
		withAdapters("factory-droid").
		withPathBundles("factory-droid.sessions").
		withNotes("Reads ~/.factory/sessions (FACTORY_HOME / FACTORY_HOME_OVERRIDE) per-project and legacy flat JSONL transcripts plus sibling <sessionId>.settings.json usage: session_start headers with parent/callingSessionId lineage, message records with text/thinking/tool_use/tool_result blocks, Execute/Script/Create/Read/Edit/LS tool classification, paired tool calls/results with call IDs and derived durations, cumulative tokenUsage rollups (input/output/cache read/cache write) with model/provider metadata, and content-free diagnostics for malformed JSONL/headers/settings. Prompt-secret scanning is limited to human user prompts (tool results, hidden user_only/llm_only messages, system reminders, and subagent task prompts excluded; assistant reasoning and tool output never emitted). Live PreToolUse + UserPromptSubmit hooks via ~/.factory/hooks.json; PreToolUse uses onFailure:block and UserPromptSubmit prompt-secret prevention fails open on outage by design. Windows paths unverified."),
	surface("crush", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("crush").
		withAdapters("crush").
		withPathBundles("crush.projects").
		withNotes("Reads per-project SQLite crush.db stores discovered through the global projects.json registry (XDG/CRUSH_GLOBAL_DATA data home, ~/.local/share/crush, %LOCALAPPDATA%/crush on Windows): session usage rollups, parent_session_id lineage, message parts text/reasoning/tool_call/tool_result/shell_command mapped to tool/shell actions with outcomes, exit codes, durations, and content-free diagnostics; schema drift handled by dynamic column discovery and live WAL stores via bounded snapshots. Prompt-secret scanning is limited to visible user prompt text (hidden/context/summary/subagent/tool/reasoning/shell output excluded). Live PreToolUse hooks via ~/.config/crush/crush.json flat hook entries with on_error:deny; generated command exits 2 on deny/hold/unreachable (fail closed). Crush has no synchronous prompt-submit hook, so prompt-secret prevention is not claimed. Windows paths unverified."),
	surface("auggie", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("auggie").
		withAdapters("auggie").
		withPathBundles("auggie.sessions-v2", "auggie.sessions").
		withNotes("Reads Auggie 1.x Pi-format session tree JSONL transcripts under ~/.augment/sessions-v2 (AUGGIE_CODING_AGENT_DIR / AUGMENT_HOME) reusing the Pi session parser with the auggie slug: headers, parentSession lineage, model changes, user/assistant/toolResult/bashExecution messages, usage turns, tool-call actions, and prompt-secret scanning limited to user text. Also reads Auggie 0.x legacy ~/.augment/sessions/<id>.json conversations: session metadata/lineage, chatHistory exchanges, response_nodes tool_use/token_usage and request_nodes tool_result_node pairing (launch-process/view/str-replace-editor/save-file/codebase-retrieval classification), per-exchange usage turns with cache tokens, derived result durations, and content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning covers legacy request_message and 1.x user text only; thinking, tool results, and shell output are excluded. Live PreToolUse hooks in user-level ~/.augment/settings.json (nested matcher groups; timeout in milliseconds; matcher .* also covers MCP tools; system/project settings can add more hooks); host hook timeout/crash is fail-open but the generated command exits 2 on deny/hold/unreachable. PromptSubmit runs in background and cannot block, so prompt-secret prevention is not claimed. Windows paths unverified."),
	surface("devin-cli", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("devin").
		withAdapters("devin-cli").
		withPathBundles("devin.cli").
		withNotes("Reads Devin CLI store under data root cli/ (XDG data dir / ~/Library/Application Support/devin / %APPDATA%/devin, DEVIN_DATA_DIR or DEVIN_SESSIONS_DIR override): SQLite sessions.db via WAL-safe snapshots with dynamic sessions/message_nodes/subagent_heads columns and active-chain parent walking from main_chain_id (falling back to all nodes), plus file-backed sessions/<id>/{meta.json,log.jsonl} stores. Parses chat_message user/assistant/tool/system roles, message_id/request_id dedupe, assistant tool_calls and metadata.metrics token counts (input/output/cache read/cache write) as usage turns, paired tool results with derived durations, subagent heads as child sessions with parent/SubAgentID lineage, and content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning is limited to human-authored main-chain user messages (is_user_input != false); subagent prompts, system messages, thinking, and tool output are excluded. Live PreToolUse hooks under hooks in ~/.config/devin/config.json (nested matcher groups; timeout in seconds; project .devin/hooks.v1.json and .claude hooks can add more hooks); host hook timeout/crash is fail-open but generated command prints decision:block JSON on deny/hold/unreachable. UserPromptSubmit blocking behavior is not documented, so prompt-secret prevention is not claimed. Windows paths unverified."),
	surface("junie", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("junie").
		withAdapters("junie").
		withPathBundles("junie.sessions").
		withNotes("Reads ~/.junie/sessions (or JUNIE_HOME) events.jsonl transcripts and sessions/index.jsonl metadata: UserPromptEvent prompt-secret scanning (presentablePrompt preferred), SessionA2uxEvent nested agentEvent parsing including LlmResponseMetadataEvent modelUsage turns (provider/model/input/output/cache read/cache write, replay dedupe), coalesced block step events by stepId for TerminalBlockUpdatedEvent (command + exit code), ViewFilesBlockUpdatedEvent (per-file read actions), FileChangesBlockUpdatedEvent (write/edit actions), and ToolBlockUpdatedEvent (toolType classification), index metadata timestamps/parent lineage with session-ID timestamp fallback, and content-free malformed JSONL/index diagnostics. Prompt-secret scanning is limited to human prompts; assistant blocks, tool output, changed file contents, and result text are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks in ~/.junie/config.json (project-local hooks are ignored by Junie by default; extensions/explicit config files can add more). PreToolUse sets blockOnError:true + strictJsonOutput:true so host failures/invalid output fail closed; UserPromptSubmit scans prompts for credential shapes and fails open on endpoint outage by design. Windows paths unverified."),
	surface("grok-build", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("grok").
		withAdapters("grok").
		withPathBundles("grok.sessions", "grok.agent-host").
		withNotes("Reads ~/.grok (or GROK_HOME) native sessions/<encoded-cwd>/<session-id>/ sidecars (summary.json), compact chat_history.jsonl transcripts, usage.json per-turn token counters, and parent-owned subagents/<child-id>/meta.json lineage, plus unified agent-host/sessions/<uuid>/ session.sqlite stores through bounded WAL-safe snapshots (ItemTable manifest/listing/turnModel, cursorDiskKV JSON message blobs ordered by a minimal protobuf root). Parses user prompts (genuine prompt_index/legacy <user_query> records only; synthetic/injected and subagent prompts excluded), assistant tool_calls (JSON-string or object arguments), paired tool_result actions by call id, backend_tool_call server-side tools, GitBranch/RepoRemote metadata, per-turn input/output/cache read/cache write usage with cached components split out of full prompt tokens, provider inference, parent/subagent lineage, and content-free malformed JSONL/usage/meta/store diagnostics. Reasoning, system prompts, assistant text, and tool output are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks via dedicated ~/.grok/hooks/aperture-policy.json (personal hook files are always trusted; project .grok/hooks hooks require folder trust). PreToolUse sets failClosed:true per host docs and prints allow/deny JSON; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. Windows paths unverified."),
	surface("antigravity", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("antigravity").
		withAdapters("antigravity").
		withPathBundles("antigravity.brain").
		withNotes("Reads CLI/desktop/IDE/backup brain transcripts under ~/.gemini/{antigravity-cli,antigravity,antigravity-ide,antigravity-backup}/brain/<conversation-id>/.system_generated/logs (prefers transcript_full.jsonl, then concatenated chunks/transcript_full/*.jsonl, then transcript.jsonl, then chunks/transcript/*.jsonl; symlinks/non-regular files refused). Parses step-indexed USER_INPUT/PLANNER_RESPONSE/tool-result records: unwraps <USER_REQUEST> and scans only visible USER_EXPLICIT prompts (USER_IMPLICIT, metadata/settings blocks, system/thinking/tool content, and results excluded); extracts model selection changes from the last <USER_SETTINGS_CHANGE> plus planner model overrides; maps input/cache_read/output tokens to usage turns with tool-call counts; classifies tool_calls (args objects or JSON strings) and pairs sequential tool-result records with derived durations/exit codes; content-free malformed JSONL/tool_calls/token/truncation diagnostics. Live PreToolUse + PreInvocation hooks via named aperture-policy group in ~/.gemini/config/hooks.json (shared by Antigravity App/CLI/IDE; workspace .agents/hooks.json and plugin hooks can add more). PreToolUse prints allow/ask/deny JSON exit 0 and maps hold to ask; PreInvocation scans lastUserInput and terminates before the model call on credential-shaped prompts, failing open on outage by design. Host execution failures are fail-open; generated script prints deny JSON on reachable errors. Windows paths unverified."),
	surface("muse-code", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("muse").
		withAdapters("muse-code").
		withPathBundles("muse.sessions").
		withNotes("Reads ~/.local/share/muse/sessions (XDG_DATA_HOME or MUSE_SESSIONS_DIR override) YYYY/MM/DD/<session-id>/session.jsonl plus nested subagent/<child-id>/session.jsonl event logs, ignoring retained permission frames/markers and approval-review/tool-output/derived stores. Parses envelope recorded_at microseconds, runtime.session metadata/model configuration/workspace branch observations, run started and user_steer inbox prompts (top-level human prompts only; subagent prompts excluded), assistant tool call batches (JSON-string/object args) classified into actions with call IDs, tool result batches/legacy single results with exit codes and effect-derived durations, model_completed and approval automated_review_completed token usage (input/output/cache read/cache write with cached subsets split out of full prompt input; reasoning kept inside output), subagent parent/SubAgentId lineage from the directory tree, and content-free malformed JSONL/tool_calls/results/usage/header diagnostics. System prompts, reasoning, assistant text, and tool output are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks under hooks in ~/.config/muse/settings.json (requires schema_version:1; project .muse/hooks.json and managed files can add more). PreToolUse prints decision:block JSON on deny/hold/unreachable; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. Host hook timeout/crash fails open; Windows paths unverified."),
	surface("omp", true, true, true, false, Unverified).
		withHookAdapter("omp").
		withAdapters("omp").
		withPathBundles("omp.sessions").
		withNotes("Reads oh-my-pi (omp) Pi-format session JSONL transcripts under ~/.omp/agent/sessions (PI_CODING_AGENT_DIR override), named profiles under ~/.omp/profiles/<name>/agent/sessions, and XDG roots under $XDG_DATA_HOME/omp[/profiles/<name>]/sessions, reusing the Pi session parser with the omp slug: session headers, model_change, user/assistant/toolResult/developer messages (developer and tool results never scanned), text/toolCall/usage blocks, bashExecution records, parentSession lineage, and prompt-secret scanning limited to user text via the shared Pi parser; symlinks refused; malformed headers produce content-free diagnostics. Live extension module at <agentDir>/hooks/pre/aperture-decision.js (default ~/.omp/agent, OMP_PROFILE/PI_PROFILE and PI_CODING_AGENT_DIR aware): tool_call blocks fail closed on deny/hold/unreachable errors (handler throw also fails closed in host); input scans interactive/RPC prompt submissions, returns handled:true with a warning on credential shapes, and fails open on endpoint outage by design; print/ACP input is outside omp input interception while tool_call still gates tools. Windows paths unverified."),
	surface("jcode", true, true, true, false, Unverified).
		withHookAdapter("jcode").
		withAdapters("jcode").
		withPathBundles("jcode.sessions").
		withNotes("Reads jcode session snapshots under ${JCODE_HOME:-~/.jcode}/sessions/<id>.json plus optional append-only <id>.journal.jsonl entries. Snapshot metadata supplies id, parent_id fork lineage, created_at/updated_at bounds, model, provider_key/route_api_method, and git branch from env_snapshots[].working_git.branch. Messages carry text, reasoning/thinking variants, tool_use, and tool_result content blocks; images/video/provider-native payloads are never emitted. Prompt-secret scanning is limited to human user messages (role=user with no display_role or display_role=jarvis_user, excluding tool_result messages, internal <system-reminder> messages, scheduled-task prompts, and legacy runtime delivery envelopes for swarm/DM/background/restore/scheduled notices); reasoning, assistant text, images, provider-native items, and tool output are never scanned or emitted. Tool_use blocks become classified actions with call IDs and redacted inputs (web search/fetch normalized to fetch, multiedit normalized to edit), tool_result blocks pair by tool_use_id with trailing Exit code text extraction and tool_duration_ms durations, and assistant token_usage records become turns with raw provider input/output/cache read/cache write counters plus per-message tool-call counts; sessions without usage records emit a zero-token session_rollup. Journals replay append_messages with message-id dedupe and stale-entry skipping against snapshot.updated_at; symlinked snapshots are refused and malformed snapshots/journals emit content-free diagnostics. Live pre_tool gate configured via a marker-managed [hooks] pre_tool entry in $JCODE_HOME/config.toml plus Python script <jcode home>/hooks/aperture_pre_tool.py (default ~/.jcode; JCODE_HOME respected; preserves foreign TOML, refuses malformed/ambiguous config or an existing foreign pre_tool key): jcode executes hooks directly without a shell and passes JCODE_HOOK_TOOL_NAME plus tool input JSON on stdin; the script prints nested permissionDecision:deny JSON on deny/hold/unreachable errors (script-level errors fail closed) and stays silent on allow, while jcode host timeout/spawn/crash fails open by design (no fail-closed host switch). JCODE_HOOK_PRE_TOOL env override wins over config and an empty value disables the gate. No prompt-secret gate is claimed because jcode exposes no synchronous prompt-submission hook. Windows paths unverified."),
	surface("minimax-code", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("minimax").
		withAdapters("minimax-code").
		withPathBundles("minimax.sessions").
		withNotes("Reads MiniMax Code (mcode) v2 session directories under ${MINIMAX_DATA_DIR:-${MAVIS_DATA_DIR:-~/.minimax}}/v2/sessions/YYYY/MM/DD/<stamp>-session_<base64url>/ (profiles ~/.minimax-<profile> / MINIMAX_PROFILE and legacy ~/.mavis root when primary is absent; manifest.json gives session identity and created/updated bounds). Primary history is canonical messages.jsonl envelopes (message_id/turn_id/message with Pi user/assistant/toolResult/bashExecution records); when messages.jsonl is absent or empty the adapter replays legacy snapshot.json piHistory plus ledger.jsonl events (session.created/metadata_updated/deleted, pi_history_appended/replaced, turn_retracted, state_deleted). Runtime-state.sqlite local_runtime_sessions metadata enriches parentSessionId/task subagent lineage and effective model when readable. Prompt-secret scanning is limited to genuine human user text: genuineUserQueryText when present (empty synthetic records skipped), otherwise content text with <wake/> lines and leading <system-reminder> blocks stripped; host backgroundTaskOrigin, archonCompaction, questionnaire/permission responses, task-report deliveries, compaction/branch summaries, custom messages, tool results, reasoning, assistant text, and tool output are never scanned or emitted. Assistant toolCall blocks become classified actions with call IDs; toolResult messages pair by toolCallId with structured details exit codes or trailing exit-code text and derived call-to-result durations; bashExecution records emit paired bash call/result actions. Assistant usage turns preserve raw provider input/output/cache read/cache write counters with per-message tool-call counts; sessions without usage emit a zero-token session_rollup. Symlinked/non-regular session artifacts are refused and malformed manifests/snapshots/ledgers/JSONL emit content-free diagnostics. Live user-scope hooks in <data dir>/hooks.json add marker-identified PreToolUse and UserPromptSubmit groups plus Python scripts <data dir>/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py (MINIMAX_DATA_DIR/MAVIS_DATA_DIR/MINIMAX_PROFILE aware; preserves foreign hooks/config; refuses malformed JSON or non-regular files; enables the scope only when no foreign hooks are present and refuses a disabled scope containing foreign hooks unchanged): PreToolUse prints nested hookSpecificOutput.permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (script-level errors fail closed); UserPromptSubmit blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. MiniMax host hook timeout/spawn/crash fails open by design (no fail-closed host switch). Project .minimax/hooks.json uses a separate enablement scope and is not modified; no managed scope is invented. Windows paths unverified."),
	surface("iflow-cli", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("iflow").
		withAdapters("iflow-cli").
		withPathBundles("iflow.sessions").
		withNotes("Reads iFlow CLI per-project append-only JSONL history under ${IFLOW_HOME:-~/.iflow}/projects/<encoded-project>/<session-id>.jsonl: user prompt records (string or mixed text/image content blocks), assistant messages with text/thinking/tool_use blocks plus model/usage metadata, and user tool_result records with toolUseResult metadata. Prompt-secret scanning is limited to visible human user text (tool_result records, compaction summaries, meta messages, sidechain turns, non-external user records, injected image payloads, reasoning, assistant text, and tool output are never scanned or emitted). tool_use blocks become classified actions with call IDs (run_shell_command/shell/bash mapped to bash, list_directory/glob/search to search, write/read/replace to file actions, web fetch to fetch, task to agent, mcp__* preserved), tool_result blocks pair by tool_use_id with structured exitCode fields or host Command/Process exited with code/Exit Code text and derived call-to-result durations; duplicate tool_use blocks across interactive tool-loop records dedupe by call ID. Assistant usage turns preserve input/output/cache read/cache write counters with per-message tool-call counts; interactive sessions whose zeroed usage is always 0/0 emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular session artifacts are refused and malformed JSONL emits content-free diagnostics. Live user hooks in ~/.iflow/settings.json add marker-identified PreToolUse and UserPromptSubmit matcher groups plus Python scripts <config dir>/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py (strict JSON only; comments refused rather than rewritten; preserves foreign settings/hooks; refuses malformed JSON or non-regular files/foreign scripts): PreToolUse prints deny JSON with top-level decision:block plus nested hookSpecificOutput.permissionDecision:deny because iFlow discards nested-only stdout JSON, and stays silent on allow (script errors fail closed); UserPromptSubmit exits 2 with a stderr reason on credential-shaped prompts without echoing and fails open on endpoint outage by design. iFlow host hook timeouts/spawn failures/crashes fail open (no fail-closed host switch). Project .iflow/settings.json hooks require workspace trust and are not modified; IFLOW_HOME relocates session history but the current host hook loader still reads ~/.iflow/settings.json. Windows paths unverified."),
	surface("freehand", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("freehand").
		withAdapters("freehand").
		withPathBundles("freehand.sessions").
		withNotes("Reads Freehand session directories under ${FREEHAND_HOME:-~/.freehand}/sessions/<session-id>/: session.json identity/created bound/worktree branch, config.json provider/model metadata, task.md headless task, and append-only log/journal.jsonl events. Prompt-secret scanning is limited to visible human user text: journal user entries with context_only=true (shared shell/context content) are skipped, leading <context>...</context> blocks are stripped from user text and task.md, and assistant text, reasoning, tool arguments' file contents/descriptions, tool results/output files, finish/turn summaries, and other synthetic/internal events are never scanned or emitted. Journal tool_call records are classified with synthesized stable call IDs (the host journal omits call IDs), paired sequentially by tool name with tool_result/tool_error events retaining exit_code and duration_s (rounded seconds converted to milliseconds); finish pseudo-tool calls are ignored. model_call records become usage turns with cached_tokens and cache_write_tokens split out of input_tokens (input_tokens includes both in Freehand's normalized usage), provider inferred from session config.json (openai-responses/openai-chat -> openai, anthropic, copilot), and per-response tool-call counts; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular session artifacts and roots are refused; malformed session.json/config.json/JSONL emits content-free diagnostics. Live user-only pre_bash hook in $FREEHAND_HOME/config.json adds a marker-identified pre_bash entry plus Python script <config dir>/hooks/aperture-decision-hook-pre-bash.py (strict JSON only; preserves foreign settings and hook entries; refuses malformed JSON, non-regular files, or foreign scripts). pre_bash receives {event,session,cwd,command} on stdin (bash is the only tool; MCP calls run through bash), posts to /decide, writes deny/hold/unreachable reasons to stderr without echoing the command and exits 2 on deny/hold/unreachable; exit 0 stays silent. Freehand hook timeouts, crashes, missing binaries, and runner errors fail closed by design, so pre_bash enforcement is fail-closed at host-contract and script levels. Freehand has no synchronous prompt-submit hook and no project/managed config layer, so no prompt-secret gate is claimed and no managed scope is invented. Windows runs through WSL/Git Bash with unverified paths."),
	surface("tau", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("tau").
		withAdapters("tau").
		withPathBundles("tau.sessions").
		withNotes("Reads Tau per-project append-only JSONL session trees under ${TAU_HOME:-~/.tau}/sessions/<project-dir>/<session-id>.jsonl (TAU_HOME supports leading tilde; default-<project-dir> default session id) plus child subagent transcripts under <project-dir>/<session-stem>.subagents/<id>.jsonl with <id>.json sidecars for parent/root-session lineage, model, and bounds (directory parent fallback when sidecar is absent/malformed). Parses session_info, model_change, message entries with Pi-compatible user/assistant/toolResult/bashExecution/custom/summary messages, legacy v1 assistant tool_calls and role=tool tool results, compaction and branch_summary usage entries, and ignores label/leaf/custom/bookkeeping entries. Prompt-secret scanning is limited to visible human user text in main sessions: user text blocks (images excluded) are scanned; subagent-session prompts, custom_message/notification entries, compaction/branch summaries, reasoning/thinking, assistant text, tool argument descriptions/file contents, tool output, bashExecution output, and session titles are never scanned or emitted. Append-only tree history is audited as recorded; rewound/abandoned branches are not hidden. Assistant toolCall blocks become classified actions with native call IDs; toolResult messages pair by toolCallId with details exit_code/duration_seconds or legacy data/text exit-code parsing and derived durations; bashExecution records emit paired bash call/result actions. Assistant usage turns preserve input/output/cache read/cache write counters (Tau input excludes cache reads/writes) with per-message tool-call counts; compaction/branch summaries emit usage turns when present; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular artifacts and roots are refused; malformed session entries/JSONL/subagent sidecars emit content-free diagnostics. Live user-scope Tau extension <TAU_HOME>/extensions/aperture-policy.py (preserves foreign files; refuses symlinked/non-regular paths or foreign aperture-policy.py) registers tool_call and input hooks: tool_call posts to /decide and returns ToolCallHookResult(block=True, reason=...) on deny/hold/unreachable errors while staying silent on allow; Tau blocks tool_call handler exceptions fail-closed and the extension catches all errors to block. input posts source=interactive prompt text to /scan-prompt, consumes credential-shaped prompts with InputHookResult(action=handled, message=...) without echoing and fails open on endpoint outage/errors by design; source=extension inputs are skipped, while Tau labels direct user prompts on interactive/print/RPC paths and subagent task prompts as interactive so delegated tasks can also be consumed if credential-shaped. Extension disabling via /extensions or TAU_DISABLED_EXTENSIONS prevents loading; no managed scope is invented; project extensions require trust and are not modified. Windows paths unverified."),
	surface("open-interpreter", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("open-interpreter").
		withAdapters("open-interpreter").
		withPathBundles("open-interpreter.sessions").
		withNotes("Reads Open Interpreter (Rust Codex-family fork) rollout JSONL under ${INTERPRETER_HOME:-~/.openinterpreter}/sessions/YYYY/MM/DD and archived_sessions/ (INTERPRETER_HOME is the only honored home override and is used verbatim; CODEX_HOME is deliberately ignored; live copies win over archived duplicates; filename fallback uses the stable thread UUID before any resumed segment suffix; .jsonl.zst supported). Parses session_meta bounds/git branch/model_provider/subagent and forked_from_id lineage, turn_context model/provider, event_msg user_message/item_completed/token_count/agent_message/task_complete/exec_command_end/mcp_tool_call_end/patch_apply_end outcomes, response_item message/function_call/custom_tool_call/local_shell_call/function_call_output/custom_tool_call_output/web_search_call/reasoning, token_usage_record, and compacted records while ignoring bookkeeping/world-state/realtime data. Prompt-secret scanning is limited to genuine human prompt evidence: event_msg user_message and item_completed UserMessage content text (deduped by text + turn id or five-second mirror window); response_item role=user runtime injections, system/developer/assistant messages, agent messages/narration, reasoning, compaction summaries, tool arguments, tool outputs, and raw JSONL are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with native call_id pairing to function/custom/local-shell outputs; exec_command_end/mcp_tool_call_end/patch_apply_end and item_completed status/exit/duration enrich results (explicit outcome duration overrides derived timestamps; command text exit-code parsing fallback and derived durations); shell/exec_command/local_shell normalized to bash, web_search to egress fetch. Usage preserves input/output/cache read/cache write counters with fresh input = input_tokens - cached - cache_write (host input includes both cache classes); token_usage_record response ids are deduped and preferred over token_count snapshots when both exist, with per-response model override; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular rollouts and roots are refused; malformed JSONL/entries emit content-free diagnostics. Live user-scope Codex-format hooks in $INTERPRETER_HOME/hooks.json (default ~/.openinterpreter/hooks.json; INTERPRETER_HOME used verbatim, CODEX_HOME ignored; preserves foreign hooks/config; refuses malformed JSON/non-object hooks/non-array events/symlinked or non-regular files): PreToolUse sets matcher \"*\", timeout 10s, onFailure:block (honored on current main; the 0.0.71 release has no host fail-closed switch), extracts command strings or command arrays (shell -lc reduced) and path targets, posts to /decide, prints nested permissionDecision:deny JSON on deny/hold/unreachable while printing {} on allow, and exits 2 with non-empty stderr on script/endpoint errors so reachable/script-level failures block while host timeout/crash behavior is release-dependent; UserPromptSubmit scans prompt text via /scan-prompt, blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. Hooks require interactive trust review (/hooks); project .openinterpreter hooks require project trust and are not modified; managed system /etc/codex hooks are inherited by the host but shared with Codex and not claimed/modified; no managed scope is invented. Windows paths unverified."),
	surface("mimo-code", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("mimo").
		withAdapters("mimo-code").
		withPathBundles("mimo-code.db").
		withNotes("Reads MiMo Code's OpenCode-lineage SQLite session store at <MIMOCODE_HOME>/data/mimocode.db when MIMOCODE_HOME is an absolute path, otherwise ${XDG_DATA_HOME:-~/.local/share}/mimocode/mimocode.db (MIMOCODE_DB may override absolute/relative/:memory:; relative MIMOCODE_HOME is rejected like the host), through bounded WAL-safe snapshots with symlink/non-regular refusal. Parses session rows (id, parent_id child lineage, millisecond created/updated bounds), message JSON (user/assistant roles, model providerID/modelID, fresh input/output and cache read/cache write token counters, summary/provenance envelopes) and part JSON (text, reasoning, tool callID/tool/state input/output/error/metadata/time, file/step/compaction/checkpoint and other structured parts). Prompt-secret scanning is limited to genuine human user text in root sessions (parent_id empty): non-synthetic, non-ignored text parts on user messages with no provenance or summary envelope; internal background agents (title/summary/compaction/checkpoint-writer/dream/distill/reflection/init/recall/memory), child-session prompts, file/image/audio payloads, assistant text, reasoning, tool input/output/errors and raw DB payloads are never prompt-scanned or emitted as prompt text. Tool parts become classified actions with native callID dedupe (shell/exec mapped to bash, websearch to egress fetch, actor to agent, apply_patch file paths extracted); completed/error states emit paired result actions preserving bash metadata.exit, error exit 1, text exit-code fallback, and start/end durations while pending/running parts emit call-only actions. Assistant messages with token counters become turns preserving the store's fresh input plus cache read/write counters (MiMo already subtracts cache from input) and per-message tool-call counts; sessions without usage emit zero-token session_rollup; child sessions carry SubAgentId/ParentSessionId. Malformed rows and snapshot/query failures emit content-free diagnostics. Live user-scope plugin <config dir>/plugin/aperture-policy.ts (default ~/.config/mimocode/plugin; absolute MIMOCODE_HOME -> <home>/config; XDG_CONFIG_HOME and explicit absolute MIMOCODE_CONFIG_DIR honored; preserves foreign plugin files and refuses symlinked/non-regular paths or foreign aperture-policy.ts): registers tool.execute.before and session.userQuery.pre. tool.execute.before posts tool id/args (shell -lc arrays reduced, path/apply_patch targets) to /decide and sets output.cancel plus throws on deny/hold/unreachable errors (script catches all errors to fail closed; external plugin rejection fails the call). session.userQuery.pre posts visible user query text to /scan-prompt, cancels before the model step with output.cancel/cancelReason without echoing on credential shapes, and fails open on endpoint outage/errors by design. Host --pure/MIMOCODE_PURE skips external plugins; Node builds and MIMOCODE_ONLY_CONFIG_DIR_PLUGINS only load plugins under MIMOCODE_CONFIG_DIR; file hook directories are not used (they fail open and circuit-break); project .mimocode plugins are not modified; no managed scope is invented. Windows paths unverified."),
	surface("letta-code", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("letta").
		withAdapters("letta-code").
		withPathBundles("letta-code.sessions").
		withNotes("Reads Letta Code local-backend conversation transcripts under ${LETTA_LOCAL_BACKEND_DIR:-${LETTA_CONFIG_DIR:-$HOME/.letta}/lc-local-backend}/conversations/ (absolute LETTA_CONFIG_DIR honored; relative LETTA_CONFIG_DIR is rejected like the host; LETTA_HOME is ignored for local backend). Each conversation has conversation.json (id, agent_id, created/updated bounds, model, subagent/agent-free markers), manifest.json (schema_version 2 pi-session-entry-jsonl or legacy schema_version 1 pi-ai-message-jsonl with provider_stack pi-ai; missing manifest sniffs row shape), and messages.jsonl (session header, message entries, compaction entries, or bare legacy LocalMessage rows). Parses user/assistant/toolResult messages with text/thinking/image/audio/video parts, provider/model/responseModel, fresh input/output plus cache read/cache write usage counters (pi-ai input excludes cache; cache separate), toolCall callIDs/names/arguments, toolResult toolCallId/toolName/isError/content, and ignores compaction summaries, assistant text/reasoning, tool outputs, and raw payloads. Prompt-secret scanning is limited to genuine human user text in root conversations (not is_subagent/parent_agent_id/agent_free): text parts only, excluding compaction summaries and leading runtime-injected <system-reminder>/<task-notification>/<system-alert>/skill wrappers; image/audio/video/file payloads, assistant text/reasoning, tool arguments' file contents, tool results/outputs, compaction summaries, subagent/agent-free prompts, and raw JSONL are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with native callID dedupe (Bash/ExecCommand/WriteStdin/KillBash/BashOutput/shell aliases normalized to bash, web_search/WebFetch to egress fetch, Handoff/agent messaging to agent, ApplyPatch inputs extract the first affected path) and toolResult messages pair by toolCallId preserving bash exit-code text fallback (foreground success 0, background unknown), error exit 1, and derived call-to-result durations; duplicate message-id snapshots use the latest snapshot. Assistant token messages become usage turns with per-message tool-call counts; sessions without usage emit a zero-token session_rollup; child subagent conversations carry SubAgentId (parent_agent_id is an agent id, not a conversation id, so ParentSessionId is not guessed). Append-only transcript history is read as recorded; symlinked/non-regular artifacts and roots are refused and malformed manifests/rows/JSONL emit content-free diagnostics. Live user-scope marker command hooks in <config dir>/settings.json (default ~/.letta/settings.json; absolute LETTA_CONFIG_DIR honored; preserves foreign settings/hooks; refuses malformed JSON/non-object hooks/non-array events/symlinked or non-regular files): PreToolUse uses matcher \"*\", timeout 10000 ms, quiet true, extracts command strings or arrays (shell -lc reduced), cmd forms, path/file_paths targets and ApplyPatch file paths, posts to /decide, exits 0 silently on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed), while host timeout/crash/non-2 hook errors fail open; UserPromptSubmit posts visible prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Hooks are deprecated upstream but functional in current hosts; project .letta/settings.json and settings.local.json require workspace trust and are not modified (project hooks.disabled:true disables hooks); Mods are not used (fail open on handler errors); Letta Cloud/API conversations and the client-side memory-reflection transcripts/ cache are not decoded; no managed scope is invented; Windows paths unverified."),
	surface("reasonix", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("reasonix").
		withAdapters("reasonix").
		withPathBundles("reasonix.sessions").
		withNotes("Upstream Reasonix is archived/discontinued (final release v2.61.0, 2026-11-12); this adapter decodes the final local format. Reads session transcripts under the state root (REASONIX_STATE_HOME when expanded/absolute, otherwise REASONIX_HOME expanded/absolute on Unix ~/.reasonix and Windows %APPDATA%/reasonix with %USERPROFILE%/AppData/Roaming/reasonix fallback): <state>/sessions/, per-project <state>/projects/<slug>/sessions/, and persisted subagent <sessions>/subagents/<ref>.jsonl transcripts with <ref>.meta.json sidecars. Each root session has authoritative <session>.events.jsonl replay using native replace/append records (schemas 1, 3, 4, 5) or the legacy schema 2 message DAG (selected-head materialization with patch/redact/system/fork/rewind/select/retire markers); when the event log is absent or unsupported, <session>.jsonl is read as one provider.Message JSON per line. <session>.jsonl.meta branch metadata supplies id/created/updated/model and superseded versions are skipped. Prompt-secret scanning is limited to genuine human user text in root sessions: prefers raw_content, excludes host_authored/origin=host rows, strips leading TransientUserBlockTags blocks, Reasonix executor handoff wrappers, trailing delivery-runtime/execution-policy/memory-recall blocks, plan-mode markers, synthetic host turns, and mid-turn host notices; subagent/compaction prompts, assistant text/reasoning, images, tool arguments' file contents, tool results/outputs, and raw JSONL payloads are never prompt-scanned or emitted as prompt text. Assistant tool_calls become classified actions with native tool_call_id pairing (shell aliases normalize to bash, web/browser tools to egress fetch, task/fleet tools to agent, command/argv/path/edits inputs extracted); tool results preserve structured tool_execution exit codes/durations and tool_failure error state, bash exit-code text fallback, foreground-success exit 0, error exit 1, background results without invented exit codes, and derived call-to-result durations. Messages carry no per-turn usage, so sessions emit one aggregate session_rollup turn from <session>.jsonl.telemetry.json (usage report version 1; fresh input = promptTokens - cacheHitTokens, cache read = cacheHitTokens, cache write = 0, output = completionTokens) or a zero-token fallback; global daily stats JSONL has no session ids and is not used. Subagents carry SubAgentId and ParentSessionId from their metadata parentSession stem, and their prompts are never scanned. The archive state directory, legacy flat subagent-*.jsonl files, frontend wire/turn/context sidecars, and malformed/foreign event logs (diagnosed with content-free diagnostics) are not decoded; symlinked/non-regular artifacts and roots are refused. Live user-scope flat command hooks in <Reasonix home>/settings.json (default ~/.reasonix/settings.json; REASONIX_HOME expanded/absolute override; REASONIX_STATE_HOME does not move settings; preserves foreign settings/hooks and creates a one-time <settings>.aperture.bak; refuses malformed JSON/non-object hooks/non-array PreToolUse/UserPromptSubmit values/symlinked or non-regular files): PreToolUse uses match \"*\", timeout 5000 ms, and marker-identified shell-safe base64-wrapped inline Python (POSIX sh and Windows cmd.exe), extracts toolName/toolArgs commands or argv (-lc reduced), cmd forms, path/edits targets, posts to /decide, exits 0 silently on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed); Reasonix blocks on exit 2 for PreToolUse/UserPromptSubmit and treats timeouts/spawn errors as blocking on gating events, while other non-2 exits including shell exit 127 (missing python/script) warn/pass. UserPromptSubmit posts prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Project .reasonix/settings.json hooks require reasonix trust and are not modified; no managed scope is invented; Windows paths unverified."),
	surface("deepseek-harness", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("dsh").
		withAdapters("deepseek-harness").
		withPathBundles("deepseek-harness.sessions").
		withNotes("Reads DeepSeek Harness (dsh) local session logs under <DSH_HOME>/sessions/ (DSH_HOME trimmed, tilde-expanded, and relative paths absolutized; default ~/.dsh on every platform) in <project-dir>/<encoded-session-id>/ directories. Each session directory selects the numerically highest canonical generation session.jsonl[.zstd] (v0) or session.vN.jsonl[.zstd] (vN); current writer format is v4, default physical encoding is checksummed concatenated Zstandard frames, raw JSONL is supported, and future header versions are refused. Parses the header (version, id, createdAt, cwd, parentSession, origin, delegationDepth, agentPreset) and the user/message, assistant/message, tool/call, tool/result, job/settled, request/header, request/context, and model/selection event subset; released v0-v3 logs are read best-effort for that subset including v3 wrapped tool-result blocks, while packed historical assistant-delta rows, full host format migrations, and unrelated log-only events are not replayed. Prompt-secret scanning is limited to genuine human user text in root sessions: only user/message events whose source.kind is user, only text content blocks (images/files excluded), with leading <system-reminder> wrappers stripped; runtime-context/hooks/plugin/compaction/other host-injected sources, queued agent/inbox/spliced prompts, subagent sessions (origin=subagent or delegationDepth>0), inherited fork history before session/end-seed inherited markers, assistant text/reasoning, tool arguments' file contents, tool results/outputs, and raw JSONL payloads are never prompt-scanned or emitted as prompt text. Assistant messages carrying usage become turns preserving the host's disjoint input/output plus cache read/cache write counters and per-message tool-call counts; sessions without usage emit a zero-token session_rollup. Tool calls become classified actions with native tool_call_id pairing (bash/pwsh/shell aliases normalize to bash, web search/fetch to egress fetch, subagent/fleet tools to agent, command/argv/path/file_paths/edits/apply_patch inputs extracted); job/settled completion supplies exit codes/durations for foreground jobs, bash [exit code: N] text is a fallback, foreground-success bash invents exit 0, errors use exit 1, background acknowledgements invent no exit code, and call-to-result durations are derived when needed. Subagent children carry SubAgentId and ParentSessionId from header origin/parentSession/delegationDepth and their prompts are never scanned. Symlinked/non-regular roots, project/session directories, and logs are refused; malformed headers, future versions, malformed JSONL lines/events, and unreadable/oversize logs emit content-free diagnostics. Live user-scope hook installation writes local Cordis plugin <DSH_HOME>/hooks/aperture-policy.mjs plus a marker-managed insert row in <DSH_HOME>/cordis.patch.yml (default ~/.dsh/cordis.patch.yml; the home patch applies across profiles; preserves foreign YAML/comments/!!js expressions and creates one-time backups; refuses malformed YAML, non-array top-level patches, non-mapping patch entries, non-array insert values, conflicting aperture-policy rows/names, foreign plugin files, or symlinked/non-regular files/directories). The in-process plugin registers tools/pre-execute (PreToolUse semantics) and agent/pre-step (UserPromptSubmit semantics): tools/pre-execute extracts bash/pwsh/shell command strings or argv (-c reduced), cmd forms, path/file_paths/edits/apply_patch targets, posts to /decide, delegates on allow, and returns a deny decision with the deny/hold/unreachable reason on deny/hold/endpoint failure (hold carries STEP_UP guidance; script/endpoint errors fail closed), while host-level plugin load/missing-file/loader errors may leave the gate inactive (fail open) because DSH documents no host fail-closed switch. agent/pre-step scans only direct human user messages (source.kind user, text blocks only) through /scan-prompt, returns reject for credential-shaped prompts without echoing them, and fails open on endpoint outage/errors by design. Profile patches, --patch overlays, and project configs are not modified; no managed scope is invented; Windows paths unverified."),
	surface("paseo", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("paseo").
		withAdapters("paseo").
		withPathBundles("paseo.db").
		withNotes("Reads Paseo's daemon SQLite store <PASEO_HOME>/paseo.db (PASEO_HOME blank counts as unset, non-blank values expand ~/ and resolve relative paths, default ~/.paseo on every platform; bounded WAL-safe snapshots, symlink/non-regular refusal). Parses agents rows (id/provider/cwd/labels/runtime model/timestamps; malformed record_json falls back to columns) and timeline_scopes/timeline_rows projected histories for root agents and provider-subagent child scopes. timeline_rows row JSON supplies root user_message text, tool_call metadata/details, and assistant/reasoning/plugin/notification row presence; streamed assistant/reasoning text in timeline_text is never decoded or emitted. Rewind-retired rows remain stored and are audited as recorded (rewound history is not hidden). Prompt-secret scanning is limited to root-session human user_message rows with non-empty item text, skipping rejected prompts and leading <system-reminder> wrappers; provider-subagent scopes, delegated child agents carrying paseo.parent-agent-id, queued/injected agent messages projected to tool_call rows, providerPromptText, images, assistant text/reasoning, tool arguments' file contents, tool outputs, and raw DB payloads are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs from normalized details (shell/read/edit/write/search/fetch/sub_agent/worktree_setup/plan/plain_text/unknown; MCP identities normalize to mcp; web_search search and fetch normalize to egress fetch; worktree setup commands expand into paired bash actions), preserving explicit shell exit codes and [exit code: N] output fallback, failed/canceled exit 1, explicit search/fetch durations, and running calls emit call-only actions. Paseo stores no raw token counters (sessionMetrics/turnMetrics are preformatted display strings and ignored), so each session emits one zero-token session_rollup with provider/model and total tool-call count. Subagent scopes and delegated child agents carry SubAgentId/ParentSessionId and their prompts are never scanned. Diagnostics are content-free; legacy JSON stores/migrated directories and future incompatible schemas are not decoded. Live user-scope hook installation writes local Paseo directory plugin <PASEO_HOME>/hooks/aperture-policy/{paseo-plugin.json,index.server.ts} and a marker-managed aperture-policy directory-plugin entry in <PASEO_HOME>/config.json (sets pluginsEnabled true; preserves foreign config/plugins and creates one-time backup; refuses malformed JSON, unsupported version, non-object plugins/entries, conflicting entry, unexpected/foreign/symlinked files or dirs); restart the daemon to load the config source entry. Plugin declares Paseo >=0.22.4 and registers command.run.before and terminal.create.before on both v0.22.4 and current main (waiting hooks posting Paseo workspace setup/teardown/port and terminal commands to /decide and throwing on deny/hold/unreachable/errors so operations fail closed; required plugin load/crash failures stop the daemon). On current main with decision hooks, agent.permission.before gates tool/other permission requests (allow auto-approves; deny/hold/unreachable deny with STEP_UP guidance; plan/question/mode passthrough; required plugin failures deny) and agent.message.before scans direct/queued human prompts (source user|queue) with /scan-prompt, denying credential-shaped prompts without echo and failing open on outage/errors by design (source agent skipped). On Paseo v0.22.4, which lacks agent.message.before and treats agent.permission.before as a notification, the plugin gates permission requests through the legacy agent.permission_requested event plus SDK respondToPermission and has no prompt-secret gate. Paseo is a wrapper harness: these hooks do not intercept individual tool calls inside underlying agent CLIs (use each agent's own hook adapter) and only provider permission requests are gated. No managed scope is invented; Windows paths unverified."),
	surface("trae", true, true, true, false, Unverified).
		withHookAdapter("trae").
		withAdapters("trae").
		withPathBundles("trae.sessions").
		withNotes("Reads Trae CLI (traex / traecli 2.0) Codex-family rollout JSONL under ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions/YYYY/MM/DD and archived_sessions/ (live copies win over archived duplicates; filename fallback uses the stable thread UUID before any resumed segment suffix). Parses session_meta bounds/git branch/model_provider/subagent and forked_from_id lineage, turn_context model, event_msg token_count plus Trae token_usage_record usage turns (response_id deduped, cached input split out), and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Prompt-secret scanning is limited to genuine human prompt evidence: event_msg user_message, event_msg item_completed UserMessage, history_mutation display_completions UserMessage, and raw history_mutation user items carrying runtime user.text turn provenance; response_item role=user runtime injections, raw history_mutation role=user without provenance, system/developer/assistant messages, agent_message narration, task_complete text, and tool output are never scanned or emitted. Legacy no-turn-id and item_completed prompt mirrors are deduped (same text + turn id, or same text within five seconds), while identical wording in a later turn remains a separate prompt. history_mutation append function_call/custom_tool_call items and response_item function/custom calls become classified actions with call IDs (exec/exec_command/shell mapped to bash and shell -lc argument arrays reduced to the script); append outputs/response_item outputs pair by call_id with duplicate-source calls/results read once, operation replace skipped, array output blocks flattened, exit codes taken from trailing Command/Process exited with code or Exit code lines and event_msg item_completed CommandExecution/FileChange/McpToolCall exit_code/status fallback, plus derived call-to-result durations. Symlinked rollouts refused; malformed JSONL emits content-free diagnostics. Live Codex-format marker hooks in ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json (user scope; preserves foreign hooks/config; malformed JSON refused; hooks require interactive startup trust review /hooks): PreToolUse sets matcher \"*\" and onFailure:block with deny/hold/unreachable nested permissionDecision:deny JSON (host timeout/crash fail-open limit unverified); UserPromptSubmit blocks credential-shaped prompts with decision:block without echo and fails open on endpoint outage by design. Trae IDE hooks (~/.trae/hooks.json) and the IDE SQLCipher store are not managed/decoded; Trae CLI 1.x CoCo store is not read. Windows paths unverified."),
	surface("codewhale", true, true, true, false, Unverified).
		withHookAdapter("codewhale").
		withAdapters("codewhale").
		withPathBundles("codewhale.sessions").
		withNotes("Reads one pretty JSON document per session under ${CODEWHALE_HOME:-~/.codewhale}/sessions/<id>.json with a read-only legacy fallback under ~/.deepseek/sessions only when CODEWHALE_HOME is unset (explicit CODEWHALE_HOME is an isolation boundary; symlinked sessions are refused and bookkeeping JSON is skipped): metadata id/workspace/created_at/updated_at/model_provider/model/total_tokens/parent_session_id fork lineage; messages with Anthropic-style text/thinking/tool_use/tool_result blocks; harness-injected <turn_meta>, <codewhale:runtime_event>, and <system-reminder> user blocks, system/developer/latest_reminder roles, assistant text, thinking, and tool outputs are never prompt-scanned or emitted; tool_use calls become classified actions with call IDs, tool_result blocks pair by tool_use_id with shell exit codes from the trailing Command exited with code N line; journal active-branch created_at stamps are used when alignable to messages, otherwise messages fall back to session start plus one millisecond per record; turns emit a zero-token session_rollup with model/tool-call metadata because only aggregate total_tokens is persisted; malformed JSON/header/messages emit content-free diagnostics. Live marker-block hooks in config.toml (CODEWHALE_HOME/CODEWHALE_CONFIG_PATH/DEEPSEEK_CONFIG_PATH aware, legacy ~/.deepseek/config.toml fallback; preserves foreign TOML, enables [hooks].enabled, refuses malformed/ambiguous hooks config): tool_call_before sets background:false and continue_on_error:false so host timeouts/spawn failures fail closed and prints decision:deny JSON on deny/hold/unreachable errors while staying silent on allow; message_submit scans stdin text, prints structured reason JSON and exits 2 on credential shapes without echoing, and fails open on endpoint outage by design. Operator hooks fire in the interactive TUI, Runtime API threads (tool_call_before), ACP foreground tool gate, and codewhale exec --hooks (tool_call_before only); operator tool_call_before never sees sub-agent tool calls, and message_submit does not fire outside the TUI; project .codewhale/hooks.toml requires workspace trust plus /hooks approve. Windows paths unverified."),
	surface("qoder", true, true, true, false, Unverified).
		withHookAdapter("qoder").
		withAdapters("qoder").
		withPathBundles("qoder.projects").
		withNotes("Reads Claude-Code-shaped per-project JSONL transcripts under ${QODER_CONFIG_DIR:-~/.qoder}/projects/<encoded-project>/<session-uuid>.jsonl: user/assistant records with message.content text and tool_use/tool_result blocks, streaming assistant chunks deduplicated by requestId with fullest-tool-call semantics, per-turn usage from input_tokens/output_tokens/cache_read_input_tokens/cache_creation_input_tokens (Anthropic/Bedrock provider inference), git branch/bounds, tool_use actions with call IDs, paired tool_result actions by tool_use_id with derived durations and text-derived Exit Code values, and content-free malformed JSONL/header diagnostics; symlinks skipped. Prompt-secret scanning is limited to visible human user text blocks (sidechain/subagent turns, meta/compaction/summary/teammate records, injected reminder/command prefixes, reasoning, assistant text, and tool output excluded). The Qoder IDE state.vscdb store is not decoded. Live PreToolUse + UserPromptSubmit nested hooks in ~/.qoder/settings.json (QODER_CONFIG_DIR respected; preserves foreign config; malformed JSON refused): PreToolUse emits nested permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow; UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason without echoing and fails open on outage by design; host script errors fail open; project/local settings require folder trust. Windows paths unverified."),
	surface("codebuddy", true, true, true, false, Unverified).
		withHookAdapter("codebuddy").
		withAdapters("codebuddy").
		withPathBundles("codebuddy.projects").
		withNotes("Reads OpenAI Responses-style JSONL transcripts under ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/<mangled-cwd>/<session-id>.jsonl plus subagent files under <mangled-cwd>/<session-id>/subagents/agent-*.jsonl: message user/assistant records (content input_text/output_text blocks), function_call (callId/name/arguments) into classified actions with call IDs, function_call_result paired by callId with structured or Exit Code text-derived shell exit codes and optional durationMs, reasoning/summary/title/topic/turn-metrics/session-meta ignored, and a zero-token session_rollup turn with model/tool-call metadata. Prompt-secret scanning is limited to real human user message text (providerData.skipRun/agent=compact, isMeta/isCompactInternal/isCompacted/isSummary/compactType/teammateMessage/isSidechain records and system/reminder/command/teammate/task-notification prefixes, reasoning, assistant text, and tool output excluded). Malformed JSONL produces content-free diagnostics; symlinks are skipped. Live PreToolUse + UserPromptSubmit hooks in ~/.codebuddy/settings.json (Claude-Code-shaped nested groups; CODEBUDDY_CONFIG_DIR respected; preserves foreign config; malformed JSON refused): PreToolUse prints nested permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (never prints allow); UserPromptSubmit blocks credential-shaped prompts with continue:false without echoing and fails open on outage by design; host script crashes/timeouts fail open; project settings require folder trust. Windows paths unverified."),
	surface("vibe", true, true, true, false, Unverified).
		withHookAdapter("vibe").
		withAdapters("vibe").
		withPathBundles("vibe.sessions").
		withNotes("Reads Mistral Vibe session directories under ~/.vibe/logs/session (VIBE_HOME relocation, VIBE_SESSION_LOGGING__SAVE_DIR, or absolute session_logging.save_dir in config.toml) containing meta.json and messages.jsonl: session id/parent/git branch/bounds, child_sessions subagent lineage, system/user/assistant/tool LLMMessage rows (content strings or text-part arrays), assistant tool_calls into classified call/result actions with call IDs, tool_result duration (seconds converted to ms) and structured exit codes, and session_rollup usage from meta token_usage (cached_input_tokens split out of input) or legacy stats. Prompt-secret scanning is limited to human user prompts (injected/reminder messages, manual_shell context, system prompts, subagent prompts, reasoning, assistant text, and tool output excluded). Legacy JSONL stores are parsed; the newer append-only unified layout is not decoded. Live pre_tool + pre_agent hooks in ~/.vibe/hooks.toml (managed marker block; preserves foreign TOML; project hooks require folder trust): pre_tool sets strict:true and returns flat decision:deny JSON on deny/hold/unreachable errors; pre_agent matches main, blocks credential-shaped prompts with flat deny JSON without echoing, and fails open on outage by design. Windows paths unverified."),
	surface("zcode", true, true, true, false, Unverified).
		withHookAdapter("zcode").
		withAdapters("zcode").
		withPathBundles("zcode.db").
		withNotes("Reads the ZCode session SQLite store (~/.zcode/cli/db/db.sqlite; ZCODE_SESSION_DB_PATH/ZCODE_SESSION_DB override or absolute storage.sessionDbPath in ~/.zcode/cli/config.json) through bounded WAL-safe snapshots with dynamic session/message/part/tool_usage/turn_usage/model_usage columns. Parses session lineage/task type, message roles and synthetic/semantics flags, text parts (human user prompts only scanned; synthetic/hidden/reminder/subagent prompts, reasoning, assistant text, and tool output excluded), assistant tool parts into classified call/result actions with call IDs, derived durations, terminal JSON/usage exit codes and approval allow/deny/ask decisions, and usage turns from model_usage (fallback turn_usage or assistant message tokens) with input/output/cache write/cache read counters mapped directly. Live PreToolUse + UserPromptSubmit process hooks under ~/.zcode/cli/config.json hooks.events (hooks.enabled set true; preserves foreign config; project zcode.json/.zcode/config.json hooks require workspace trust). PreToolUse sets onError:deny and prints nested permissionDecision:deny JSON on deny/hold/errors; UserPromptSubmit scans prompt credential shapes and fails open on outage by design. Windows paths unverified."),
	surface("hermes", true, true, true, false, Unverified).
		withOSVerification(map[string]string{"darwin": Unverified, "linux": Unverified, "windows": Unverified}).
		withHookAdapter("hermes").
		withAdapters("hermes").
		withPathBundles("hermes.home").
		withNotes("Reads Hermes Agent homes (~/.hermes, %LOCALAPPDATA%/hermes, HERMES_HOME; HERMES_DATA_DIR_SUFFIX and profiles/*/ included): state.db SQLite through bounded WAL-safe snapshots with dynamic sessions/messages/session_model_usage columns, plus legacy sessions/*.json snapshots and sessions/<id>.jsonl divert fallbacks (state.db wins duplicate ids). Parses sessions lineage/cwd/branch/model/provider, OpenAI-shape messages (content text parts and \\x00json: prefix; assistant tool_calls JSON into classified actions with call IDs; tool results paired by call_id/id prefix with exit codes, allow/deny/ask decisions, and derived durations), session_model_usage per-model token aggregates as usage turns (Hermes input tokens are already uncached; output includes reasoning), and content-free malformed JSON/JSONL/tool-call/SQLite diagnostics. Prompt-secret scanning is limited to human user rows in scan-eligible sessions (cron/subagent/synthetic/display_kind marker prompts, system prompts, reasoning, assistant text, and tool output excluded). Live pre_tool_call + pre_llm_call shell hooks in ~/.hermes/config.yaml (preserves foreign YAML; first use may require Hermes per-hook consent unless hooks_auto_accept is set). pre_tool_call sets fail_closed:true and prints action:block JSON on deny/hold/errors; pre_llm_call scans extra.user_message for credential shapes and fails open on outage by design. Windows paths unverified."),
}

func init() {
	for i := range surfaces {
		surfaces[i].Labels = labelsFor(surfaces[i])
	}
}

// All returns a copy of the complete supported surface registry.
func All() []Surface {
	out := make([]Surface, len(surfaces))
	for i, s := range surfaces {
		out[i] = cloneSurface(s)
	}
	return out
}

func cloneSurface(s Surface) Surface {
	out := s
	out.OS = append([]string(nil), s.OS...)
	out.Labels = append([]string(nil), s.Labels...)
	out.Adapters = append([]string(nil), s.Adapters...)
	out.PathBundles = append([]string(nil), s.PathBundles...)
	out.Deferred = append([]string(nil), s.Deferred...)
	out.Unsupported = append([]string(nil), s.Unsupported...)
	out.TrustGates = append([]string(nil), s.TrustGates...)
	out.Notes = append([]string(nil), s.Notes...)
	out.OSVerification = make(map[string]string, len(s.OSVerification))
	for k, v := range s.OSVerification {
		out.OSVerification[k] = v
	}
	return out
}

// Lookup resolves one agent slug.
func Lookup(agent string) (Surface, bool) {
	for _, s := range surfaces {
		if s.Agent == agent {
			return cloneSurface(s), true
		}
	}
	return Surface{}, false
}

// Summary contains registry counts used by generated docs, CLI, and matrix API.
type Summary struct {
	Surfaces    int `json:"surfaces"`
	Forensic    int `json:"forensic"`
	Live        int `json:"live"`
	PreAction   int `json:"preAction"`
	Managed     int `json:"managed"`
	Verified    int `json:"verified"`
	Unverified  int `json:"unverified"`
	Deferred    int `json:"deferred"`
	Unsupported int `json:"unsupported"`
}

// Summarize computes the registry summary.
func Summarize() Summary {
	list := All()
	sum := Summary{Surfaces: len(list)}
	for _, s := range list {
		if s.Forensic {
			sum.Forensic++
		}
		if s.LiveCapture {
			sum.Live++
		}
		if s.PreAction {
			sum.PreAction++
		}
		if s.Managed {
			sum.Managed++
		}
		if s.Verification == Verified {
			sum.Verified++
		} else {
			sum.Unverified++
		}
		if len(s.Deferred) > 0 {
			sum.Deferred++
		}
		if len(s.Unsupported) > 0 {
			sum.Unsupported++
		}
	}
	return sum
}

// Notes returns a defensive copy of the shared registry notes.
func Notes() []string {
	return append([]string(nil), RegistryNotes...)
}
