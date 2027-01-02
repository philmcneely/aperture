/**
 * Generated from sensor/capabilities/registry.go and sensor/capabilities/verification_evidence.json
 * by `go run ./cmd/gen-coverage -write`. Do not edit by hand. Run the generator after
 * changing the coverage registry or verification evidence manifest.
 */
export type CoverageVerificationStatus = 'verified' | 'partial' | 'unverified';
export type CoverageEvidenceKind = 'real-host-session' | 'real-host-bundle' | 'fixture-only' | 'none';
export type CoverageEvidenceSource = 'unix-probe' | 'windows-probe' | 'manual-lab' | 'ci-fixture';

export interface CoverageSurface {
  agent: string;
  forensic: boolean;
  liveCapture: boolean;
  preAction: boolean;
  managed: boolean;
  enforcement: 'trust-gated' | 'none';
  os: string[];
  osVerification: Record<string, CoverageVerificationStatus>;
  verification: 'verified' | 'unverified';
  labels: string[];
  hookAdapter?: string;
  adapters?: string[];
  pathBundles?: string[];
  deferred?: string[];
  unsupported?: string[];
  trustGates?: string[];
  notes?: string[];
}

export interface CoverageSummary {
  surfaces: number;
  forensic: number;
  live: number;
  preAction: number;
  managed: number;
  verified: number;
  unverified: number;
  deferred: number;
  unsupported: number;
}

export interface CoverageStatusCounts {
  verified: number;
  partial: number;
  unverified: number;
}

export interface CoverageVerificationSummary {
  entries: number;
  status: Record<string, CoverageStatusCounts>;
  evidenceKind: Record<string, number>;
  sources: Record<string, number>;
}

export interface CoverageVerificationEvidenceEntry {
  surface: string;
  os: string;
  status: CoverageVerificationStatus;
  evidenceKind: CoverageEvidenceKind;
  appVersion: string;
  observedAt: string;
  source: CoverageEvidenceSource;
  artifactRef: string;
  runId: string;
  observedPaths: string[];
  notes: string;
  bundleJustification?: string;
}

export interface CoverageVerificationEvidence {
  schemaVersion: number;
  summary: CoverageVerificationSummary;
  entries: CoverageVerificationEvidenceEntry[];
}

export const COVERAGE_SCHEMA_VERSION = 1;

export const COVERAGE_NOTES: string[] = [
  "Labels distinguish parser-backed forensic sources, live hook/OTLP capture, pre-action enforcement (enforceable but trust-gated), deferred planned capabilities, unsupported modes, and unverified hosts/paths.",
  "Pre-action enforcement is opt-in and trust-gated: explicit local hook install (or MDM staging), a 0600 local token file, loopback decision endpoint, and ML-DSA-65 signed policy. No raw bearer values are written into agent configs.",
  "OS verification is per-platform and machine-derived from sensor/capabilities/verification_evidence.json: verified requires real-host session evidence (or a justified real-host bundle), partial means directory/location observed but file-level behavior unprobed, unverified means not yet observed on a real host (fixture-only evidence stays unverified). Windows GUI paths remain unverified; WSL uses Linux path expansion and is not separately verified.",
  "SQLite-backed stores are read through bounded online-backup snapshots (or bounded read-only access for large stores) so live WAL stores read consistently without mutating app data. .zst compressed JSON/JSONL/task artifacts are decompressed with explicit compressed and decompressed size bounds."
];

export const COVERAGE_SUMMARY: CoverageSummary = {
  "surfaces": 56,
  "forensic": 56,
  "live": 49,
  "preAction": 49,
  "managed": 10,
  "verified": 5,
  "unverified": 51,
  "deferred": 0,
  "unsupported": 7
};

export const COVERAGE_REGISTRY: CoverageSurface[] = [
  {
    "agent": "claude-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "verified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed"
    ],
    "hookAdapter": "claude",
    "adapters": [
      "claude-code"
    ],
    "pathBundles": [
      "claude-code.projects",
      "claude-code.history",
      "claude-code.settings",
      "claude-code.todos"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Claude Code CLI per-project transcripts under ${CLAUDE_CONFIG_DIR:-~/.claude}/projects (\u003cproject\u003e/\u003csession\u003e.jsonl plus .jsonl.zst/.jsonl.zstd; .orphaned-*/.superseded-* skipped) and recursively discovers \u003cproject\u003e/\u003csession\u003e/subagents/**/agent-\u003cagentId\u003e.jsonl (including workflows/\u003cworkflow\u003e/, skipping tool-results/, mcp-tasks/, metadata/journal files) with bounded traversal, symlink/non-regular refusal, and content-free diagnostics. Parses user/assistant lines and Anthropic usage (input_tokens preserved as fresh input with cache_read_input_tokens/cache_creation_input_tokens; streaming re-emissions deduped by requestId/uuid with unique native call-ID union and fullest-chunk replacement for ID-less calls; Bedrock msg_bdrk_* detection). Prompt-secret scanning is limited to visible human user text in root sessions (string or text blocks; complete \u003csystem-reminder\u003e/local-command blocks stripped; task-notification/system prefixes excluded); tool_result blocks, toolUseResult, sourceToolAssistantUUID/sourceToolUseID, isMeta, isCompactSummary/isVisibleInTranscriptOnly, task notifications, non-human origins, non typed/queued promptSource, sidechain lines, subagent prompts, images, assistant text/thinking, tool arguments, and tool outputs are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs and safe scalar inputs only (Bash command, Read/Write/Edit/MultiEdit/NotebookEdit paths, Glob/Grep patterns, WebFetch URL, WebSearch query, Task/Agent description/subagent_type without prompt, AskUserQuestion question, Skill name, MCP safe scalars; never file contents, edit hunks, patches, subagent prompts, or output). Results pair by tool_use_id with structured toolUseResult exit_code/exitCode/interrupted/durationMs/totalDurationMs/status and in-memory exit-code text fallback, explicit durations first then call-to-result timestamp deltas; Bash foreground success 0, errors/denied/rejected 1, and interrupted/timeout/background acknowledgements invent no exit code; results never emit output. Subagent files become child sessions with ParentSessionId/SubAgentId lineage (child actions carry SubAgentId) and their prompts are never scanned; sidechain lines in the main transcript are excluded. Sessions without usage turns emit a zero-token session_rollup with tool-call count. Malformed JSONL, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Hosted Windows probes discovered the `~/.claude.json` settings bundle after `claude mcp list`; project/history/todo stores remain unprobed."
    ]
  },
  {
    "agent": "claude-desktop",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "claude",
    "adapters": [
      "claude-desktop"
    ],
    "pathBundles": [
      "claude-desktop.sessions",
      "claude-desktop.config"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Claude Desktop Code-tab and Cowork manifests from claude-code-sessions and local-agent-mode-sessions with bounded recursive discovery, .zst/.zstd variants, symlink/non-regular refusal, and content-free diagnostics. Cowork manifests (vmProcessName/processName/initialMessage/systemPrompt or /sessions cwd) resolve working directories (local_\u003cuuid\u003e or UUID first-eight) for .claude/projects/\u003cencoded-cwd\u003e/\u003ccliSessionId\u003e.jsonl, sibling \u003ccliSessionId\u003e/subagents/agent-*.jsonl, and audit.jsonl fallback. Parses Claude Code-compatible JSONL user/assistant lines (user text/tool_result blocks, assistant text/thinking/tool_use blocks, Anthropic usage deduped by message id/request id with fullest-call semantics, toolUseResult envelopes with Bash code/interrupted/durationMs and Agent agentId/totalDurationMs) and audit Agent SDK-shaped lines with _audit_timestamp (synthetic/replay lines excluded; result usage is only an aggregate session_rollup fallback when no per-message usage turns exist and is never double-counted). Prompt-secret scanning is limited to genuine human user text in root Cowork sessions: main transcript user text blocks (complete \u003csystem-reminder\u003e/local-command blocks stripped; command/interrupted/task-notification/synthetic prefixes excluded) and manifest initialMessage; images, assistant text/thinking, tool arguments' file contents/edit hunks/MCP arguments/subagent prompts, tool results and toolUseResult stdout/stderr, system/progress/file-history lines, audit result text, sidechain/subagent prompts, and raw JSONL payloads are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs and safe scalar inputs (Bash command, Read/Write/Edit/MultiEdit paths, Grep/Glob patterns, LS path, WebFetch URL, WebSearch query, Task description/subagent_type without prompt, AskUserQuestion question, MCP safe scalars; never file contents, edit hunks, or subagent prompts). Results pair by tool_use_id with structured exit code/duration or derived call-to-result durations; Bash outcomes preserve structured code and exit-code text fallback, foreground success 0, errored/denied results 1, and background/timeout/signal/interrupted acknowledgements invent no exit code. Sidechain lines in the main transcript are excluded; separate subagent files become child sessions with ParentSessionId/SubAgentId and their prompts are never scanned. Manifest-only and Code-tab metadata emit zero-token session_rollup shells. Malformed manifests/JSONL/usage/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Code-tab manifests under claude-code-sessions (and legacy local-agent-mode-sessions) emit zero-token metadata shells with model/branch metadata; their conversation transcripts are read by the claude-code adapter to avoid double counting, so Code-tab manifests are not prompt-scanned. Windows GUI paths unverified. Live capture and pre-action gating are available through the shared claude hook adapter: user-scope ~/.claude/settings.json hooks apply to Desktop Code-tab sessions, while managed-settings.d/aperture.json hooks (Claude Code managed settings, which Claude Desktop reads) cover Desktop tasks, chats, and local Code sessions; Cowork local sessions also read device managed settings. Documented limits: the first prompt's title-generation request bypasses hooks, full-VM-sandbox and remote Cowork sessions do not read device managed settings, GUI bash tool names use mcp__workspace__bash, and UserPromptSubmit secret blocking fails open on endpoint outage by design (PreToolUse sets onFailure:block)."
    ]
  },
  {
    "agent": "claude-cowork",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "claude",
    "adapters": [
      "claude-desktop"
    ],
    "pathBundles": [
      "claude-cowork.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Claude Desktop Code-tab and Cowork manifests from claude-code-sessions and local-agent-mode-sessions with bounded recursive discovery, .zst/.zstd variants, symlink/non-regular refusal, and content-free diagnostics. Cowork manifests (vmProcessName/processName/initialMessage/systemPrompt or /sessions cwd) resolve working directories (local_\u003cuuid\u003e or UUID first-eight) for .claude/projects/\u003cencoded-cwd\u003e/\u003ccliSessionId\u003e.jsonl, sibling \u003ccliSessionId\u003e/subagents/agent-*.jsonl, and audit.jsonl fallback. Parses Claude Code-compatible JSONL user/assistant lines (user text/tool_result blocks, assistant text/thinking/tool_use blocks, Anthropic usage deduped by message id/request id with fullest-call semantics, toolUseResult envelopes with Bash code/interrupted/durationMs and Agent agentId/totalDurationMs) and audit Agent SDK-shaped lines with _audit_timestamp (synthetic/replay lines excluded; result usage is only an aggregate session_rollup fallback when no per-message usage turns exist and is never double-counted). Prompt-secret scanning is limited to genuine human user text in root Cowork sessions: main transcript user text blocks (complete \u003csystem-reminder\u003e/local-command blocks stripped; command/interrupted/task-notification/synthetic prefixes excluded) and manifest initialMessage; images, assistant text/thinking, tool arguments' file contents/edit hunks/MCP arguments/subagent prompts, tool results and toolUseResult stdout/stderr, system/progress/file-history lines, audit result text, sidechain/subagent prompts, and raw JSONL payloads are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs and safe scalar inputs (Bash command, Read/Write/Edit/MultiEdit paths, Grep/Glob patterns, LS path, WebFetch URL, WebSearch query, Task description/subagent_type without prompt, AskUserQuestion question, MCP safe scalars; never file contents, edit hunks, or subagent prompts). Results pair by tool_use_id with structured exit code/duration or derived call-to-result durations; Bash outcomes preserve structured code and exit-code text fallback, foreground success 0, errored/denied results 1, and background/timeout/signal/interrupted acknowledgements invent no exit code. Sidechain lines in the main transcript are excluded; separate subagent files become child sessions with ParentSessionId/SubAgentId and their prompts are never scanned. Manifest-only and Code-tab metadata emit zero-token session_rollup shells. Malformed manifests/JSONL/usage/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Cowork audit.jsonl fallback is read as recorded; its HMAC chain is not verified. Windows GUI/VM store paths unverified. Live capture and pre-action gating for local Cowork sessions are available through the shared claude hook adapter's managed-settings.d/aperture.json hooks; device managed settings are not read by full-VM-sandbox or remote Cowork sessions, the first-message/title request can bypass hooks, GUI bash tool names use mcp__workspace__bash, and UserPromptSubmit secret blocking fails open on endpoint outage by design (PreToolUse sets onFailure:block)."
    ]
  },
  {
    "agent": "codex",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "verified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "windows-partial"
    ],
    "hookAdapter": "codex",
    "adapters": [
      "codex"
    ],
    "pathBundles": [
      "codex.sessions",
      "codex.history",
      "codex.config"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads OpenAI Codex CLI/Desktop rollout JSONL under ${CODEX_HOME:-~/.codex}/sessions/YYYY/MM/DD and archived_sessions/ (live copies win over archived duplicates; .jsonl.zst/.jsonl.zstd supported; filename fallback uses the stable thread UUID before any resumed suffix) with bounded traversal, symlink/non-regular refusal, and content-free diagnostics. Parses session_meta (id/session id, git branch, model_provider, source.subagent.thread_spawn and forked_from_id lineage), turn_context and thread_settings_applied model/provider updates, event_msg (user_message, item_completed, token_count, agent_message, task_complete/turn_aborted, legacy exec_command_end/mcp_tool_call_begin/mcp_tool_call_end/patch_apply_end outcomes), response_item (message, function_call/custom_tool_call/local_shell_call and matching outputs, web_search_call, reasoning), token_usage_record, compacted, and legacy flat usage lines. Prompt-secret scanning is limited to genuine human prompts in root sessions: event_msg user_message and item_completed UserMessage text (deduped by text + turn id or a five-second mirror window); response_item role=user runtime/environment injections, system/developer/assistant messages, agent messages/narration, reasoning, compaction summaries, tool arguments/outputs, subagent/guardian-review prompts, and raw JSONL content are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs and safe scalar inputs only (shell/exec/exec_command/local_shell commands with shell -lc arrays reduced, apply_patch header path only, write_stdin session ids, web search queries, spawn_agent/collaboration task names or targets without messages, MCP safe scalars; never file contents, patches, prompts/messages, or outputs). Results pair by call_id with structured output metadata (exit_code/exitCode/duration_seconds/duration_ms), status/exit outcomes from exec_command_end/mcp_tool_call_end/patch_apply_end/item_completed, in-memory exit-code text fallback, explicit-duration precedence over timestamp-derived durations, and results never emit output. Usage preserves input/output/cache read/cache write counters with fresh input = input_tokens - cached - cache_write clamped; token_usage_record response ids are deduped and preferred over token_count snapshots when both exist, with per-record model/provider overrides; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Subagent/fork lineage supplies ParentSessionId/SubAgentId (child actions carry SubAgentId). Malformed JSONL/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows home dotdir verified; session/config files require an authenticated run. User hooks require host trust review; managed system hooks.json is trusted by policy and uses onFailure:block."
    ]
  },
  {
    "agent": "cursor",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "cursor",
    "adapters": [
      "cursor"
    ],
    "pathBundles": [
      "cursor.aiTracking",
      "cursor.globalStorage",
      "cursor.mcp"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Cursor IDE globalStorage state.vscdb cursorDiskKV composerData:\u003cuuid\u003e spines and bubbleId:\u003ccomposer\u003e:\u003cbubble\u003e bodies through bounded WAL-safe sqlitesafe snapshots; safe-keyed range scans and SQL length filters bound huge stores, symlink/non-regular databases are refused, and missing schema/store errors emit content-free diagnostics. Composer fullConversationHeadersOnly is authoritative for message order (legacy inline conversation arrays/maps supported as fallback), subagentInfo.parentComposerId becomes ParentSessionId/SubAgentId lineage, gitWorktree/createdOnBranch supplies GitBranch, and titles/summaries/workspace URIs are never emitted. User bubble text is prompt-scanned only for genuine human root-session prompts (attachments/context, richText, images, hidden/tool/thinking bubbles, and subagent prompts excluded); assistant text, thinking, tool arguments/rawArgs/params, results/diffs/output, and raw JSON are never prompt-scanned or emitted as prompts. Assistant response bubbles emit zero-cache turns with per-bubble or composer model provider/slug inference and tokenCount inputTokens/outputTokens (sparse zeros remain zero; no cache counters invented); thinking/tool-only bubbles emit actions instead of model turns, and sessions without turns emit a zero-token session_rollup with tool-call count. toolFormerData calls become classified actions with native call IDs and safe scalar inputs only (commands, paths, queries/patterns/URLs/names; file contents, edit hunks/diffs, patches, prompts, and tool output excluded), paired call/result actions by call ID with structured exitCode/exitCodeV2, bash foreground completed 0 / errors+rejections 1 / exit-code text fallback, no invented exit codes for cancelled/timeout/background acknowledgements, and durations derived only from explicit timingInfo bounds. Windows IDE globalStorage path unverified."
    ]
  },
  {
    "agent": "cursor-cli",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "cursor",
    "adapters": [
      "cursor-cli"
    ],
    "pathBundles": [
      "cursor.chats"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Cursor CLI/background-agent chat stores (chats/\u003cmd5\u003e/\u003cchat-id\u003e/store.db and acp-sessions/\u003cid\u003e/store.db) through bounded WAL-safe sqlitesafe snapshots; config root honors an absolute CURSOR_CONFIG_DIR, Unix $XDG_CONFIG_HOME/cursor when present, else ~/.cursor, with optional meta.json sidecar. meta key '0' hex JSON supplies agentId/latestRootBlobId/createdAt/lastUsedModel/subagentInfo; the content-addressed blobs root DAG is walked from latestRootBlobId (field 1 JSON prompt-message ids, field 13/11 compaction summary archives, field 8 legacy protobuf turns) instead of dead/stale blobs, with bounded legacy flat-store fallback. Prompt-secret scanning is limited to human \u003cuser_query\u003e text or non-context legacy user text; injected context wrappers, summaries, system/assistant text, reasoning, tool arguments/results, and child/subagent stores are excluded. Assistant prompt messages emit zero-token turns with model/provider inference and per-message tool-call counts; tool-call parts become classified actions with native call IDs and safe scalar inputs only (commands, paths, patterns, URLs/queries/descriptions, safe MCP scalars; file contents, replacement strings, prompts, and outputs excluded), paired with role=tool results by toolCallId using structured highLevel output, text exit-code fallback, shell success 0 / errors+denials 1 / cancelled+timeout+background without invented exits, explicit durations, and child-action SubAgentId. Symlink/non-regular artifacts are refused; malformed/missing schema, root, blobs, meta, sidecar, open failures, and parse limits emit content-free diagnostics. Shares the Cursor hook adapter (~/.cursor/hooks.json, also honoring project .cursor/hooks.json) with the IDE. Cursor CLI honors preToolUse tool gating and native permission deny responses; headless -p runs currently skip beforeSubmitPrompt, so prompt-secret prevention is not claimed in headless mode. Windows paths unverified."
    ]
  },
  {
    "agent": "opencode",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "verified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "windows-partial"
    ],
    "hookAdapter": "opencode",
    "adapters": [
      "opencode"
    ],
    "pathBundles": [
      "opencode.db",
      "opencode.storage",
      "opencode.config"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads OpenCode SQLite store under ${XDG_DATA_HOME:-~/.local/share}/opencode (honoring OPENCODE_DB absolute/relative/:memory: and channel database names) plus legacy storage/ JSON trees (session/\u003cproject\u003e/\u003cid\u003e.json, message/\u003csession\u003e/\u003cid\u003e.json, part/\u003cmessage\u003e/\u003cid\u003e.json; DB sessions win over legacy duplicates) through bounded WAL-safe snapshots and symlink/non-regular refusal. Supports v1 session/message/part tables and v2 session_v2/session_message tables (v2 preferred when populated; dynamic column projections tolerate schema drift). Prompt-secret scanning is limited to genuine human user text parts in root sessions (non-summary/non-internal-agent user messages, non-synthetic/non-ignored text parts; v2 user message text only); synthetic/ignored/system/skill text, files/attachments, internal agents, compaction summaries, assistant text/reasoning, subtask prompts, tool arguments/outputs, child-session prompts, and raw DB/JSON payloads are never prompt-scanned or emitted. Assistant message token counters become usage turns preserving OpenCode's disjoint counters (fresh input, output + reasoning folded into output, cache read/write) with per-message tool-call counts and step-finish token fallback; sessions without usage emit a zero-token session_rollup (using session aggregate counters when no per-message turns exist). Tool parts become classified actions with native call IDs and safe scalar inputs only (commands, paths, patterns, URLs/queries, task description/subagent_type, question text, skill names, safe MCP scalars; apply_patch header path only; never prompts, file contents, edit hunks/patches, messages, or outputs), paired call/results for completed/error states with metadata exit codes, status-error exit 1, shell output exit-code text fallback, and state start/end durations (pending/running call-only). Parent/child sessions emit with ParentSessionId/SubAgentId lineage and child actions carry SubAgentId. Symlinked/non-regular DB, storage roots, legacy directories/files are refused; malformed rows/JSON, snapshot/query failures, and parse limits emit content-free diagnostics. Windows XDG-style directories verified; SQLite session files not probed."
    ]
  },
  {
    "agent": "gemini-cli",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "verified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed"
    ],
    "hookAdapter": "gemini",
    "adapters": [
      "gemini-cli"
    ],
    "pathBundles": [
      "gemini-cli.chats",
      "gemini-cli.settings"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Gemini CLI chat recordings under ${GEMINI_CLI_HOME:-~/.gemini}/tmp/\u003cproject\u003e/chats and the sandbox runtime root ~/.cache/.gemini/tmp, including nested subagent transcripts, bounded .jsonl.zst/.jsonl.zstd and legacy .json/.json.zst/.json.zstd variants (JSONL preferred over duplicate legacy JSON), symlink/non-regular refusal, and content-free diagnostics. Accumulates repeated message records by id (latest line wins, first position preserved), handles $rewindTo, $patch (content/toolCalls results/removeIds/orderIds), $set metadata/messages, legacy message_update token backfill, and repeated header metadata. Prompt-secret scanning is limited to genuine human user text in root sessions: visible text parts on user messages without functionResponse carriers; thought parts, displayContent, /? or \u003csession_context\u003e/\u003chook_context\u003e harness messages, assistant content/thoughts, tool arguments/outputs, subagent prompts, and raw JSON/JSONL are never prompt-scanned or emitted. Token summaries fold tool-use prompt tokens into input and thoughts into output (fresh input = input + tool - cached clamped; cached read preserved) with provider inference and per-message tool-call counts; sessions without usage emit a zero-token session_rollup with tool-call count. Tool calls from functionCall content parts and toolCalls records merge/dedupe by id, preserve native/synthetic call IDs and safe scalar inputs only (commands, paths, patterns, URLs/queries, questions, skill names, safe MCP scalars; apply_patch header path only; never prompts, file contents, edit hunks/patches, or outputs), and pair with functionResponse parts/toolCalls.result/status/timestamp; result actions preserve structured exit codes, status-error/denied/rejected 1, shell foreground success 0, in-memory exit-code text fallback, cancelled/timeout/background acknowledgements without invented exits, explicit durations over derived call-to-result deltas, and never emit output. Subagent metadata/path lineage supplies ParentSessionId/SubAgentId (child actions carry SubAgentId). Malformed JSONL/JSON/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows home dotdir verified. Host hook crash/timeout is upstream fail-open; generated hook exits 2 on errors."
    ]
  },
  {
    "agent": "copilot-cli",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "verified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "windows-partial"
    ],
    "hookAdapter": "copilot",
    "adapters": [
      "copilot-cli"
    ],
    "pathBundles": [
      "copilot-cli.sessions",
      "copilot-cli.mcp"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads GitHub Copilot CLI session event logs under ${COPILOT_HOME:-~/.copilot}/session-state (\u003csession-id\u003e/events.jsonl plus rotated events.*.jsonl/.jsonl.zst parts and legacy flat \u003csession-id\u003e.jsonl) with symlink/non-regular refusal and content-free diagnostics. Parses session.start format version (future versions refused), startTime/context branch/repository, session.resume/model_change/turn_start model updates, assistant.message toolRequests deduped against tool.execution_start/tool.user_requested, and tool.execution_complete pairing by toolCallId; tool actions preserve native ToolNames/IDs with safe scalar inputs only (commands, workdirs, paths, URLs/queries/patterns/names; file contents, patches/diffs, prompts, and tool output excluded), structured shellExecution/shell_exit/terminal exit codes and in-memory exit-code text fallback, shell foreground success 0, errors/denied/rejected 1, no invented exit codes for cancelled/background/timeout acknowledgements, and durations from explicit start/complete timestamps. Prompt-secret scanning is limited to genuine human root user.message content (source absent/user, not autopilot continuation, runtime-notice prefixes excluded); transformedContent, attachments, skill/agent/command/schedule/autopilot sources, assistant text/reasoning, system messages, tool arguments, and tool outputs are never prompt-scanned or emitted. session.usage_record per-call usage is deduped by accounting source+usage id/apiCallId/event id and emits turns with fresh input = inputTokens - cacheRead - cacheWrite (clamped), cache read/write preserved, reasoningTokens never double-added; fallback order is last cumulative session.shutdown modelMetrics snapshot (never double-counted), assistant.message.outputTokens fallback turns, then zero-token session_rollup with tool-call count. Rotated-log checkpoint replays, ephemeral records, and duplicate event IDs are skipped. Subagent-tagged events (top-level agentId) become child sessions with ParentSessionId/SubAgentId lineage (child actions carry SubAgentId) and child prompts are never scanned. Malformed JSONL/events, unsupported versions, read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows home + runtime cache dirs verified; session files not probed on a real Windows host."
    ]
  },
  {
    "agent": "vscode",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "copilot",
    "adapters": [
      "vscode"
    ],
    "pathBundles": [
      "vscode.workspaceStorage"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads VS Code-family chat storage under workspaceStorage roots (Code, Code - Insiders, VSCodium, remote/server data roots) plus sibling globalStorage emptyWindowChatSessions and transferredChatSessions and no-workspace storage, honoring VSCODE_APPDATA, VSCODE_AGENT_FOLDER, and Linux XDG_CONFIG_HOME (Win32 avoids XDG env overrides), with bounded recursive discovery, .json/.jsonl/.json.zst/.json.zstd/.jsonl.zst/.jsonl.zstd variants (JSONL preferred over duplicate legacy JSON per base), symlink/non-regular refusal, and content-free diagnostics. Replays append-only CRDT logs (kind 0 initial root, kind 1 set key-path, kind 2 push with optional i truncation, kind 3 delete preserving nil slots) with malformed operation/line and path/type guards, parses legacy snapshots, and optionally parses GitHub.copilot-chat/transcripts JSONL records (session.start, user.message, assistant.message/toolRequests, tool.execution_start, tool.execution_complete, assistant.turn_end). Prompt-secret scanning is limited to visible human root prompt text: request message string/text (or only parts with kind text) and transcript user.message content; system-initiated, hidden/request-hidden, request-source-tagged, confirmation, and labelled synthetic requests are excluded, as are variable/attachment values, thinking/assistant text, edit groups, tool arguments/outputs, result metadata/errors/timings, and raw JSON. Each request slot emits a turn with native requestId (fallback extId:index), ms-precision RFC3339Nano timestamps, bounds from creationDate/lastMessageDate/request/response/modelState timestamps or file mtime fallback, preserved promptTokens/completionTokens counters (fallbacks lastCallCompletionTokens, modelTotals, latestModelCall, result.metadata) with explicit cache read/write buckets only, per-request tool-call counts, and result.metadata.resolvedModel-over-modelId provider inference retaining raw slugs. Tool invocations (toolInvocationSerialized/toolInvocation) become classified actions with native toolCallId/raw toolId and safe scalar inputs only (executed terminal commandLine userEdited/toolEdited/original, safe tool-family/MCP keys, apply_patch header path; never invocation/past text, file contents, edit hunks, prompts, or output), paired with result actions for completed/terminal states carrying terminalCommandState exitCode/duration/timestamp, resultDetails.isError/resultError, denied bool false/type 0 (type 5 skipped), in-memory exit-code text fallback, shell foreground success 0, error/denied 1, no invented exits for cancelled/timeout/background, explicit duration over startedAt/completedAt deltas, dedupe by toolCallId, and subAgentInvocationId action lineage. Transcript tools pair execution_start/complete by toolCallId and never emit result/reasoning content. Malformed JSON/JSONL/CRDT operations/requests, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Copilot Chat shares the Copilot hook adapter; editor globalStorage Windows paths remain unverified."
    ]
  },
  {
    "agent": "cline",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "cline-ide",
    "adapters": [
      "roo-family"
    ],
    "pathBundles": [
      "cline-ext.tasks"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads shared Cline/Roo/Kilo/Zoo task directories (tasks/\u003cid\u003e/ with bounded .zst/.zstd variants and symlink/non-regular refusal) for api_conversation_history.json (legacy claude_messages.json), ui_messages.json, and history_item.json. Parses Anthropic-style API messages (user text blocks with \u003cenvironment_details\u003e stripping and \u003cuser_message\u003e unwrapping, assistant tool_use blocks with object/JSON-string inputs, user tool_result blocks paired by tool_use_id; isSummary/isTruncationMarker/type:\"reasoning\" excluded) and UI api_req_started/api_req_finished text JSON plus legacy direct token fields (fresh input max(0, tokensIn-cacheWrites-cacheReads), apiProtocol provider when present). Prompt-secret scanning is limited to genuine human user text in root tasks (no parentTaskId and no child rootTaskId): API user text blocks, \u003cuser_message\u003e inside tool_result only for paired ask_followup_question/execute_command calls, approval feedback JSON ({\"status\":\"approved\"|\"denied\",\"feedback\":...}), root history_item.task, UI say user_feedback always, and UI first say text only when no API history exists. Ask-followup questions, environment details, images, summaries/truncation markers, top-level reasoning/thinking/assistant text, tool results/outputs, and subagent prompts are never prompt-scanned or emitted. Tool uses become classified actions with native call IDs (execute_command to bash, read_file to read, write_to_file to write, apply_diff/edit/edit_file/search_replace/search_and_replace/apply_patch to edit, search_files/codebase_search to search, list_files to glob/search, new_task to agent, use_mcp_tool/access_mcp_resource/native mcp_* to mcp) with safe scalar inputs only (read_file path(s) including legacy files, tool file paths, apply_patch header path only, search regex/query, list path, MCP server/tool or resource URI without arguments, question, new_task mode only, mode_slug, artifact_id, slash command, skill name, image path, todo list, completion result; no file contents, edit hunks, patches, tool output, or subagent prompts). Results pair by tool_use_id with derived call-to-result durations when message timestamps allow; bash output exits use \"Exit code: N\" fallback, foreground success 0, errored/denied results 1, and running/timeout/signal/undefined acknowledgements invent no exit code. When API history has no tool actions, UI ask/say command, ask/say tool ClineSayTool JSON, and ask use_mcp_server provide call-only fallback actions with synthesized call IDs. Sessions without usage emit a zero-token session_rollup with the tool-call count (and last apiProtocol provider when present). history_item.json parentTaskId/rootTaskId lineage supplies ParentSessionId/SubAgentId (including action SubAgentId); child tasks never have prompts scanned. Malformed JSON/messages/usage/history, compressed/read failures, symlink refusals, and task/session/message/action/turn limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via extensionless executable files in ~/Documents/Cline/Hooks/ (enable Hooks in Cline settings; workspace .clinerules/hooks/ hooks run alongside); host documents Cline hooks as Unix/macOS only, Windows unsupported; PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design. Windows paths unverified."
    ]
  },
  {
    "agent": "roo",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "roo-family"
    ],
    "pathBundles": [
      "roo-ext.tasks"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads shared Cline/Roo/Kilo/Zoo task directories (tasks/\u003cid\u003e/ with bounded .zst/.zstd variants and symlink/non-regular refusal) for api_conversation_history.json (legacy claude_messages.json), ui_messages.json, and history_item.json. Parses Anthropic-style API messages (user text blocks with \u003cenvironment_details\u003e stripping and \u003cuser_message\u003e unwrapping, assistant tool_use blocks with object/JSON-string inputs, user tool_result blocks paired by tool_use_id; isSummary/isTruncationMarker/type:\"reasoning\" excluded) and UI api_req_started/api_req_finished text JSON plus legacy direct token fields (fresh input max(0, tokensIn-cacheWrites-cacheReads), apiProtocol provider when present). Prompt-secret scanning is limited to genuine human user text in root tasks (no parentTaskId and no child rootTaskId): API user text blocks, \u003cuser_message\u003e inside tool_result only for paired ask_followup_question/execute_command calls, approval feedback JSON ({\"status\":\"approved\"|\"denied\",\"feedback\":...}), root history_item.task, UI say user_feedback always, and UI first say text only when no API history exists. Ask-followup questions, environment details, images, summaries/truncation markers, top-level reasoning/thinking/assistant text, tool results/outputs, and subagent prompts are never prompt-scanned or emitted. Tool uses become classified actions with native call IDs (execute_command to bash, read_file to read, write_to_file to write, apply_diff/edit/edit_file/search_replace/search_and_replace/apply_patch to edit, search_files/codebase_search to search, list_files to glob/search, new_task to agent, use_mcp_tool/access_mcp_resource/native mcp_* to mcp) with safe scalar inputs only (read_file path(s) including legacy files, tool file paths, apply_patch header path only, search regex/query, list path, MCP server/tool or resource URI without arguments, question, new_task mode only, mode_slug, artifact_id, slash command, skill name, image path, todo list, completion result; no file contents, edit hunks, patches, tool output, or subagent prompts). Results pair by tool_use_id with derived call-to-result durations when message timestamps allow; bash output exits use \"Exit code: N\" fallback, foreground success 0, errored/denied results 1, and running/timeout/signal/undefined acknowledgements invent no exit code. When API history has no tool actions, UI ask/say command, ask/say tool ClineSayTool JSON, and ask use_mcp_server provide call-only fallback actions with synthesized call IDs. Sessions without usage emit a zero-token session_rollup with the tool-call count (and last apiProtocol provider when present). history_item.json parentTaskId/rootTaskId lineage supplies ParentSessionId/SubAgentId (including action SubAgentId); child tasks never have prompts scanned. Malformed JSON/messages/usage/history, compressed/read failures, symlink refusals, and task/session/message/action/turn limits emit content-free diagnostics. No live hook adapter is claimed for Roo. Current live support remains unsupported: Roo Code exposes no user-configurable lifecycle hook file (the Claude-compatible hooks work was exploratory/unmerged and current docs verify no hooks surface); no live hook adapter is claimed. Windows paths unverified."
    ]
  },
  {
    "agent": "cline-standalone",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "cline",
    "adapters": [
      "roo-family"
    ],
    "pathBundles": [
      "cline-standalone.tasks"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads shared Cline/Roo/Kilo/Zoo task directories (tasks/\u003cid\u003e/ with bounded .zst/.zstd variants and symlink/non-regular refusal) for api_conversation_history.json (legacy claude_messages.json), ui_messages.json, and history_item.json. Parses Anthropic-style API messages (user text blocks with \u003cenvironment_details\u003e stripping and \u003cuser_message\u003e unwrapping, assistant tool_use blocks with object/JSON-string inputs, user tool_result blocks paired by tool_use_id; isSummary/isTruncationMarker/type:\"reasoning\" excluded) and UI api_req_started/api_req_finished text JSON plus legacy direct token fields (fresh input max(0, tokensIn-cacheWrites-cacheReads), apiProtocol provider when present). Prompt-secret scanning is limited to genuine human user text in root tasks (no parentTaskId and no child rootTaskId): API user text blocks, \u003cuser_message\u003e inside tool_result only for paired ask_followup_question/execute_command calls, approval feedback JSON ({\"status\":\"approved\"|\"denied\",\"feedback\":...}), root history_item.task, UI say user_feedback always, and UI first say text only when no API history exists. Ask-followup questions, environment details, images, summaries/truncation markers, top-level reasoning/thinking/assistant text, tool results/outputs, and subagent prompts are never prompt-scanned or emitted. Tool uses become classified actions with native call IDs (execute_command to bash, read_file to read, write_to_file to write, apply_diff/edit/edit_file/search_replace/search_and_replace/apply_patch to edit, search_files/codebase_search to search, list_files to glob/search, new_task to agent, use_mcp_tool/access_mcp_resource/native mcp_* to mcp) with safe scalar inputs only (read_file path(s) including legacy files, tool file paths, apply_patch header path only, search regex/query, list path, MCP server/tool or resource URI without arguments, question, new_task mode only, mode_slug, artifact_id, slash command, skill name, image path, todo list, completion result; no file contents, edit hunks, patches, tool output, or subagent prompts). Results pair by tool_use_id with derived call-to-result durations when message timestamps allow; bash output exits use \"Exit code: N\" fallback, foreground success 0, errored/denied results 1, and running/timeout/signal/undefined acknowledgements invent no exit code. When API history has no tool actions, UI ask/say command, ask/say tool ClineSayTool JSON, and ask use_mcp_server provide call-only fallback actions with synthesized call IDs. Sessions without usage emit a zero-token session_rollup with the tool-call count (and last apiProtocol provider when present). history_item.json parentTaskId/rootTaskId lineage supplies ParentSessionId/SubAgentId (including action SubAgentId); child tasks never have prompts scanned. Malformed JSON/messages/usage/history, compressed/read failures, symlink refusals, and task/session/message/action/turn limits emit content-free diagnostics. Standalone Cline CLI tasks plus live PreToolUse + UserPromptSubmit hooks; global hook scripts at ~/.cline/hooks return cancel/errorMessage JSON. Hosted Windows probes observed the `~/.cline/data` root (`data/db/sessions.db`) after `cline history`; `data/tasks` transcripts appear after a session."
    ]
  },
  {
    "agent": "kilo",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "kilo",
    "adapters": [
      "roo-family"
    ],
    "pathBundles": [
      "kilo-ext.tasks"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads shared Cline/Roo/Kilo/Zoo task directories (tasks/\u003cid\u003e/ with bounded .zst/.zstd variants and symlink/non-regular refusal) for api_conversation_history.json (legacy claude_messages.json), ui_messages.json, and history_item.json. Parses Anthropic-style API messages (user text blocks with \u003cenvironment_details\u003e stripping and \u003cuser_message\u003e unwrapping, assistant tool_use blocks with object/JSON-string inputs, user tool_result blocks paired by tool_use_id; isSummary/isTruncationMarker/type:\"reasoning\" excluded) and UI api_req_started/api_req_finished text JSON plus legacy direct token fields (fresh input max(0, tokensIn-cacheWrites-cacheReads), apiProtocol provider when present). Prompt-secret scanning is limited to genuine human user text in root tasks (no parentTaskId and no child rootTaskId): API user text blocks, \u003cuser_message\u003e inside tool_result only for paired ask_followup_question/execute_command calls, approval feedback JSON ({\"status\":\"approved\"|\"denied\",\"feedback\":...}), root history_item.task, UI say user_feedback always, and UI first say text only when no API history exists. Ask-followup questions, environment details, images, summaries/truncation markers, top-level reasoning/thinking/assistant text, tool results/outputs, and subagent prompts are never prompt-scanned or emitted. Tool uses become classified actions with native call IDs (execute_command to bash, read_file to read, write_to_file to write, apply_diff/edit/edit_file/search_replace/search_and_replace/apply_patch to edit, search_files/codebase_search to search, list_files to glob/search, new_task to agent, use_mcp_tool/access_mcp_resource/native mcp_* to mcp) with safe scalar inputs only (read_file path(s) including legacy files, tool file paths, apply_patch header path only, search regex/query, list path, MCP server/tool or resource URI without arguments, question, new_task mode only, mode_slug, artifact_id, slash command, skill name, image path, todo list, completion result; no file contents, edit hunks, patches, tool output, or subagent prompts). Results pair by tool_use_id with derived call-to-result durations when message timestamps allow; bash output exits use \"Exit code: N\" fallback, foreground success 0, errored/denied results 1, and running/timeout/signal/undefined acknowledgements invent no exit code. When API history has no tool actions, UI ask/say command, ask/say tool ClineSayTool JSON, and ask use_mcp_server provide call-only fallback actions with synthesized call IDs. Sessions without usage emit a zero-token session_rollup with the tool-call count (and last apiProtocol provider when present). history_item.json parentTaskId/rootTaskId lineage supplies ParentSessionId/SubAgentId (including action SubAgentId); child tasks never have prompts scanned. Malformed JSON/messages/usage/history, compressed/read failures, symlink refusals, and task/session/message/action/turn limits emit content-free diagnostics. Live tool.execute.before plugin at ~/.config/kilo/plugin/aperture-policy.ts (auto-loaded by Kilo CLI and VS Code extension via Bun) fails closed on deny/hold/unreachable. Host chat.message cannot reliably block prompts, so prompt-secret prevention is not claimed. Windows paths unverified."
    ]
  },
  {
    "agent": "goose",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "goose",
    "adapters": [
      "goose"
    ],
    "pathBundles": [
      "goose.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Goose SQLite sessions.db through bounded WAL-safe snapshots (dynamic session/message/usage_ledger columns across schema versions) plus legacy per-session JSONL (.jsonl/.jsonl.zst/.jsonl.zstd; database sessions win over duplicate legacy ids) under GOOSE_PATH_ROOT absolute override (\u003croot\u003e/data/sessions), Unix XDG_DATA_HOME/ ~/.local/share/goose/sessions, and Windows appdata/Block/goose/data/sessions, with bounded discovery, symlink/non-regular refusal, and content-free diagnostics. Parses session metadata (provider/model config, parent_session_id lineage, session_type sub_agent, created/updated bounds, accumulated token columns), content blocks (text, toolRequest/toolCall compatibility, toolResponse/toolResult, thinking/redactedThinking, image/document, systemNotification/error, ignored toolConfirmationRequest/actionRequired), and legacy message shapes. Prompt-secret scanning is limited to visible human user text in root sessions: user text blocks with userVisible/agentVisible not false, without turnContext/compactionSummary flags and with user audience allowed; child/subagent prompts, hidden/agent-only text, compaction summaries, turn-context events, assistant text, thinking/reasoning, images/documents, actionRequired/toolConfirmationRequest payloads, tool arguments/outputs, and raw JSON/SQLite payloads are never prompt-scanned or emitted. Tool calls preserve native ids/raw tool names with safe scalar inputs only (developer__shell command, write/edit/tree/read paths, read_image path/url, web fetch/search URL/query, apply_patch header path, MCP safe scalars; never file contents, before/after edits, patch bodies, prompts, or outputs); toolResponse/toolResult blocks pair by id with structuredContent exit_code/timed_out/duration, result wrapper error/isError, in-memory Command exited with code/Exit code text fallback, denied/declined 1, shell foreground success 0, errors 1, cancelled/background/timeout acknowledgements without invented exits, explicit duration over message timestamp delta, duplicate response dedupe, and child-action SubAgentId. Usage prefers usage_ledger per-provider-call rows (per-row model, fresh input = input_tokens - cache_read_tokens - cache_write_tokens clamped, cache read/write preserved, output preserved), falling back to assistant message metadata_json.usage with inference provider/resolvedModel and per-message tool-call counts, then session aggregate columns as a session_rollup; sessions with messages but no usage emit a zero-token session_rollup with tool-call count. Child/subagent sessions carry ParentSessionId/SubAgentId lineage and child prompts are never scanned. Malformed rows/content/metadata/usage/tool calls, SQLite/read failures, symlink refusals, and parse limits emit content-free diagnostics. Goose retains its live PreToolUse hook plugin (on_failure block); host UserPromptSubmit is observation-only so prompt-secret blocking is unavailable; Windows desktop paths remain unverified."
    ]
  },
  {
    "agent": "zed",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "zed"
    ],
    "pathBundles": [
      "zed.threads"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads Zed agent-panel threads from the threads SQLite store via bounded WAL-safe snapshots with dynamic columns (id, updated_at, created_at, parent_id, data_type, data; summary/folder_paths ignored). Decodes bounded zstd or plain JSON thread blobs across current DbThread 0.3.0/SharedThread 1.0.0 messages (User/Agent/Resume/Compaction, UserMessageContent text/mention/image, AgentMessageContent text/thinking/redacted thinking/tool use with tool_results) and legacy 0.2.0/0.1.0/pre-version segments/text/tool_uses/tool_results shapes; future versions are refused. Prompt-secret scanning is limited to genuine human user text in root sessions (no parent_id/subagent_context parent/depth): current UserMessageContent::Text parts and legacy non-hidden user text/segments only. Mentions (attached files, symbols, rules, threads, diffs, URLs, skills), images, compaction summaries/provider-native compaction, Resume markers, system/thinking/assistant text, tool argument contents (write content, edit hunks, agent/thread prompts), tool results/outputs, draft prompts, detailed summaries, project snapshots, sandbox grants, and raw JSON/DB payloads are never prompt-scanned or emitted as prompt text. Tool uses become classified actions with native call IDs (terminal/sandboxed_terminal to bash, edit_file/write_file/read_file, grep/find_path/list_directory, search_web/fetch to egress fetch, spawn_agent to agent, create_thread/ask_user/skill/diagnostics/apply_code_action/rename_symbol/path operations and MCP mcp: names); built-in inputs reduce to scalar command/path/query/url/pattern/label/title/question inputs without file contents or subagent/thread prompts. Results pair by tool_use_id and parse terminal output failed-with-exit-code text or structured exit_code fallback; foreground terminal success emits exit 0, errored results exit 1, and timeout/user-stopped/unexpected-termination acknowledgements invent no exit code; no per-message timestamps or tool durations exist, so turns/actions use updated_at fallback and no durations are invented. Request token usage maps (current) or legacy arrays become turns preserving fresh input plus cache read/creation counters (Zed input excludes cache) with per-request tool-call counts; cumulative_token_usage remainder tops up to the exact total without double-counting, and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Subagent child threads carry SubAgentId/ParentSessionId from row parent_id or subagent_context and their prompts are never scanned. Malformed JSON/messages/usage/timestamps, unsupported versions, and zstd/read failures emit content-free diagnostics. Windows GUI paths unverified; no live hook adapter is claimed. Current live support remains unsupported: the Zed built-in agent exposes no PreToolUse/UserPromptSubmit hook API (feature discussions remain open); external agents over ACP are owned by their own hook adapters; no local hook adapter is claimed."
    ]
  },
  {
    "agent": "qwen-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified"
    ],
    "hookAdapter": "qwen",
    "adapters": [
      "qwen-code"
    ],
    "pathBundles": [
      "qwen-code.chats"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads Qwen Code ChatRecord JSONL under ${QWEN_HOME:-~/.qwen}/projects/\u003csanitized-cwd\u003e (chats/*.jsonl, chats/archive/*.jsonl, subagents/\u003cparentSessionId\u003e/agent-\u003cagentId\u003e.jsonl) and legacy tmp/*/chats/*.jsonl with bounded chat/archive/subagent traversal, sidecar *.ledger.jsonl/runtime/title exclusion, symlink/non-regular refusal, and content-free diagnostics. Parses ChatRecord records (uuid/parentUuid/sessionId/timestamp/type/subtype/gitBranch/message/usageMetadata/model/toolCallResult; future-unknown subtypes tolerated; system records ignored) with visible non-thought user text parts prompt-scanned only in lineage-free root sessions (thought/inlineData/fileData parts, tool_result functionResponse records, assistant text, tool arguments, tool outputs, system compression/telemetry records, and subagent prompts never scanned or emitted). Assistant usageMetadata emits turns preserving Gemini/Qwen semantics (fresh input = promptTokenCount - cachedContentTokenCount clamped; output = candidatesTokenCount + thoughtsTokenCount; cacheRead = cachedContentTokenCount; no invented cache writes) with model/provider inference and per-record functionCall counts. functionCall parts become classified actions with native call IDs and safe scalar inputs only (commands, paths, URLs, queries/patterns/names; file contents, edit hunks, patches, prompts, and output excluded), paired with tool_result functionResponse parts via toolCallResult.callId, functionResponse id, tool-name/order fallback, and toolCallResult metadata (status/durationMs/error/resultDisplay never emitted except exit parsing); structured exit codes and shell/prefix exit-code text fallback parsed in memory, foreground success 0, error/failed/denied results 1, cancelled/background/timeout acknowledgements invent no exit code, explicit durationMs preserved and durations otherwise derived only from explicit call/result record timestamps. Subagent files become child sessions with ParentSessionId/SubAgentId lineage (child action SubAgentId) and child prompts are never scanned. Sessions without usage emit zero-token session_rollup with tool-call count. Malformed JSONL/records, read failures, symlink refusals, and parse limits emit content-free diagnostics. Live hooks and managed staging delivered; host fixture verification still pending. Hosted Windows probes observed the `~/.qwen` root (`extensions/`, `extension-store/`) after `qwen -l`; `projects/` transcripts appear after a session."
    ]
  },
  {
    "agent": "kiro",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "kiro",
    "adapters": [
      "kiro"
    ],
    "pathBundles": [
      "kiro.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Kiro IDE workspace-sessions/\u003cbase64-workspace\u003e/ session JSON documents and sibling sessions.json indexes (dateCreated epoch-ms string/workspaceDirectory) plus execution docs under sibling kiro.kiroagent/\u003cprofile\u003e/\u003cdir\u003e/\u003cexecution-hash\u003e (executionId/chatSessionId/startTime/endTime/status/actions) with bounded traversal, symlink/non-regular refusal, and content-free diagnostics. Parses selectedModel with provider inference into zero-token assistant history turns (executionId links supply per-turn timestamps and tool-call counts; Kiro IDE persists no token counters locally and execution usageSummary credits are never converted to tokens); sessions without assistant entries emit a zero-token session_rollup. Prompt-secret scanning is limited to visible non-image text blocks (or string content) of user history entries; editorState/contextItems, promptLogs completions, assistant content, execution input prompt replays, tool arguments' file contents/edit hunks, tool outputs, subagent reports, and raw JSON are never scanned or emitted. Execution actions become classified actions with native action IDs and safe scalar inputs only (runCommand command, readFiles/readCode path(s), create/replace path, invokeSubAgent description/name without prompt; file contents/diffs/prompts/outputs excluded), with call-only actions for Pending/Accepted/Running states and paired call/results for terminal states with structured output exitCode/exit_code or in-memory exit-code text fallback, shell foreground success 0, failed/error/denied/rejected 1, cancelled/background/timeout acknowledgements without invented exit codes, and durations from explicit emittedAt/endTime timestamps. Sub-agent actions tagged with subExecutionId become child sessions with ParentSessionId/SubAgentId lineage (child action SubAgentId). Malformed session/execution JSON, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via ~/.kiro/hooks/aperture-policy.json; PreToolUse fails closed on errors and UserPromptSubmit prompt-secret prevention fails open on outage by design. Windows GUI paths unverified."
    ]
  },
  {
    "agent": "openhands",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "openhands",
    "adapters": [
      "openhands"
    ],
    "pathBundles": [
      "openhands.conversations"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads OpenHands event-sourced conversation directories under ~/.openhands/conversations/\u003cid\u003e/events/*.json(.zst) via filename-sequence ordering, bounded reads, symlink/non-regular refusal, and content-free diagnostics. Parses MessageEvent prompt text only for genuine human source=user content (agent/environment/synthetic framework messages, images/attachments, system prompts, condensation summaries, thoughts/reasoning, and raw JSON never prompt-scanned or emitted), ActionEvent tool calls (TerminalAction -\u003e bash command, FileEditorAction -\u003e read/write/edit path only with file_text/old_str/new_str excluded, MCPToolAction -\u003e safe server/tool names, DelegateAction -\u003e agent, Think/Finish/TaskTracker actions ignored) into classified actions with native call IDs and safe scalar inputs only, ObservationEvent / UserRejectObservation / AgentErrorEvent pairing by tool_call_id/action_id/tool_name with structured observation/metadata/extras exit codes, in-memory exit-code text fallback, foreground shell success 0, errors/denials/rejections 1, timeout/cancelled acknowledgements without invented exit codes, and durations derived only from explicit action/observation timestamps; observation outputs are never emitted. ConversationStateUpdateEvent usage_to_metrics.\u003ccomponent\u003e token_usages (or the latest event llm_metrics snapshot, else accumulated_token_usage rollup) become turns preserving prompt/completion/cache read/cache write counters with fresh input = prompt_tokens - cache_read_tokens - cache_write_tokens clamped and reasoning_tokens never double-added; sessions without metrics emit zero-token session_rollup with tool-call count. Naive UTC event timestamps normalize to RFC3339; malformed JSON events, read failures, symlink refusals, and parse limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via ~/.openhands/hooks.json (project .openhands/hooks.json takes precedence when present); PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design. Hosted Linux and self-hosted macOS probes observed the `~/.openhands` root after a non-TTY `openhands` invocation; the 1.16.0 CLI failed during Windows startup before creating that directory, so Windows paths remain unverified."
    ]
  },
  {
    "agent": "continue",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-partial"
    ],
    "adapters": [
      "continue"
    ],
    "pathBundles": [
      "continue.sessions"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads Continue local chat sessions under ${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions/\u003csession-id\u003e.json with bounded .json.zst/.json.zstd compressed variants and the sessions.json metadata index (dateCreated epoch-ms string supplies the start bound; session file mtime supplies the end bound and event fallback timestamp because Continue persists no per-message timestamps or tool durations). Parses user/assistant/thinking/system/tool history items with string or text/imageUrl content parts, assistant toolCalls and toolCallStates (status/output/parsedArgs) plus legacy standalone tool messages. Compaction items carrying conversationSummary and Continue's synthetic post-compaction user turn \"continue\" are excluded. Prompt-secret scanning is limited to visible human user text in lineage-free root sessions: images, contextItems, editorState duplicates, promptLogs, system/thinking roles, assistant text/reasoning, compaction summaries, synthetic continuation turns, tool arguments' file contents/edit hunks, tool results/outputs, and raw JSON payloads are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with call IDs (Bash/Read/Write/Edit/MultiEdit/Fetch/Search/List/AskQuestion/Skills/Diff/Checklist/CheckBackgroundJob/Exit/ReportFailure/UploadArtifact/Subagent/Status and MCP identities); completed toolCallStates (done/errored/canceled) pair call/result actions, generated/generating/calling states emit call-only actions, and standalone tool messages pair results by call ID with deduplication against toolCallStates. Bash output text supplies exit-code fallback from \"Command failed with exit code N\" and \"Error (exit code N):\" forms, foreground successes emit exit 0, errored/canceled results emit exit 1, background/timeout acknowledgements invent no exit code, and no durations are invented. Assistant usage turns are preferred when present, preserving fresh input plus cache read/write counters and per-message tool-call counts (Continue normalized/Anthropic-shaped cache details are separate from promptTokens and not subtracted; standard OpenAI cached_tokens-only details are subtracted from prompt_tokens); cumulative session usage is only an aggregate session_rollup fallback (never double-counted), and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Model metadata comes from per-message usage or chatModelTitle with provider inference. Continue does not persist session parent/subagent lineage or subagent conversations: Subagent tool calls emit agent actions only. Symlinked/non-regular roots, index, and session artifacts are refused; malformed JSON/index/history items and compressed/read failures emit content-free diagnostics. Upstream Continue contains a Claude-Code-compatible hook subsystem in extensions/cli/src/hooks/, but its firePreToolUse/fireUserPromptSubmit functions have no callers in Continue's tool or prompt execution paths and are not fired by the current host, so live capture/pre-action is unsupported and not claimed. Hosted Windows probes discovered the `~/.continue/sessions` bundle (`sessions.json`) after `cn ls`; session rows remain unprobed. Current live support remains unsupported: although Continue ships a Claude-Code-shaped hooks config loader, firePreToolUse/fireUserPromptSubmit have no call sites in current tool/prompt execution paths (headless hooks never fire in live tests); no live hook adapter is claimed until upstream wires the hooks."
    ]
  },
  {
    "agent": "amp",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "amp",
    "adapters": [
      "amp"
    ],
    "pathBundles": [
      "amp.threads"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Amp local thread JSON documents under ${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads} (Windows localappdata/appdata amp/threads; bounded .json/.json.zst/.json.zstd variants, symlink/non-regular refusal, content-free diagnostics). Parses Anthropic-style message content blocks across legacy/current schema eras: user text (genuine human prompt-secret scanning only in messages that are not tool-result carriers), tool_result blocks paired by toolUseID with preceding assistant tool_use blocks, thinking/redacted-thinking/image blocks excluded, legacy string content fallback, env.initial.trees[0].repository.ref GitBranch (titles/env/raw JSON never emitted), and relationships[] handoff/fork child role ParentSessionId lineage. Assistant usage preserves stored inputTokens/outputTokens/cacheReadInputTokens/cacheCreationInputTokens without totalInputTokens splitting or invented cache buckets plus per-turn tool-call counts and model/provider inference; usageLedger.events is only an aggregate fallback when assistant messages carry no usage (never double-counted), and sessions without usage emit a zero-token session_rollup with tool-call count. tool_use blocks become classified actions with native call IDs and safe scalar inputs only (commands, workdirs, paths, patterns/queries/URLs/names; file contents, edit hunks, prompts, and tool output excluded), with call IDs/kind/class pairing results; structured exitCode/exitCodeV2 preserved, bash foreground completed 0 / error+rejected 1 / exit-code text fallback, cancelled/timeout/background acknowledgements invent no exit code, and durations derived only when call/result messages both have explicit timestamps. Malformed JSON/messages, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Live tool.call + agent.start hooks remain via ~/.config/amp/plugins/aperture-policy.ts (executed by Bun; reload configuration after install/removal; project .amp/plugins/ with the same filename takes precedence when present); tool.call rejects fail closed and agent.start prompt-secret blocking cancels the turn and fails open on outage by design. Hosted Windows probe confirmed the `%LOCALAPPDATA%/amp` CLI data root; session thread files remain unprobed."
    ]
  },
  {
    "agent": "lmstudio",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "lmstudio"
    ],
    "pathBundles": [
      "lmstudio.conversations"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads LM Studio local conversations from ~/.lmstudio/conversations and legacy ~/.cache/lm-studio/conversations recursively (bounded depth/file limits, .json/.json.zst/.json.zstd variants, symlink/non-regular refusal, content-free diagnostics). Current documents select messages[].versions[currentlySelected] with legacy flat {role,content} fallback. Prompt-secret scanning is limited to genuine human user text blocks in the selected version (text blocks/string content in user messages); file/image references, preprocessed context copies, systemPrompt, chat titles, thinking steps, assistant text, inline structural/channel markers, and tool blocks/outputs are never prompt-scanned or emitted. Assistant multiStep genInfo.stats promptTokensCount/predictedTokensCount become per-assistant usage turns with model slug and per-turn tool-call counts (no per-message timestamps exist, so turns/actions use top-level createdAt/lastMessagedAt bounds with file mtime fallback; no durations are invented); sessions without usage emit a zero-token session_rollup with total tool-call count. Defensive plugin/tool content blocks become classified actions with native/synthesized call IDs and safe scalar inputs only (commands, paths, URLs, queries/patterns/names; file contents, prompts, and tool outputs excluded), paired results by call ID with structured exit codes/durations or Bash text exit-code fallback, foreground success 0, errors 1, and canceled/timeout/interrupted acknowledgements without invented exit codes. Malformed JSON/messages/usage/records, compressed/read failures, symlink refusals, and parse limits emit content-free diagnostics. Windows paths unverified; no live hook adapter is claimed. Current live support remains unsupported: LM Studio plugins expose prompt preprocessors/tools providers/generators, not lifecycle hooks that intercept built-in/MCP tool calls; prompt preprocessors only rewrite input and cannot enforce tool gating; no live hook adapter is claimed."
    ]
  },
  {
    "agent": "aider",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "aider"
    ],
    "pathBundles": [
      "aider.analytics"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads Aider's opt-in analytics JSONL at ${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl} with symlink/non-regular refusal and content-free diagnostics. Groups events by process lifecycle (launched/cli session/gui session/message_send/exit) into sessions with launch/exit bounds, dropping empty launches and supporting per-turn model changes; logs without lifecycle markers fall back to legacy hourly per-model buckets. message_send events emit zero-cache usage turns with main_model provider/slug inference and prompt_tokens/completion_tokens counters; total_tokens-only records are never split into invented counters and cost/total_cost metadata is ignored. command_run shell events become call-only Bash command.exec actions with empty input because Aider does not record command text, with no invented exit codes or durations. The analytics log intentionally contains no prompt text, file contents, or shell arguments, so prompt-secret scanning does not apply; chat/input history defaults are project-local and LLM history is raw opt-in dumps, neither of which is parsed. Malformed JSONL lines/events, symlink refusals, read errors, and parse limits emit content-free diagnostics. Windows paths unverified; no live hook adapter is claimed. Current live support remains unsupported: official Aider (v0.86.x) has no generalized lifecycle/hook framework (only lint/test commands and git commit verification); third-party forks do not establish upstream hooks; no live hook adapter is claimed."
    ]
  },
  {
    "agent": "warp",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "warp"
    ],
    "pathBundles": [
      "warp.sqlite"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads Warp desktop agent stores from the macOS app-group container (~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-*/warp.sqlite), platform variants for Preview/Dev/Local/Oss and Linux state/Windows data roots, plus legacy paths, through bounded WAL-safe sqlitesafe snapshots with dynamic-column schema drift handling and symlink/non-regular refusal. Assembles sessions from agent_conversations (conversation_data, summary, last_modified_at), ai_queries (conversation_id, exchange_id, start_ts, input, model_id), and blocks linked via ai_metadata.conversation_id or agent_view_visibility origin_conversation_id. Parses parent_conversation_id lineage (ParentSessionId/SubAgentId and child action SubAgentId), legacy conversation_data.messages arrays, summary.initial_query, and Query.text values inside the ai_queries input JSON array; Query.context/referenced_attachments, server_conversation_token, titles, terminal command output, total-only token_usage/credits/context/tool metadata (no input/output/cache buckets are invented), and child conversation prompts are never prompt-scanned or emitted. Prompt-secret scanning is limited to genuine human prompt text in root sessions. Linked blocks become bash call/result actions with ANSI-stripped commands, safe redacted inputs, exit codes (background commands without invented exit codes), and derived start-to-completed durations; terminal-context blocks and the unlinked commands table are not attributed to agent sessions. Naive SQLite timestamps parse as UTC; sessions emit query turns (provider warp, model slug, zero token buckets) or a zero-token session_rollup with linked tool-call count. Malformed conversation/query/block JSON, symlink refusals, missing schema, and parse limits emit content-free diagnostics. Windows/Linux GUI paths unverified; no live hook adapter is claimed. Current live support remains unsupported: Warp agent hooks run only for server/factory runs using the Warp Agent harness and are configured solely through factory definition files; Warp never scans home/repo hook files and interactive GUI/TUI sessions do not run hooks; no local hook adapter is claimed."
    ]
  },
  {
    "agent": "chatgpt-desktop",
    "forensic": true,
    "liveCapture": false,
    "preAction": false,
    "managed": false,
    "enforcement": "none",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "unsupported",
      "unverified",
      "windows-unverified"
    ],
    "adapters": [
      "chatgpt-desktop"
    ],
    "pathBundles": [
      "chatgpt-desktop.conversations",
      "chatgpt-desktop.catalog"
    ],
    "unsupported": [
      "live"
    ],
    "notes": [
      "Reads the current bundled-app catalog ~/.codex/sqlite/codex-dev.db local_thread_catalog rows with source_kind='chatgpt' through bounded WAL-safe sqlitesafe snapshots with dynamic columns; these sign-in list snapshots carry conversation id and server created/updated epochs but no local transcript, so they become zero-token shell sessions and titles/host ids/cwd/origin metadata are never emitted. Also reads legacy conversations-* caches under ~/Library/Application Support/com.openai.chat, OpenAI/Atlas, XDG config, and Windows appdata/previous MSIX package paths: plaintext v1 JSON files support tree mapping (active branch reconstructed from current_node parent pointers, abandoning edited branches) and flat messages arrays, emitting zero-token assistant turns with model slug metadata (ChatGPT desktop persists no local token usage) and classified tool-call actions (recipient python/browser/dalle normalized; safe empty inputs only; never code/arguments/output) paired with role=tool execution_output results by call id with derived call-to-result durations and no invented exit codes. Prompt-secret scanning is limited to visible human user text on the active branch (role=user, recipient all/empty, content_type text/multimodal_text, non-hidden, string text parts only): system primers, hidden/synthetic user messages, image/attachment parts, titles, assistant text/thoughts, tool code/output, and raw JSON are never prompt-scanned or emitted. Encrypted conversations-v2-*/v3-* .data blobs and other opaque files become presence+mtime inventory shells without decryption or reading; symlinked/non-regular roots/dirs/files/catalog DBs are refused and malformed JSON/messages/catalog rows, missing schema, and parse limits emit content-free diagnostics. Windows/Linux GUI paths unverified; no live hook adapter is claimed. Current live support remains unsupported for this legacy chat/catalog surface: no local lifecycle hook file is read for ChatGPT desktop conversation caches; OpenAI plugin lifecycle hooks run in the Codex runtime covered by the codex surface/shared codex hook adapter, and cloud-coordinated ChatGPT tasks do not support command/plugin hooks; no separate live hook adapter is claimed."
    ]
  },
  {
    "agent": "windsurf",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": true,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "unverified",
      "linux": "unverified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "managed",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "windsurf",
    "adapters": [
      "windsurf"
    ],
    "pathBundles": [
      "windsurf.transcripts"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle",
      "MDM staging only (no automatic deployment)"
    ],
    "notes": [
      "Reads ~/.windsurf/transcripts/\u003ctrajectory-id\u003e.jsonl (and ~/.codeium/windsurf/transcripts fallback) JSONL written by the post_cascade_response_with_transcript hook, with bounded file-size/session/action limits and symlinked/non-regular root/transcript refusal (unsafe-windsurf-artifact). Parses typed steps plus payload keys that may differ from type (grep_search_v2 -\u003e grep_search payload; run_command -\u003e command_execution payload), including code_action writes, planner_response tool_calls arrays, user_input prompts, and observed Cascade step types (run_command/command_action, view_file/view_file_outline/view_content_chunk, list_directory/list_resources, grep_search/grep_search_v2, find, read_url_content, search_web, mcp_tool/mcp_tool_use, command_status, write_to_file/file_change/edit/delete, ask_question). Prompt-secret scanning is limited to visible human user_input prompts in root sessions: rules_applied, visibility/hidden/synthetic flags, hidden views, sender messages, hook records, non-human automation/system sources, tool results, injected system-reminder/XML blocks (stripped anywhere), planner responses, code/file contents, command output, search results, summaries, and metadata are never scanned or emitted. Planner tool calls and step actions become classified actions with native/synthesized deduped call IDs, artifact provenance/TurnID, and safe scalar inputs only (commands/argv with shell -lc reduction, paths/file/directory/search URIs, patterns/queries/URLs without prompts, descriptions, AskUser questions, patch header paths, safe MCP scalars including nested arguments/tool_call; never file contents, code_content/new_content/original_content, edit old/new strings, prompts, summaries, bodies, or outputs). Step and paired tool_result/command_status outcomes use structured exit_code/exitStatus/duration_ms/duration_seconds/latency_ms plus status/user_rejected/acknowledgement_type metadata, bash exit-code text/JSON fallback, foreground success 0, errors/denials 1, cancelled/timeout/background acknowledgements without invented exits, explicit durations over call-to-result timestamp deltas, Decision deny on denials, run_command command_id/command_status pairing, and orphan/duplicate result skipping with no output emission. Fractional-second timestamps bound sessions/actions with file-mtime fallback and model/provider inference; malformed JSONL/headers/tool calls/results and parse limits emit content-free diagnostics. Encrypted ~/.codeium/windsurf/cascade/*.pb trajectories and state.vscdb are not decoded; transcript output requires the transcript hook to be configured. Live Cascade hooks (PreToolUse + pre_user_prompt continue/deny via exit code 2; endpoint failures exit 2) and managed staging available; pre_user_prompt secret prevention fails open on endpoint outage by design. Windows paths unverified."
    ]
  },
  {
    "agent": "kimi-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "kimi",
    "adapters": [
      "kimi-code"
    ],
    "pathBundles": [
      "kimi-code.state"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads ~/.kimi-code (or KIMI_CODE_HOME) sessions/\u003cworkspaceId\u003e/\u003csessionId\u003e/ state.json metadata and per-agent agents/\u003cagentId\u003e/wire.jsonl journals (plus legacy root wire.jsonl/subagents layout and imported_sessions): turn.prompt/context.append_message user prompts, context.append_loop_event tool.call/tool.result/step.end events, usage.record fallback tokens, assistant toolCalls (including v1.0 nested function toolCalls), step usage turns with provider/model and cache tokens, forkedFrom/custom parent_session_id lineage, subagent actions marked with SubAgentID, and content-free diagnostics. Prompt-secret scanning is limited to human-origin prompts from the main agent (injected/system/custom/subagent prompts, reasoning, tool results, and shell output excluded). Live PreToolUse + UserPromptSubmit hooks via ~/.kimi-code/config.toml; host hook timeouts/crashes fail open by design (generated PreToolUse exits 2 on deny/hold/unreachable errors; prompt-secret hook fails open on outage). Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.kimi-code` bundle (`sessions/`, `projects.json`, logs) after `kimi session list`; session rows remain unprobed. Forensic-depth hardening adds `unsafe-kimi-code-artifact` symlink/non-regular refusal across state/workspace/session/agent/subagent/wire artifacts, bounded state/wire sizes and workspace/agent/session/action/turn limits with content-free diagnostics; main-agent visible-human prompt gating excludes hidden/visibility/synthetic/auto/hook/sender/injected origins and embedded reminder/XML/raw JSON; deduped `kimi:call:\u003cagent\u003e:\u003cn\u003e`/native call IDs with `parentUuid` result pairing and orphan/duplicate suppression; artifact provenance/TurnID/SourceRef; safe scalar-only inputs (shell `-lc` reduction, paths/URIs, patterns/queries, descriptions, AskUser, patch headers, MCP scalars; never raw JSON/contents/prompts/outputs); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations; and fractional timestamps/wire-mtime bounds."
    ]
  },
  {
    "agent": "pi",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "pi",
    "adapters": [
      "pi"
    ],
    "pathBundles": [
      "pi.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads per-session JSONL transcripts under ${PI_CODING_AGENT_SESSION_DIR:-${PI_CODING_AGENT_DIR:-~/.pi/agent}/sessions} through a shared Pi-format parser (also reused by omp and Auggie 1.x): session headers/version guards, active-branch reconstruction from parentId with cycle guard (v1 linear fallback), model_change, user/assistant/toolResult/bashExecution/custom messages, compaction/branch_summary/context_edit/custom_message/label/session_info/thinking_level_change/usage entries, and parentSession fork lineage. Prompt-secret scanning is limited to visible human user text (string or text blocks; leading runtime reminder wrappers stripped; images excluded); system/custom/developer messages, custom_message/compaction/branch summaries, assistant text/thinking, tool arguments/results, bash output, and metadata are never scanned or emitted. Assistant usage, toolResult usage, usage entries, and compaction/branch_summary usage emit turns preserving input/output/cache read/cache write counters with per-message tool-call counts; sessions without usage emit a zero-token session_rollup with tool-call count. ToolCall blocks become classified actions with native/synthesized call IDs and safe scalar inputs only (commands, paths, patterns/queries/URLs, descriptions, safe MCP scalars, apply_patch header path; never file contents, edit old/new text, patches, prompts, or outputs), paired with toolResult messages by toolCallId using structured exit code/duration/details or bash exit-code text fallback, foreground success 0, errors/denials 1, cancelled/timeout/background acknowledgements without invented exits, explicit durationMs or call-to-result durations; bashExecution records emit paired call/result actions with unknown exits retained as unknown and no output emission. Symlinked/non-regular roots/artifacts are refused; malformed headers/entries/JSONL, unsupported future versions, compressed decode failures, and parse limits emit content-free diagnostics. Global extension under ~/.pi/agent/extensions gates tool_call and input prompts; tool handler failures fail closed while prompt-secret checks fail open on outage by design. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `.pi/agent/sessions` bundle (plus `auth.json`; `%USERPROFILE%` root on Windows) after `pi --version/--help`; session files remain unprobed."
    ]
  },
  {
    "agent": "openclaw",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "openclaw",
    "adapters": [
      "openclaw"
    ],
    "pathBundles": [
      "openclaw.state"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads per-agent SQLite transcript stores (~/.openclaw/agents/\u003cagentId\u003e/agent/openclaw-agent.sqlite via OPENCLAW_STATE_DIR/OPENCLAW_HOME or legacy ~/.clawdbot) through bounded WAL-safe snapshots with dynamic columns, including event_zstd payloads, plus legacy/archived JSONL transcripts under agents/\u003cagentId\u003e/sessions (active .jsonl and .deleted/.reset/.bak archives, optionally .zst) and the older flat sessions directory: session headers/lineage, model_change events, usage turns, toolCall/toolResult/bashExecution actions with tool-call ids, exit codes and durations, and content-free diagnostics. Prompt-secret scanning is limited to visible human user prompt text (synthetic/internal/inter-session/runtime-context/custom messages, summaries, reasoning, tool results, and shell output excluded). Native before_tool_call + before_agent_run plugin under ~/.openclaw/extensions/aperture-policy; prompt blocking requires conversation-access approval and fails open on outage by design. Enable/reload when an allowlist is configured. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.openclaw` bundle (`openclaw.json`, `agents/main/sessions`, `state/openclaw.sqlite`, workspace) after `openclaw setup --baseline`; conversation rows remain unprobed. Forensic-depth hardening adds `unsafe-openclaw-artifact` symlink/non-regular refusal across state/agents/stores/DB/sidecars/sessions/transcripts, bounded event/transcript sizes and session/event/action/turn/file/agent limits with consolidated content-free diagnostics; root-session visible-human prompt gating excludes hidden/visibility/synthetic/auto/hook/sender/inter-session/non-human flags, internal context markers and embedded XML reminders; adds artifact provenance/TurnID/SourceRef, native/synthesized deduped IDs with pending/duplicate/orphan result handling and child SubAgentID lineage; safe scalar-only inputs (shell `-lc`/argv reduction, paths/queries/descriptions/MCP scalars; no raw input/JSON fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations; and fractional SQL/file timestamp bounds."
    ]
  },
  {
    "agent": "factory-droid",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "droid",
    "adapters": [
      "factory-droid"
    ],
    "pathBundles": [
      "factory-droid.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads ~/.factory/sessions (FACTORY_HOME / FACTORY_HOME_OVERRIDE) per-project and legacy flat JSONL transcripts recursively with bounded depth/files plus sibling \u003csessionId\u003e.settings.json usage: session_start version guards (future versions refused), parent/fork and callingSessionId subagent lineage, message records with text/thinking/tool_use/tool_result blocks plus bookkeeping records, symlinked/non-regular root/transcript/settings refusal with content-free diagnostics, and cumulative tokenUsage rollups (input/output/cache read/cache write, inclusive/child-inclusive guarded against double counting) with model/provider inference. Prompt-secret scanning is limited to genuine human root-user prompts: visibility tags (llm_only/user_only/both), hidden view flags, hook records, inter-agent sender messages, non-human automation/wiki/readiness userMessageSource values, tool results, system-reminder/XML injected blocks (leading wrappers stripped), subagent task prompts, assistant reasoning/text, and tool output are never scanned or emitted. tool_use blocks become classified actions with native/synthesized deduped call IDs, artifact provenance/TurnID, child SubAgentId, and safe scalar inputs only (Execute/Script commands with shell -lc reduction, paths, grep/glob patterns, LS/sourcegraph queries, WebSearch/FetchUrl URLs/queries, Task descriptions/agent types without prompts, Skill names, AskUser questionnaires, ApplyPatch header path, safe MCP scalars including nested arguments; never file contents, Edit old_str/new_str, Create content, prompts, metadata bodies, or outputs), paired by tool_use_id with tool_result blocks using structured exitCode/exit_code/duration/timing/status/toolUseResult metadata, bash exit-code text fallback, foreground success 0, errors/denials 1, cancelled/timeout/background acknowledgements without invented exits, explicit durations over call-to-result timestamp deltas, Decision deny for denials, and no output/metadata emission; orphan/duplicate results skipped. Malformed JSONL/headers/entries/tool calls/results/settings, unsupported versions, symlink refusals, and parse limits emit content-free diagnostics. Live PreToolUse + UserPromptSubmit hooks via ~/.factory/hooks.json; PreToolUse uses onFailure:block and UserPromptSubmit prompt-secret prevention fails open on outage by design. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.factory/sessions` bundle after `droid doctor`; session files remain unprobed."
    ]
  },
  {
    "agent": "crush",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "crush",
    "adapters": [
      "crush"
    ],
    "pathBundles": [
      "crush.projects"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads per-project SQLite crush.db stores discovered through the global projects.json registry (XDG/CRUSH_GLOBAL_DATA data home, ~/.local/share/crush, %LOCALAPPDATA%/crush on Windows; object or direct-array registry, relative data_dir resolution, shared-DB/session dedupe, bounded sessions/messages with parse-limit diagnostics, dynamic column/schema drift, live WAL via bounded sqlitesafe snapshots, symlinked/non-regular registry/data-dir/store refusal). Sessions emit usage/model session_rollup turns, parent_session_id ParentSessionId/SubAgentId lineage with child-action SubAgentId, and content-free diagnostics. Message parts text/reasoning/image_url/binary/tool_call/tool_result/finish/shell_command/sub_agent_report: prompt-secret scanning is limited to visible user text parts in root-session user prompts (hidden text, summaries, shell_command/sub_agent_report messages, system/developer/tool content, child/subagent prompts, reasoning, images/binary, finish text, tool arguments/results, metadata, and shell output excluded). tool_call parts become classified actions with native/synthesized call IDs (duplicate IDs deduped), artifact provenance, TurnID, and safe scalar inputs only (bash commands incl. shell -lc reduction, paths/file paths, grep/glob patterns, ls/sourcegraph queries, fetch/download/agentic_fetch URLs without prompts, agent descriptions without prompts, question text, safe MCP scalars incl. mcp_* tools/nested arguments, apply_patch header path; never file contents, edit old/new strings/multiedits, prompts, metadata bodies, or outputs), paired with tool_result parts by tool_call_id using structured outcome denied/cancelled/interrupted, is_error, metadata exit_code/duration/timing/background flags, bash exit-code text fallback, foreground success 0, errors/denials 1, cancelled/timeout/background acknowledgements without invented exits, explicit durations over call-to-result timestamp deltas, Decision deny for denials, and no output/metadata emission; orphan/duplicate results skipped. shell_command records emit paired bash call/result actions preserving explicit exit_code (missing stays unknown). Live PreToolUse hooks via ~/.config/crush/crush.json flat hook entries with on_error:deny; generated command exits 2 on deny/hold/unreachable (fail closed). Crush has no synchronous prompt-submit hook, so prompt-secret prevention is not claimed. Hosted Windows, hosted Linux, and self-hosted macOS probes observed the Crush data root (`~/.local/share/crush` on Unix, `%LOCALAPPDATA%/crush` on Windows with `providers.json`/`hyper.json`) after `crush models`; `projects.json` and per-project `crush.db` stores appear after a session."
    ]
  },
  {
    "agent": "auggie",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "auggie",
    "adapters": [
      "auggie"
    ],
    "pathBundles": [
      "auggie.sessions-v2",
      "auggie.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Auggie 1.x Pi-format session tree JSONL transcripts under ~/.augment/sessions-v2 (AUGGIE_CODING_AGENT_DIR / AUGMENT_HOME) reusing the deepened shared Pi session parser with the auggie slug: active-branch tree reconstruction, headers/version guards, parentSession lineage, model changes, user/assistant/toolResult/developer/bashExecution messages, usage/compaction turns, paired tool-call/result actions with safe scalar inputs and structured/text exit outcomes plus durations, paired bashExecution actions, prompt-secret scanning limited to human user text, and content-free malformed/symlink diagnostics. Also reads Auggie 0.x legacy ~/.augment/sessions/\u003cid\u003e.json conversations: session metadata/lineage, chatHistory exchanges, response_nodes tool_use/token_usage and request_nodes tool_result_node pairing (launch-process/view/str-replace-editor/save-file/codebase-retrieval classification), per-exchange usage turns with cache tokens, derived result durations, and content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning covers legacy request_message and 1.x user text only; thinking, tool results, and shell output are excluded. Live PreToolUse hooks in user-level ~/.augment/settings.json (nested matcher groups; timeout in milliseconds; matcher .* also covers MCP tools; system/project settings can add more hooks); host hook timeout/crash is fail-open but the generated command exits 2 on deny/hold/unreachable. PromptSubmit runs in background and cannot block, so prompt-secret prevention is not claimed. Windows paths unverified. Forensic-depth hardening adds adapter-level bounded walking/size/session guards and `unsafe-auggie-artifact` symlink/non-regular refusal across both session roots (supporting `.jsonl.zst`/`.jsonl.zstd`), hardens the legacy JSON parser with root/visible-human prompt gating (hidden/visibility/synthetic/hook flags, reminder/XML stripping, raw JSON/non-text exclusion), safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries, descriptions, patch header paths, MCP scalars; never contents/old-new/prompts/outputs), deduped call/result IDs with pending/orphan-duplicate handling, artifact provenance/TurnID/SourceRef, structured/text exit/duration/denial outcomes with `Decision: deny`, optional `SubAgentId` lineage, and fractional timestamps with mtime fallback. Hosted Windows probe confirmed `%USERPROFILE%/.augment/sessions-v2` discovery (`auggie --version/--help`); session files remain unprobed. Hosted Linux and self-hosted macOS probes also discovered the `.augment/sessions-v2` bundle."
    ]
  },
  {
    "agent": "devin-cli",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "devin",
    "adapters": [
      "devin-cli"
    ],
    "pathBundles": [
      "devin.cli"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Devin CLI store under data root cli/ (XDG data dir ~/.local/share/devin on Linux and macOS, legacy macOS ~/Library/Application Support/devin, %APPDATA%/devin on Windows; DEVIN_SESSIONS_DIR override with cli/ appended by the CLI, plus DEVIN_DATA_DIR compatibility probe): SQLite sessions.db via WAL-safe snapshots with dynamic sessions/message_nodes/subagent_heads columns and active-chain parent walking from main_chain_id (falling back to all nodes), plus file-backed sessions/\u003cid\u003e/{meta.json,log.jsonl} stores. Parses chat_message user/assistant/tool/system roles, message_id/request_id dedupe, assistant tool_calls and metadata.metrics token counts (input/output/cache read/cache write) as usage turns, paired tool results with derived durations, subagent heads as child sessions with parent/SubAgentID lineage, and content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning is limited to human-authored main-chain user messages (is_user_input != false); subagent prompts, system messages, thinking, and tool output are excluded. Live PreToolUse hooks under hooks in ~/.config/devin/config.json (nested matcher groups; timeout in seconds; project .devin/hooks.v1.json and .claude hooks can add more hooks); host hook timeout/crash is fail-open but generated command prints decision:block JSON on deny/hold/unreachable. UserPromptSubmit blocking behavior is not documented, so prompt-secret prevention is not claimed. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `devin/cli` bundle (`sessions.db` plus WAL/SHM) after `devin list`; macOS uses the XDG-style `~/.local/share/devin/cli` path; session rows remain unprobed. Forensic-depth hardening adds symlink/non-regular refusal for the CLI root, sessions DB/sidecars, and file-store artifacts (`unsafe-devincli-artifact`), bounded SQLite query/session/node/log limits and content-free parse diagnostics; root-session-only visible-human prompt gating (hidden/visibility/synthetic/agent/hook/sender flags, reminder/XML/raw-JSON exclusion); safe scalar-only inputs (shell `-lc` reduction, paths/`file://` targets, queries/descriptions/AskUser/patch headers/nested MCP scalars; never contents/old-new/prompts/outputs); deduped call IDs with call/callId/command-ID result pairing and orphan/duplicate suppression plus subagent lineage; provenance/TurnID/SourceRef; structured/text exits/durations/denials with `Decision: deny` and no invented exits; and fractional SQLite/file timestamps with mtime fallback."
    ]
  },
  {
    "agent": "junie",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "unverified",
      "linux": "unverified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "junie",
    "adapters": [
      "junie"
    ],
    "pathBundles": [
      "junie.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads ~/.junie/sessions (or JUNIE_HOME) events.jsonl transcripts and sessions/index.jsonl metadata: UserPromptEvent prompt-secret scanning (presentablePrompt preferred), SessionA2uxEvent nested agentEvent parsing including LlmResponseMetadataEvent modelUsage turns (provider/model/input/output/cache read/cache write, replay dedupe), coalesced block step events by stepId for TerminalBlockUpdatedEvent (command + exit code), ViewFilesBlockUpdatedEvent (per-file read actions), FileChangesBlockUpdatedEvent (write/edit actions), and ToolBlockUpdatedEvent (toolType classification), index metadata timestamps/parent lineage with session-ID timestamp fallback, and content-free malformed JSONL/index diagnostics. Prompt-secret scanning is limited to human prompts; assistant blocks, tool output, changed file contents, and result text are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks in ~/.junie/config.json (project-local hooks are ignored by Junie by default; extensions/explicit config files can add more). PreToolUse sets blockOnError:true + strictJsonOutput:true so host failures/invalid output fail closed; UserPromptSubmit scans prompts for credential shapes and fails open on endpoint outage by design. Windows paths unverified. Forensic-depth hardening adds `unsafe-junie-artifact` symlink/non-regular refusal for sessions/index/events, index/event size and block/action/turn/session limits with content-free diagnostics; hardens prompt gating across nested session wrappers (hidden/visibility/synthetic/auto/sender/hook/agent root-session checks, reminder stripping, raw JSON/non-text exclusion, subagent index suppression); removes raw fallback inputs for safe scalar-only extraction (shell `-lc` reduction, paths/file URIs, patch headers, MCP nested scalars, AskUser/task descriptions; never contents/old-new/prompts/outputs); adds block outcome inspection (structured/text exits/denials/cancels/timeouts/backgrounds, `Decision: deny`, explicit-over-coalesced-delta durations), provenance/TurnID/ToolCallID synthesis and dedupe, fractional timestamp bounds, and subagent lineage."
    ]
  },
  {
    "agent": "grok-build",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "grok",
    "adapters": [
      "grok"
    ],
    "pathBundles": [
      "grok.sessions",
      "grok.agent-host"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads ~/.grok (or GROK_HOME) native sessions/\u003cencoded-cwd\u003e/\u003csession-id\u003e/ sidecars (summary.json), compact chat_history.jsonl transcripts, usage.json per-turn token counters, and parent-owned subagents/\u003cchild-id\u003e/meta.json lineage, plus unified agent-host/sessions/\u003cuuid\u003e/ session.sqlite stores through bounded WAL-safe snapshots (ItemTable manifest/listing/turnModel, cursorDiskKV JSON message blobs ordered by a minimal protobuf root). Parses user prompts (genuine prompt_index/legacy \u003cuser_query\u003e records only; synthetic/injected and subagent prompts excluded), assistant tool_calls (JSON-string or object arguments), paired tool_result actions by call id, backend_tool_call server-side tools, GitBranch/RepoRemote metadata, per-turn input/output/cache read/cache write usage with cached components split out of full prompt tokens, provider inference, parent/subagent lineage, and content-free malformed JSONL/usage/meta/store diagnostics. Reasoning, system prompts, assistant text, and tool output are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks via dedicated ~/.grok/hooks/aperture-policy.json (personal hook files are always trusted; project .grok/hooks hooks require folder trust). PreToolUse sets failClosed:true per host docs and prints allow/deny JSON; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.grok/sessions` bundle (`config.toml`, `session_search.sqlite`, docs/plugins) after `grok -p probe-init` failed closed on missing credentials; `agent-host/sessions` and session rows remain unprobed. Forensic-depth hardening adds symlink/non-regular refusal (`unsafe-grok-artifact`) and size/record/action/usage/session limits across native JSONL and unified SQLite stores with content-free diagnostics; hardens prompt gating for hidden/visibility/synthetic/auto/hook/sender/subagent/raw-JSON and reminder/XML wrappers; safe scalar-only inputs (shell `-lc` reduction, paths/search patterns/descriptions/tasks/AskUser/patch headers/nested MCP scalars; never contents/old-new/prompts/outputs); pending/duplicate/orphan result handling with backend/generated call IDs, artifact provenance/TurnID/SourceRef and `SubAgentID` lineage; structured/text exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional `RFC3339Nano` bounds/mtime fallback."
    ]
  },
  {
    "agent": "antigravity",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "antigravity",
    "adapters": [
      "antigravity"
    ],
    "pathBundles": [
      "antigravity.brain"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads CLI/desktop/IDE/backup brain transcripts under ~/.gemini/{antigravity-cli,antigravity,antigravity-ide,antigravity-backup}/brain/\u003cconversation-id\u003e/.system_generated/logs (prefers transcript_full.jsonl, then concatenated chunks/transcript_full/*.jsonl, then transcript.jsonl, then chunks/transcript/*.jsonl; symlinks/non-regular files refused). Parses step-indexed USER_INPUT/PLANNER_RESPONSE/tool-result records: unwraps \u003cUSER_REQUEST\u003e and scans only visible USER_EXPLICIT prompts (USER_IMPLICIT, metadata/settings blocks, system/thinking/tool content, and results excluded); extracts model selection changes from the last \u003cUSER_SETTINGS_CHANGE\u003e plus planner model overrides; maps input/cache_read/output tokens to usage turns with tool-call counts; classifies tool_calls (args objects or JSON strings) and pairs sequential tool-result records with derived durations/exit codes; content-free malformed JSONL/tool_calls/token/truncation diagnostics. Live PreToolUse + PreInvocation hooks via named aperture-policy group in ~/.gemini/config/hooks.json (shared by Antigravity App/CLI/IDE; workspace .agents/hooks.json and plugin hooks can add more). PreToolUse prints allow/ask/deny JSON exit 0 and maps hold to ask; PreInvocation scans lastUserInput and terminates before the model call on credential-shaped prompts, failing open on outage by design. Host execution failures are fail-open; generated script prints deny JSON on reachable errors. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.gemini/antigravity-cli/brain` bundle after `agy -p probe-init` failed closed on authentication required; conversation rows remain unprobed. Forensic-depth hardening adds bounded brain/transcript/chunk discovery with `unsafe-antigravity-artifact` symlink/non-regular refusal and size/parse limits, stricter root/visible-human prompt gating (hidden/visibility/synthetic/agent/hook flags, embedded reminder/XML stripping, raw JSON exclusion), safe scalar-only inputs (shell `-lc` reduction, paths/URIs/file targets, patch header paths, nested MCP scalars, AskUser questions; never contents/old-new/prompts/outputs), deduped call IDs with ID-based result pairing and orphan/duplicate suppression, artifact provenance/TurnID/SourceRef, structured/text outcome exits/durations/denials with `Decision: deny` and no invented exits, and fractional `RFC3339Nano` bounds."
    ]
  },
  {
    "agent": "muse-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "muse",
    "adapters": [
      "muse-code"
    ],
    "pathBundles": [
      "muse.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads ~/.local/share/muse/sessions (XDG_DATA_HOME or MUSE_SESSIONS_DIR override) YYYY/MM/DD/\u003csession-id\u003e/session.jsonl plus nested subagent/\u003cchild-id\u003e/session.jsonl event logs, ignoring retained permission frames/markers and approval-review/tool-output/derived stores. Parses envelope recorded_at microseconds, runtime.session metadata/model configuration/workspace branch observations, run started and user_steer inbox prompts (top-level human prompts only; subagent prompts excluded), assistant tool call batches (JSON-string/object args) classified into actions with call IDs, tool result batches/legacy single results with exit codes and effect-derived durations, model_completed and approval automated_review_completed token usage (input/output/cache read/cache write with cached subsets split out of full prompt input; reasoning kept inside output), subagent parent/SubAgentId lineage from the directory tree, and content-free malformed JSONL/tool_calls/results/usage/header diagnostics. System prompts, reasoning, assistant text, and tool output are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks under hooks in ~/.config/muse/settings.json (requires schema_version:1; project .muse/hooks.json and managed files can add more). PreToolUse prints decision:block JSON on deny/hold/unreachable; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. Host hook timeout/crash fails open. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.local/share/muse/sessions` bundle after `muse exec probe-init` failed closed on missing meta credentials; session rows remain unprobed. Forensic-depth hardening adds `unsafe-musecode-artifact` symlink/non-regular refusal across root/year/month/day/session/subagent/log paths, unreadable/log-size/line/session/action/turn/subagent-depth limits and content-free diagnostics; hardens visible-root prompt gating (visibility/hidden/synthetic/auto/sender/hook/source flags, raw-JSON and reminder-wrapper stripping, subagent exclusion); safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; no raw JSON/content fallbacks); pending/deduped/orphan call-result pairing with provenance/TurnID/SourceRef/SubAgentID; structured/text outcome exits/durations/denials with foreground bash 0, denied/error 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and microsecond fractional timestamp bounds."
    ]
  },
  {
    "agent": "omp",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "omp",
    "adapters": [
      "omp"
    ],
    "pathBundles": [
      "omp.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads oh-my-pi (omp) Pi-format session JSONL transcripts under ~/.omp/agent/sessions (PI_CODING_AGENT_DIR override), named profiles under ~/.omp/profiles/\u003cname\u003e/agent/sessions, and XDG roots under $XDG_DATA_HOME/omp[/profiles/\u003cname\u003e]/sessions, reusing the deepened shared Pi session parser with the omp slug: active-branch tree reconstruction, headers/version guards, model_change, user/assistant/toolResult/developer/bashExecution messages (developer and tool results never scanned), usage/compaction turns, paired tool-call/result actions with safe scalar inputs and structured/text exit outcomes plus durations, paired bashExecution actions, parentSession lineage, and prompt-secret scanning limited to user text via the shared Pi parser; symlinks refused; malformed headers/entries/JSONL produce content-free diagnostics. Live extension module at \u003cagentDir\u003e/hooks/pre/aperture-decision.js (default ~/.omp/agent, OMP_PROFILE/PI_PROFILE and PI_CODING_AGENT_DIR aware): tool_call blocks fail closed on deny/hold/unreachable errors (handler throw also fails closed in host); input scans interactive/RPC prompt submissions, returns handled:true with a warning on credential shapes, and fails open on endpoint outage by design; print/ACP input is outside omp input interception while tool_call still gates tools. Hosted Windows probes discovered the `~/.omp/agent/sessions` bundle after `omp -p probe-init` failed closed on missing model credentials; session rows remain unprobed. Forensic-depth hardening adds bounded wrapper discovery/walking, file/session/size/entry limits, candidate-root probing including dangling symlinks, named-profile/XDG preservation and `unsafe-omp-artifact` symlink/non-regular refusal diagnostics without modifying the shared Pi parser; wrapper-side validation re-derives visible root-session prompts with hidden/visibility/synthetic/hook/sender/reminder/XML/image/subagent exclusions and replaces prompt hits; recomputes safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; no raw fallback for unknown/content tools), normalizes structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-duration precedence, preserves orphan/duplicate suppression, and restores fractional `RFC3339Nano` bounds and `beforeSince`."
    ]
  },
  {
    "agent": "jcode",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "jcode",
    "adapters": [
      "jcode"
    ],
    "pathBundles": [
      "jcode.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads jcode session snapshots under ${JCODE_HOME:-~/.jcode}/sessions/\u003cid\u003e.json plus optional append-only \u003cid\u003e.journal.jsonl entries. Snapshot metadata supplies id, parent_id fork lineage, created_at/updated_at bounds, model, provider_key/route_api_method, and git branch from env_snapshots[].working_git.branch. Messages carry text, reasoning/thinking variants, tool_use, and tool_result content blocks; images/video/provider-native payloads are never emitted. Prompt-secret scanning is limited to human user messages (role=user with no display_role or display_role=jarvis_user, excluding tool_result messages, internal \u003csystem-reminder\u003e messages, scheduled-task prompts, and legacy runtime delivery envelopes for swarm/DM/background/restore/scheduled notices); reasoning, assistant text, images, provider-native items, and tool output are never scanned or emitted. Tool_use blocks become classified actions with call IDs and redacted inputs (web search/fetch normalized to fetch, multiedit normalized to edit), tool_result blocks pair by tool_use_id with trailing Exit code text extraction and tool_duration_ms durations, and assistant token_usage records become turns with raw provider input/output/cache read/cache write counters plus per-message tool-call counts; sessions without usage records emit a zero-token session_rollup. Journals replay append_messages with message-id dedupe and stale-entry skipping against snapshot.updated_at; symlinked snapshots are refused and malformed snapshots/journals emit content-free diagnostics. Live pre_tool gate configured via a marker-managed [hooks] pre_tool entry in $JCODE_HOME/config.toml plus Python script \u003cjcode home\u003e/hooks/aperture_pre_tool.py (default ~/.jcode; JCODE_HOME respected; preserves foreign TOML, refuses malformed/ambiguous config or an existing foreign pre_tool key): jcode executes hooks directly without a shell and passes JCODE_HOOK_TOOL_NAME plus tool input JSON on stdin; the script prints nested permissionDecision:deny JSON on deny/hold/unreachable errors (script-level errors fail closed) and stays silent on allow, while jcode host timeout/spawn/crash fails open by design (no fail-closed host switch). JCODE_HOOK_PRE_TOOL env override wins over config and an empty value disables the gate. No prompt-secret gate is claimed because jcode exposes no synchronous prompt-submission hook. Windows paths unverified. Forensic-depth hardening adds symlink/non-regular root/snapshot/journal/dir-entry refusal (`unsafe-session-artifact`), bounded snapshot/journal/message/action/turn limits and content-free diagnostics; hardens prompt gating (mixed reminders+human text, hidden/visibility/synthetic/auto/sender/hook/inter-agent flags, raw JSON/residual XML, subagent sessions excluded while fork-parent prompts preserved); adds `TurnID`, subagent lineage and dedupe/orphan handling; replaces content/message/old-new/patch-body/raw-JSON input fallbacks with safe scalar-only extraction (shell reduction, patch headers, paths/queries/descriptions/questions/nested MCP scalars); adds structured status/acknowledgement/denial/cancel/timeout/background outcomes, `Decision: deny`, explicit-duration precedence, timestamp-delta durations, and provenance; preserves fractional timestamps and usage/model semantics."
    ]
  },
  {
    "agent": "minimax-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "minimax",
    "adapters": [
      "minimax-code"
    ],
    "pathBundles": [
      "minimax.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads MiniMax Code (mcode) v2 session directories under ${MINIMAX_DATA_DIR:-${MAVIS_DATA_DIR:-~/.minimax}}/v2/sessions/YYYY/MM/DD/\u003cstamp\u003e-session_\u003cbase64url\u003e/ (profiles ~/.minimax-\u003cprofile\u003e / MINIMAX_PROFILE and legacy ~/.mavis root when primary is absent; manifest.json gives session identity and created/updated bounds). Primary history is canonical messages.jsonl envelopes (message_id/turn_id/message with Pi user/assistant/toolResult/bashExecution records); when messages.jsonl is absent or empty the adapter replays legacy snapshot.json piHistory plus ledger.jsonl events (session.created/metadata_updated/deleted, pi_history_appended/replaced, turn_retracted, state_deleted). Runtime-state.sqlite local_runtime_sessions metadata enriches parentSessionId/task subagent lineage and effective model when readable. Prompt-secret scanning is limited to genuine human user text: genuineUserQueryText when present (empty synthetic records skipped), otherwise content text with \u003cwake/\u003e lines and leading \u003csystem-reminder\u003e blocks stripped; host backgroundTaskOrigin, archonCompaction, questionnaire/permission responses, task-report deliveries, compaction/branch summaries, custom messages, tool results, reasoning, assistant text, and tool output are never scanned or emitted. Assistant toolCall blocks become classified actions with call IDs; toolResult messages pair by toolCallId with structured details exit codes or trailing exit-code text and derived call-to-result durations; bashExecution records emit paired bash call/result actions. Assistant usage turns preserve raw provider input/output/cache read/cache write counters with per-message tool-call counts; sessions without usage emit a zero-token session_rollup. Symlinked/non-regular session artifacts are refused and malformed manifests/snapshots/ledgers/JSONL emit content-free diagnostics. Live user-scope hooks in \u003cdata dir\u003e/hooks.json add marker-identified PreToolUse and UserPromptSubmit groups plus Python scripts \u003cdata dir\u003e/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py (MINIMAX_DATA_DIR/MAVIS_DATA_DIR/MINIMAX_PROFILE aware; preserves foreign hooks/config; refuses malformed JSON or non-regular files; enables the scope only when no foreign hooks are present and refuses a disabled scope containing foreign hooks unchanged): PreToolUse prints nested hookSpecificOutput.permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (script-level errors fail closed); UserPromptSubmit blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. MiniMax host hook timeout/spawn/crash fails open by design (no fail-closed host switch). Project .minimax/hooks.json uses a separate enablement scope and is not modified; no managed scope is invented. Hosted Windows, hosted Linux, and self-hosted macOS probes observed the `~/.minimax` root (`config.yaml`, `.builtin-skills`, `v2/sqlite/runtime-state.sqlite`) after `mcode provider list`; `v2/sessions` appears after a session. Forensic-depth hardening adds symlink/non-regular refusal (`unsafe-session-artifact`) across data/session/dated/manifest/messages/snapshot/ledger/DB/sidecar artifacts with bounded limits and content-free diagnostics; restricts prompt gating to root-session visible human text (hidden/visibility/synthetic/auto/sender/hook/source/inter-agent flags, embedded reminder/XML/raw-JSON exclusion, subagent prompts unscanned); adds message `TurnID`/subagent lineage, deduped native/synthesized IDs and provenance; safe scalar-only inputs (shell `-lc` reduction, paths/URLs/patterns/descriptions/questions/patch headers/nested MCP scalars; no raw JSON/content fallbacks); structured/text outcome exits/durations/denials with `Decision: deny`, foreground bash 0, errors/denials 1, no invented exits and explicit-duration precedence; preserves fractional timestamps and usage semantics."
    ]
  },
  {
    "agent": "iflow-cli",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "iflow",
    "adapters": [
      "iflow-cli"
    ],
    "pathBundles": [
      "iflow.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads iFlow CLI per-project append-only JSONL history under ${IFLOW_HOME:-~/.iflow}/projects/\u003cencoded-project\u003e/\u003csession-id\u003e.jsonl: user prompt records (string or mixed text/image content blocks), assistant messages with text/thinking/tool_use blocks plus model/usage metadata, and user tool_result records with toolUseResult metadata. Prompt-secret scanning is limited to visible human user text (tool_result records, compaction summaries, meta messages, sidechain turns, non-external user records, injected image payloads, reasoning, assistant text, and tool output are never scanned or emitted). tool_use blocks become classified actions with call IDs (run_shell_command/shell/bash mapped to bash, list_directory/glob/search to search, write/read/replace to file actions, web fetch to fetch, task to agent, mcp__* preserved), tool_result blocks pair by tool_use_id with structured exitCode fields or host Command/Process exited with code/Exit Code text and derived call-to-result durations; duplicate tool_use blocks across interactive tool-loop records dedupe by call ID. Assistant usage turns preserve input/output/cache read/cache write counters with per-message tool-call counts; interactive sessions whose zeroed usage is always 0/0 emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular session artifacts are refused and malformed JSONL emits content-free diagnostics. Live user hooks in ~/.iflow/settings.json add marker-identified PreToolUse and UserPromptSubmit matcher groups plus Python scripts \u003cconfig dir\u003e/hooks/aperture-decision-hook-pre-tool.py and aperture-decision-hook-prompt.py (strict JSON only; comments refused rather than rewritten; preserves foreign settings/hooks; refuses malformed JSON or non-regular files/foreign scripts): PreToolUse prints deny JSON with top-level decision:block plus nested hookSpecificOutput.permissionDecision:deny because iFlow discards nested-only stdout JSON, and stays silent on allow (script errors fail closed); UserPromptSubmit exits 2 with a stderr reason on credential-shaped prompts without echoing and fails open on endpoint outage by design. iFlow host hook timeouts/spawn failures/crashes fail open (no fail-closed host switch). Project .iflow/settings.json hooks require workspace trust and are not modified; IFLOW_HOME relocates session history but the current host hook loader still reads ~/.iflow/settings.json. Windows paths unverified. Forensic-depth hardening adds symlink/non-regular root/project/session artifact refusal (`unsafe-session-artifact`), bounded transcript/discovery/record/action/turn limits and content-free diagnostics; expands root/visible-human prompt gating (hidden/visibility/synthetic/auto/hook/sender/inter-agent/subagent flags, reminder/XML/raw-JSON exclusion); adds `TurnID` and parent/subagent lineage on sessions/actions; replaces raw/prompt/summary/content input fallbacks with safe scalar-only extraction (shell `-lc` reduction, paths/patterns/queries/URLs, descriptions, questions, patch headers, nested MCP scalars); adds structured/text outcomes/denials with explicit-over-derived durations, no invented exits and `Decision: deny`; and preserves fractional timestamps/usage semantics. Hosted Windows probe confirmed the `%USERPROFILE%/.iflow` settings/log root; session files remain unprobed. Hosted Linux and self-hosted macOS probes also confirmed the `.iflow` settings/log root."
    ]
  },
  {
    "agent": "freehand",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "freehand",
    "adapters": [
      "freehand"
    ],
    "pathBundles": [
      "freehand.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Freehand session directories under ${FREEHAND_HOME:-~/.freehand}/sessions/\u003csession-id\u003e/: session.json identity/created bound/worktree branch, config.json provider/model metadata, task.md headless task, and append-only log/journal.jsonl events. Prompt-secret scanning is limited to visible human user text: journal user entries with context_only=true (shared shell/context content) are skipped, leading \u003ccontext\u003e...\u003c/context\u003e blocks are stripped from user text and task.md, and assistant text, reasoning, tool arguments' file contents/descriptions, tool results/output files, finish/turn summaries, and other synthetic/internal events are never scanned or emitted. Journal tool_call records are classified with synthesized stable call IDs (the host journal omits call IDs), paired sequentially by tool name with tool_result/tool_error events retaining exit_code and duration_s (rounded seconds converted to milliseconds); finish pseudo-tool calls are ignored. model_call records become usage turns with cached_tokens and cache_write_tokens split out of input_tokens (input_tokens includes both in Freehand's normalized usage), provider inferred from session config.json (openai-responses/openai-chat -\u003e openai, anthropic, copilot), and per-response tool-call counts; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular session artifacts and roots are refused; malformed session.json/config.json/JSONL emits content-free diagnostics. Live user-only pre_bash hook in $FREEHAND_HOME/config.json adds a marker-identified pre_bash entry plus Python script \u003cconfig dir\u003e/hooks/aperture-decision-hook-pre-bash.py (strict JSON only; preserves foreign settings and hook entries; refuses malformed JSON, non-regular files, or foreign scripts). pre_bash receives {event,session,cwd,command} on stdin (bash is the only tool; MCP calls run through bash), posts to /decide, writes deny/hold/unreachable reasons to stderr without echoing the command and exits 2 on deny/hold/unreachable; exit 0 stays silent. Freehand hook timeouts, crashes, missing binaries, and runner errors fail closed by design, so pre_bash enforcement is fail-closed at host-contract and script levels. Freehand has no synchronous prompt-submit hook and no project/managed config layer, so no prompt-secret gate is claimed and no managed scope is invented. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.freehand/sessions` bundle after `freehand -p probe-init` failed closed on missing sign-in; session files remain unprobed. Forensic-depth hardening refuses symlinked/non-regular roots, session dirs, journals, metadata and task artifacts (`unsafe-session-artifact`) with size/limit diagnostics; hardens visible-root prompt gating (hidden/visibility/synthetic/auto/hook/sender/inter-agent/subagent flags, reminder/XML/raw-JSON exclusion); adds safe scalar-only inputs (shell `-lc` reduction, patch header paths, paths/queries/descriptions/questions/nested MCP scalars; never prompt/summary/content/output keys or raw fallbacks); adds provenance/TurnID/SubAgent lineage, optional native call/command ID pairing with dedupe/orphan suppression, structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations, and fractional timestamps."
    ]
  },
  {
    "agent": "tau",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "tau",
    "adapters": [
      "tau"
    ],
    "pathBundles": [
      "tau.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Tau per-project append-only JSONL session trees under ${TAU_HOME:-~/.tau}/sessions/\u003cproject-dir\u003e/\u003csession-id\u003e.jsonl (TAU_HOME supports leading tilde; default-\u003cproject-dir\u003e default session id) plus child subagent transcripts under \u003cproject-dir\u003e/\u003csession-stem\u003e.subagents/\u003cid\u003e.jsonl with \u003cid\u003e.json sidecars for parent/root-session lineage, model, and bounds (directory parent fallback when sidecar is absent/malformed). Parses session_info, model_change, message entries with Pi-compatible user/assistant/toolResult/bashExecution/custom/summary messages, legacy v1 assistant tool_calls and role=tool tool results, compaction and branch_summary usage entries, and ignores label/leaf/custom/bookkeeping entries. Prompt-secret scanning is limited to visible human user text in main sessions: user text blocks (images excluded) are scanned; subagent-session prompts, custom_message/notification entries, compaction/branch summaries, reasoning/thinking, assistant text, tool argument descriptions/file contents, tool output, bashExecution output, and session titles are never scanned or emitted. Append-only tree history is audited as recorded; rewound/abandoned branches are not hidden. Assistant toolCall blocks become classified actions with native call IDs; toolResult messages pair by toolCallId with details exit_code/duration_seconds or legacy data/text exit-code parsing and derived durations; bashExecution records emit paired bash call/result actions. Assistant usage turns preserve input/output/cache read/cache write counters (Tau input excludes cache reads/writes) with per-message tool-call counts; compaction/branch summaries emit usage turns when present; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular artifacts and roots are refused; malformed session entries/JSONL/subagent sidecars emit content-free diagnostics. Live user-scope Tau extension \u003cTAU_HOME\u003e/extensions/aperture-policy.py (preserves foreign files; refuses symlinked/non-regular paths or foreign aperture-policy.py) registers tool_call and input hooks: tool_call posts to /decide and returns ToolCallHookResult(block=True, reason=...) on deny/hold/unreachable errors while staying silent on allow; Tau blocks tool_call handler exceptions fail-closed and the extension catches all errors to block. input posts source=interactive prompt text to /scan-prompt, consumes credential-shaped prompts with InputHookResult(action=handled, message=...) without echoing and fails open on endpoint outage/errors by design; source=extension inputs are skipped, while Tau labels direct user prompts on interactive/print/RPC paths and subagent task prompts as interactive so delegated tasks can also be consumed if credential-shaped. Extension disabling via /extensions or TAU_DISABLED_EXTENSIONS prevents loading; no managed scope is invented; project extensions require trust and are not modified. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `~/.tau/sessions` bundle (session JSONL plus `index.jsonl`) after `tau -p probe-init` failed closed on missing provider key; session rows remain unprobed. Forensic-depth hardening adds symlink/non-regular refusal for roots, project/subagent dirs, transcripts and sidecars (`unsafe-session-artifact`), 64 MiB transcript/sidecar caps, turn/action/parse-limit diagnostics within six kinds; hardens entry/message hidden/visibility/synthetic/auto/sender/hook/custom/display/origin gating with embedded reminder/XML/raw-JSON exclusion; adds entry TurnID and child SubAgentID provenance while retaining dedupe/pending/orphan handling; safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; removes prompt/summary/raw fallbacks); structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits (cancelled bash executions suppress raw exit codes), explicit-over-delta durations; fractional epoch/RFC3339Nano timestamps and sidecar/mtime bounds."
    ]
  },
  {
    "agent": "open-interpreter",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "open-interpreter",
    "adapters": [
      "open-interpreter"
    ],
    "pathBundles": [
      "open-interpreter.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Open Interpreter (Rust Codex-family fork) rollout JSONL under ${INTERPRETER_HOME:-~/.openinterpreter}/sessions/YYYY/MM/DD and archived_sessions/ (INTERPRETER_HOME is the only honored home override and is used verbatim; CODEX_HOME is deliberately ignored; live copies win over archived duplicates; filename fallback uses the stable thread UUID before any resumed segment suffix; .jsonl.zst supported). Parses session_meta bounds/git branch/model_provider/subagent and forked_from_id lineage, turn_context model/provider, event_msg user_message/item_completed/token_count/agent_message/task_complete/exec_command_end/mcp_tool_call_end/patch_apply_end outcomes, response_item message/function_call/custom_tool_call/local_shell_call/function_call_output/custom_tool_call_output/web_search_call/reasoning, token_usage_record, and compacted records while ignoring bookkeeping/world-state/realtime data. Prompt-secret scanning is limited to genuine human prompt evidence: event_msg user_message and item_completed UserMessage content text (deduped by text + turn id or five-second mirror window); response_item role=user runtime injections, system/developer/assistant messages, agent messages/narration, reasoning, compaction summaries, tool arguments, tool outputs, and raw JSONL are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with native call_id pairing to function/custom/local-shell outputs; exec_command_end/mcp_tool_call_end/patch_apply_end and item_completed status/exit/duration enrich results (explicit outcome duration overrides derived timestamps; command text exit-code parsing fallback and derived durations); shell/exec_command/local_shell normalized to bash, web_search to egress fetch. Usage preserves input/output/cache read/cache write counters with fresh input = input_tokens - cached - cache_write (host input includes both cache classes); token_usage_record response ids are deduped and preferred over token_count snapshots when both exist, with per-response model override; sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Symlinked/non-regular rollouts and roots are refused; malformed JSONL/entries emit content-free diagnostics. Live user-scope Codex-format hooks in $INTERPRETER_HOME/hooks.json (default ~/.openinterpreter/hooks.json; INTERPRETER_HOME used verbatim, CODEX_HOME ignored; preserves foreign hooks/config; refuses malformed JSON/non-object hooks/non-array events/symlinked or non-regular files): PreToolUse sets matcher \"*\", timeout 10s, onFailure:block (honored on current main; the 0.0.71 release has no host fail-closed switch), extracts command strings or command arrays (shell -lc reduced) and path targets, posts to /decide, prints nested permissionDecision:deny JSON on deny/hold/unreachable while printing {} on allow, and exits 2 with non-empty stderr on script/endpoint errors so reachable/script-level failures block while host timeout/crash behavior is release-dependent; UserPromptSubmit scans prompt text via /scan-prompt, blocks credential-shaped prompts with decision:block without echoing and fails open on endpoint outage by design. Hooks require interactive trust review (/hooks); project .openinterpreter hooks require project trust and are not modified; managed system /etc/codex hooks are inherited by the host but shared with Codex and not claimed/modified; no managed scope is invented. Hosted Windows probe discovered the `~/.openinterpreter/sessions` bundle (initial rollout JSONL) after `interpreter exec probe-init` with external network blocked; hosted Linux and self-hosted macOS probes observed the home root and SQLite state/logs/memories/queue stores but no rollout rows in the bounded init window. Session rows remain unprobed. Forensic-depth hardening adds diagnostics-aware bounded walking (root/file symlink and non-regular refusal via `unsafe-session-artifact`, depth/file/size/event/action/turn/session limits, content-free diagnostics); rooted visible-human prompt gating excludes subagent/foreign-thread/hidden/visibility/synthetic/auto/hook/sender/source/raw-JSON and reminder wrappers; adds TurnID/SubAgentID lineage, deduped native/synthesized IDs, pending result pairing, artifact provenance and orphan/duplicate suppression; safe scalar-only inputs (shell `-lc`/local-shell arrays, patch headers, paths/URIs/queries, descriptions, AskUser, nested MCP scalars; no raw JSON/content fallbacks); structured/legacy outcome parsing with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional min/max timestamp bounds with mtime fallback."
    ]
  },
  {
    "agent": "mimo-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "mimo",
    "adapters": [
      "mimo-code"
    ],
    "pathBundles": [
      "mimo-code.db"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads MiMo Code's OpenCode-lineage SQLite session store at \u003cMIMOCODE_HOME\u003e/data/mimocode.db when MIMOCODE_HOME is an absolute path, otherwise ${XDG_DATA_HOME:-~/.local/share}/mimocode/mimocode.db (MIMOCODE_DB may override absolute/relative/:memory:; relative MIMOCODE_HOME is rejected like the host), through bounded WAL-safe snapshots with symlink/non-regular refusal. Parses session rows (id, parent_id child lineage, millisecond created/updated bounds), message JSON (user/assistant roles, model providerID/modelID, fresh input/output and cache read/cache write token counters, summary/provenance envelopes) and part JSON (text, reasoning, tool callID/tool/state input/output/error/metadata/time, file/step/compaction/checkpoint and other structured parts). Prompt-secret scanning is limited to genuine human user text in root sessions (parent_id empty): non-synthetic, non-ignored text parts on user messages with no provenance or summary envelope; internal background agents (title/summary/compaction/checkpoint-writer/dream/distill/reflection/init/recall/memory), child-session prompts, file/image/audio payloads, assistant text, reasoning, tool input/output/errors and raw DB payloads are never prompt-scanned or emitted as prompt text. Tool parts become classified actions with native callID dedupe (shell/exec mapped to bash, websearch to egress fetch, actor to agent, apply_patch file paths extracted); completed/error states emit paired result actions preserving bash metadata.exit, error exit 1, text exit-code fallback, and start/end durations while pending/running parts emit call-only actions. Assistant messages with token counters become turns preserving the store's fresh input plus cache read/write counters (MiMo already subtracts cache from input) and per-message tool-call counts; sessions without usage emit zero-token session_rollup; child sessions carry SubAgentId/ParentSessionId. Malformed rows and snapshot/query failures emit content-free diagnostics. Live user-scope plugin \u003cconfig dir\u003e/plugin/aperture-policy.ts (default ~/.config/mimocode/plugin; absolute MIMOCODE_HOME -\u003e \u003chome\u003e/config; XDG_CONFIG_HOME and explicit absolute MIMOCODE_CONFIG_DIR honored; preserves foreign plugin files and refuses symlinked/non-regular paths or foreign aperture-policy.ts): registers tool.execute.before and session.userQuery.pre. tool.execute.before posts tool id/args (shell -lc arrays reduced, path/apply_patch targets) to /decide and sets output.cancel plus throws on deny/hold/unreachable errors (script catches all errors to fail closed; external plugin rejection fails the call). session.userQuery.pre posts visible user query text to /scan-prompt, cancels before the model step with output.cancel/cancelReason without echoing on credential shapes, and fails open on endpoint outage/errors by design. Host --pure/MIMOCODE_PURE skips external plugins; Node builds and MIMOCODE_ONLY_CONFIG_DIR_PLUGINS only load plugins under MIMOCODE_CONFIG_DIR; file hook directories are not used (they fail open and circuit-break); project .mimocode plugins are not modified; no managed scope is invented. Windows paths unverified. Forensic-depth hardening adds SQLite/sidecar/parent/DB symlink/non-regular refusal (`unsafe-session-artifact`) with bounded WAL snapshots, 11-kind parse diagnostics and session/message/part/turn/action limits; adds message/part hidden/visibility/synthetic/auto/sender/hook/origin/custom-author gating and embedded reminder/XML/raw-JSON stripping; adds message `TurnID` and child `SubAgentId` provenance; safe scalar-only inputs (shell `-lc` reduction, paths/URIs, patterns/queries, descriptions, AskUser, patch headers, nested MCP scalars; no raw patch/content/prompt/summary fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional millisecond bounds with DB mtime fallback. Hosted Windows probe confirmed the XDG-style `mimocode` SQLite DB (`mimocode.db` plus WAL/SHM), config/cache/state roots and discovery; session rows remain unprobed. Hosted Linux and self-hosted macOS probes also discovered the XDG-style `mimocode.db` store and config/cache/state roots."
    ]
  },
  {
    "agent": "letta-code",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "letta",
    "adapters": [
      "letta-code"
    ],
    "pathBundles": [
      "letta-code.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Letta Code local-backend conversation transcripts under ${LETTA_LOCAL_BACKEND_DIR:-${LETTA_CONFIG_DIR:-$HOME/.letta}/lc-local-backend}/conversations/ (absolute LETTA_CONFIG_DIR honored; relative LETTA_CONFIG_DIR is rejected like the host; LETTA_HOME is ignored for local backend). Each conversation has conversation.json (id, agent_id, created/updated bounds, model, subagent/agent-free markers), manifest.json (schema_version 2 pi-session-entry-jsonl or legacy schema_version 1 pi-ai-message-jsonl with provider_stack pi-ai; missing manifest sniffs row shape), and messages.jsonl (session header, message entries, compaction entries, or bare legacy LocalMessage rows). Parses user/assistant/toolResult messages with text/thinking/image/audio/video parts, provider/model/responseModel, fresh input/output plus cache read/cache write usage counters (pi-ai input excludes cache; cache separate), toolCall callIDs/names/arguments, toolResult toolCallId/toolName/isError/content, and ignores compaction summaries, assistant text/reasoning, tool outputs, and raw payloads. Prompt-secret scanning is limited to genuine human user text in root conversations (not is_subagent/parent_agent_id/agent_free): text parts only, excluding compaction summaries and leading runtime-injected \u003csystem-reminder\u003e/\u003ctask-notification\u003e/\u003csystem-alert\u003e/skill wrappers; image/audio/video/file payloads, assistant text/reasoning, tool arguments' file contents, tool results/outputs, compaction summaries, subagent/agent-free prompts, and raw JSONL are never prompt-scanned or emitted as prompt text. Tool calls become classified actions with native callID dedupe (Bash/ExecCommand/WriteStdin/KillBash/BashOutput/shell aliases normalized to bash, web_search/WebFetch to egress fetch, Handoff/agent messaging to agent, ApplyPatch inputs extract the first affected path) and toolResult messages pair by toolCallId preserving bash exit-code text fallback (foreground success 0, background unknown), error exit 1, and derived call-to-result durations; duplicate message-id snapshots use the latest snapshot. Assistant token messages become usage turns with per-message tool-call counts; sessions without usage emit a zero-token session_rollup; child subagent conversations carry SubAgentId (parent_agent_id is an agent id, not a conversation id, so ParentSessionId is not guessed). Append-only transcript history is read as recorded; symlinked/non-regular artifacts and roots are refused and malformed manifests/rows/JSONL emit content-free diagnostics. Live user-scope marker command hooks in \u003cconfig dir\u003e/settings.json (default ~/.letta/settings.json; absolute LETTA_CONFIG_DIR honored; preserves foreign settings/hooks; refuses malformed JSON/non-object hooks/non-array events/symlinked or non-regular files): PreToolUse uses matcher \"*\", timeout 10000 ms, quiet true, extracts command strings or arrays (shell -lc reduced), cmd forms, path/file_paths targets and ApplyPatch file paths, posts to /decide, exits 0 silently on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed), while host timeout/crash/non-2 hook errors fail open; UserPromptSubmit posts visible prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Hooks are deprecated upstream but functional in current hosts; project .letta/settings.json and settings.local.json require workspace trust and are not modified (project hooks.disabled:true disables hooks); Mods are not used (fail open on handler errors); Letta Cloud/API conversations and the client-side memory-reflection transcripts/ cache are not decoded; no managed scope is invented; Windows paths unverified. Forensic-depth hardening adds 128 MiB transcript/size caps, consolidated parse-limit diagnostics (12-kind cap), symlink/non-regular root/dir/artifact refusal (`unsafe-session-artifact`) and malformed tool call/result diagnostics; hardens visible-root prompt gating (hidden/visibility/synthetic/auto/sender/hook/custom/origin/source flags, embedded reminder/XML/raw-JSON exclusion); adds message `TurnID` (inherited by results) and retains subagent lineage; safe scalar-only inputs with shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars (no prompt/message/summary/title/content fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; fractional timestamps and mtime fallback. Hosted Windows probe confirmed the `%USERPROFILE%/.letta` settings root; conversation files remain unprobed. Hosted Linux and self-hosted macOS probes also confirmed the `.letta` settings root."
    ]
  },
  {
    "agent": "reasonix",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "reasonix",
    "adapters": [
      "reasonix"
    ],
    "pathBundles": [
      "reasonix.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Upstream Reasonix is archived/discontinued (final release v2.61.0, 2026-11-12); this adapter decodes the final local format. Reads session transcripts under the state root (REASONIX_STATE_HOME when expanded/absolute, otherwise REASONIX_HOME expanded/absolute on Unix ~/.reasonix and Windows %APPDATA%/reasonix with %USERPROFILE%/AppData/Roaming/reasonix fallback): \u003cstate\u003e/sessions/, per-project \u003cstate\u003e/projects/\u003cslug\u003e/sessions/, and persisted subagent \u003csessions\u003e/subagents/\u003cref\u003e.jsonl transcripts with \u003cref\u003e.meta.json sidecars. Each root session has authoritative \u003csession\u003e.events.jsonl replay using native replace/append records (schemas 1, 3, 4, 5) or the legacy schema 2 message DAG (selected-head materialization with patch/redact/system/fork/rewind/select/retire markers); when the event log is absent or unsupported, \u003csession\u003e.jsonl is read as one provider.Message JSON per line. \u003csession\u003e.jsonl.meta branch metadata supplies id/created/updated/model and superseded versions are skipped. Prompt-secret scanning is limited to genuine human user text in root sessions: prefers raw_content, excludes host_authored/origin=host rows, strips leading TransientUserBlockTags blocks, Reasonix executor handoff wrappers, trailing delivery-runtime/execution-policy/memory-recall blocks, plan-mode markers, synthetic host turns, and mid-turn host notices; subagent/compaction prompts, assistant text/reasoning, images, tool arguments' file contents, tool results/outputs, and raw JSONL payloads are never prompt-scanned or emitted as prompt text. Assistant tool_calls become classified actions with native tool_call_id pairing (shell aliases normalize to bash, web/browser tools to egress fetch, task/fleet tools to agent, command/argv/path/edits inputs extracted); tool results preserve structured tool_execution exit codes/durations and tool_failure error state, bash exit-code text fallback, foreground-success exit 0, error exit 1, background results without invented exit codes, and derived call-to-result durations. Messages carry no per-turn usage, so sessions emit one aggregate session_rollup turn from \u003csession\u003e.jsonl.telemetry.json (usage report version 1; fresh input = promptTokens - cacheHitTokens, cache read = cacheHitTokens, cache write = 0, output = completionTokens) or a zero-token fallback; global daily stats JSONL has no session ids and is not used. Subagents carry SubAgentId and ParentSessionId from their metadata parentSession stem, and their prompts are never scanned. The archive state directory, legacy flat subagent-*.jsonl files, frontend wire/turn/context sidecars, and malformed/foreign event logs (diagnosed with content-free diagnostics) are not decoded; symlinked/non-regular artifacts and roots are refused. Live user-scope flat command hooks in \u003cReasonix home\u003e/settings.json (default ~/.reasonix/settings.json; REASONIX_HOME expanded/absolute override; REASONIX_STATE_HOME does not move settings; preserves foreign settings/hooks and creates a one-time \u003csettings\u003e.aperture.bak; refuses malformed JSON/non-object hooks/non-array PreToolUse/UserPromptSubmit values/symlinked or non-regular files): PreToolUse uses match \"*\", timeout 5000 ms, and marker-identified shell-safe base64-wrapped inline Python (POSIX sh and Windows cmd.exe), extracts toolName/toolArgs commands or argv (-lc reduced), cmd forms, path/edits targets, posts to /decide, exits 0 silently on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed); Reasonix blocks on exit 2 for PreToolUse/UserPromptSubmit and treats timeouts/spawn errors as blocking on gating events, while other non-2 exits including shell exit 127 (missing python/script) warn/pass. UserPromptSubmit posts prompt text to /scan-prompt, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Project .reasonix/settings.json hooks require reasonix trust and are not modified; no managed scope is invented. Hosted Windows, hosted Linux, and self-hosted macOS probes observed the Reasonix state root (`%APPDATA%/reasonix` on Windows, `~/.reasonix` on Unix) after `reasonix --version/--help`; `sessions`/`projects` appear only after a session. Forensic-depth hardening adds 128 MiB primary/event transcript caps, meta/telemetry size limits, consolidated limit diagnostics (12-kind cap) and symlink/non-regular artifact refusal (`unsafe-session-artifact`); adds hidden/visibility/synthetic/auto/sender/hook/custom/origin flags and embedded reminder/XML/raw-JSON stripping; adds message TurnID (deterministic fallback), retains subagent lineage/dedupe/orphan handling and provenance; safe scalar-only inputs (shell `-lc` reduction, paths, queries/patterns/URLs, descriptions, AskUser, patch headers, nested MCP scalars; removes prompt/message/summary/title fallbacks); generic plus legacy tool_execution/tool_failure outcome parsing with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; fractional millisecond timestamp bounds."
    ]
  },
  {
    "agent": "deepseek-harness",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "verified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified"
    ],
    "hookAdapter": "dsh",
    "adapters": [
      "deepseek-harness"
    ],
    "pathBundles": [
      "deepseek-harness.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads DeepSeek Harness (dsh) local session logs under \u003cDSH_HOME\u003e/sessions/ (DSH_HOME trimmed, tilde-expanded, and relative paths absolutized; default ~/.dsh on every platform) in \u003cproject-dir\u003e/\u003cencoded-session-id\u003e/ directories. Each session directory selects the numerically highest canonical generation session.jsonl[.zstd] (v0) or session.vN.jsonl[.zstd] (vN); current writer format is v4, default physical encoding is checksummed concatenated Zstandard frames, raw JSONL is supported, and future header versions are refused. Parses the header (version, id, createdAt, cwd, parentSession, origin, delegationDepth, agentPreset) and the user/message, assistant/message, tool/call, tool/result, job/settled, request/header, request/context, and model/selection event subset; released v0-v3 logs are read best-effort for that subset including v3 wrapped tool-result blocks, while packed historical assistant-delta rows, full host format migrations, and unrelated log-only events are not replayed. Prompt-secret scanning is limited to genuine human user text in root sessions: only user/message events whose source.kind is user, only text content blocks (images/files excluded), with leading \u003csystem-reminder\u003e wrappers stripped; runtime-context/hooks/plugin/compaction/other host-injected sources, queued agent/inbox/spliced prompts, subagent sessions (origin=subagent or delegationDepth\u003e0), inherited fork history before session/end-seed inherited markers, assistant text/reasoning, tool arguments' file contents, tool results/outputs, and raw JSONL payloads are never prompt-scanned or emitted as prompt text. Assistant messages carrying usage become turns preserving the host's disjoint input/output plus cache read/cache write counters and per-message tool-call counts; sessions without usage emit a zero-token session_rollup. Tool calls become classified actions with native tool_call_id pairing (bash/pwsh/shell aliases normalize to bash, web search/fetch to egress fetch, subagent/fleet tools to agent, command/argv/path/file_paths/edits/apply_patch inputs extracted); job/settled completion supplies exit codes/durations for foreground jobs, bash [exit code: N] text is a fallback, foreground-success bash invents exit 0, errors use exit 1, background acknowledgements invent no exit code, and call-to-result durations are derived when needed. Subagent children carry SubAgentId and ParentSessionId from header origin/parentSession/delegationDepth and their prompts are never scanned. Symlinked/non-regular roots, project/session directories, and logs are refused; malformed headers, future versions, malformed JSONL lines/events, and unreadable/oversize logs emit content-free diagnostics. Live user-scope hook installation writes local Cordis plugin \u003cDSH_HOME\u003e/hooks/aperture-policy.mjs plus a marker-managed insert row in \u003cDSH_HOME\u003e/cordis.patch.yml (default ~/.dsh/cordis.patch.yml; the home patch applies across profiles; preserves foreign YAML/comments/!!js expressions and creates one-time backups; refuses malformed YAML, non-array top-level patches, non-mapping patch entries, non-array insert values, conflicting aperture-policy rows/names, foreign plugin files, or symlinked/non-regular files/directories). The in-process plugin registers tools/pre-execute (PreToolUse semantics) and agent/pre-step (UserPromptSubmit semantics): tools/pre-execute extracts bash/pwsh/shell command strings or argv (-c reduced), cmd forms, path/file_paths/edits/apply_patch targets, posts to /decide, delegates on allow, and returns a deny decision with the deny/hold/unreachable reason on deny/hold/endpoint failure (hold carries STEP_UP guidance; script/endpoint errors fail closed), while host-level plugin load/missing-file/loader errors may leave the gate inactive (fail open) because DSH documents no host fail-closed switch. agent/pre-step scans only direct human user messages (source.kind user, text blocks only) through /scan-prompt, returns reject for credential-shaped prompts without echoing them, and fails open on endpoint outage/errors by design. Profile patches, --patch overlays, and project configs are not modified; no managed scope is invented. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `$DSH_HOME/sessions` bundle (`session.v4.jsonl.zstd` created after a headless task failed closed on missing model credentials, plus `profiles/headless`); session rows remain unprobed. Forensic-depth hardening adds bounded 64 MiB session-log reads, size/action/turn/session/limit diagnostics and non-regular artifact refusal with content-free diagnostics; excludes hidden/visibility/synthetic/auto/hook/sender/subagent/seeded-history prompts and embedded reminder/XML/raw JSON; removes prompt/message/summary/code input fallbacks in favor of safe scalar-only inputs (shell/argv `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers including double-encoded patches, nested MCP scalars); adds TurnID provenance and deduped call/result pairing with orphan suppression; adds structured metadata/text outcomes with foreground bash 0, errors/denials 1, denials `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations, and fractional timestamps."
    ]
  },
  {
    "agent": "paseo",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "paseo",
    "adapters": [
      "paseo"
    ],
    "pathBundles": [
      "paseo.db"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Paseo's daemon SQLite store \u003cPASEO_HOME\u003e/paseo.db (PASEO_HOME blank counts as unset, non-blank values expand ~/ and resolve relative paths, default ~/.paseo on every platform; bounded WAL-safe snapshots, symlink/non-regular refusal). Parses agents rows (id/provider/cwd/labels/runtime model/timestamps; malformed record_json falls back to columns) and timeline_scopes/timeline_rows projected histories for root agents and provider-subagent child scopes. timeline_rows row JSON supplies root user_message text, tool_call metadata/details, and assistant/reasoning/plugin/notification row presence; streamed assistant/reasoning text in timeline_text is never decoded or emitted. Rewind-retired rows remain stored and are audited as recorded (rewound history is not hidden). Prompt-secret scanning is limited to root-session human user_message rows with non-empty item text, skipping rejected prompts and leading \u003csystem-reminder\u003e wrappers; provider-subagent scopes, delegated child agents carrying paseo.parent-agent-id, queued/injected agent messages projected to tool_call rows, providerPromptText, images, assistant text/reasoning, tool arguments' file contents, tool outputs, and raw DB payloads are never prompt-scanned or emitted. Tool calls become classified actions with native call IDs from normalized details (shell/read/edit/write/search/fetch/sub_agent/worktree_setup/plan/plain_text/unknown; MCP identities normalize to mcp; web_search search and fetch normalize to egress fetch; worktree setup commands expand into paired bash actions), preserving explicit shell exit codes and [exit code: N] output fallback, failed/canceled exit 1, explicit search/fetch durations, and running calls emit call-only actions. Paseo stores no raw token counters (sessionMetrics/turnMetrics are preformatted display strings and ignored), so each session emits one zero-token session_rollup with provider/model and total tool-call count. Subagent scopes and delegated child agents carry SubAgentId/ParentSessionId and their prompts are never scanned. Diagnostics are content-free; legacy JSON stores/migrated directories and future incompatible schemas are not decoded. Live user-scope hook installation writes local Paseo directory plugin \u003cPASEO_HOME\u003e/hooks/aperture-policy/{paseo-plugin.json,index.server.ts} and a marker-managed aperture-policy directory-plugin entry in \u003cPASEO_HOME\u003e/config.json (sets pluginsEnabled true; preserves foreign config/plugins and creates one-time backup; refuses malformed JSON, unsupported version, non-object plugins/entries, conflicting entry, unexpected/foreign/symlinked files or dirs); restart the daemon to load the config source entry. Plugin declares Paseo \u003e=0.22.4 and registers command.run.before and terminal.create.before on both v0.22.4 and current main (waiting hooks posting Paseo workspace setup/teardown/port and terminal commands to /decide and throwing on deny/hold/unreachable/errors so operations fail closed; required plugin load/crash failures stop the daemon). On current main with decision hooks, agent.permission.before gates tool/other permission requests (allow auto-approves; deny/hold/unreachable deny with STEP_UP guidance; plan/question/mode passthrough; required plugin failures deny) and agent.message.before scans direct/queued human prompts (source user|queue) with /scan-prompt, denying credential-shaped prompts without echo and failing open on outage/errors by design (source agent skipped). On Paseo v0.22.4, which lacks agent.message.before and treats agent.permission.before as a notification, the plugin gates permission requests through the legacy agent.permission_requested event plus SDK respondToPermission and has no prompt-secret gate. Paseo is a wrapper harness: these hooks do not intercept individual tool calls inside underlying agent CLIs (use each agent's own hook adapter) and only provider permission requests are gated. No managed scope is invented. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the `paseo.db` bundle after a brief `paseo daemon run` initialization; agent/session rows remain unprobed. Forensic-depth hardening adds resolved-home and SQLite `-wal`/`-shm` symlink/non-regular refusal (`unsafe-session-artifact`) alongside bounded WAL snapshots, 12-kind content-free diagnostics and query/limit bounds; row/item/metadata hidden/visibility/synthetic/auto/rejected/sender/hook/subagent/reminder/XML/raw-JSON prompt gating; safe scalar-only inputs (AskUser, nested MCP scalars, patch headers including typed detail rows, shell `-lc`/argv reduction; no prompt/text/output/metadata fallbacks or unknown-tool raw strings); TurnID/dedupe/running-to-terminal pairing, unique tool-call rollup counts and worktree command outcome lineage; structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations and structured metadata timestamps; and fractional `RFC3339Nano` bounds."
    ]
  },
  {
    "agent": "trae",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "trae",
    "adapters": [
      "trae"
    ],
    "pathBundles": [
      "trae.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Trae CLI (traex / traecli 2.0) Codex-family rollout JSONL under ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions/YYYY/MM/DD and archived_sessions/ (live copies win over archived duplicates; filename fallback uses the stable thread UUID before any resumed segment suffix). Parses session_meta bounds/git branch/model_provider/subagent and forked_from_id lineage, turn_context model, event_msg token_count plus Trae token_usage_record usage turns (response_id deduped, cached input split out), and sessions without usage emit a zero-token session_rollup with model/tool-call metadata. Prompt-secret scanning is limited to genuine human prompt evidence: event_msg user_message, event_msg item_completed UserMessage, history_mutation display_completions UserMessage, and raw history_mutation user items carrying runtime user.text turn provenance; response_item role=user runtime injections, raw history_mutation role=user without provenance, system/developer/assistant messages, agent_message narration, task_complete text, and tool output are never scanned or emitted. Legacy no-turn-id and item_completed prompt mirrors are deduped (same text + turn id, or same text within five seconds), while identical wording in a later turn remains a separate prompt. history_mutation append function_call/custom_tool_call items and response_item function/custom calls become classified actions with call IDs (exec/exec_command/shell mapped to bash and shell -lc argument arrays reduced to the script); append outputs/response_item outputs pair by call_id with duplicate-source calls/results read once, operation replace skipped, array output blocks flattened, exit codes taken from trailing Command/Process exited with code or Exit code lines and event_msg item_completed CommandExecution/FileChange/McpToolCall exit_code/status fallback, plus derived call-to-result durations. Symlinked rollouts refused; malformed JSONL emits content-free diagnostics. Live Codex-format marker hooks in ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json (user scope; preserves foreign hooks/config; malformed JSON refused; hooks require interactive startup trust review /hooks): PreToolUse sets matcher \"*\" and onFailure:block with deny/hold/unreachable nested permissionDecision:deny JSON (host timeout/crash fail-open limit unverified); UserPromptSubmit blocks credential-shaped prompts with decision:block without echo and fails open on endpoint outage by design. Trae IDE hooks (~/.trae/hooks.json) and the IDE SQLCipher store are not managed/decoded; Trae CLI 1.x CoCo store is not read. Windows paths unverified. Forensic-depth hardening adds bounded depth-limited walking with `unsafe-trae-artifact` symlink/non-regular refusal for roots/dirs/session files, transcript size and event/session/action/turn limits with content-free diagnostics; adds subagent and hidden/visibility/synthetic/auto/rejected/hook/sender/reminder/XML/runtime-injected prompt gating; removes raw JSON/content/old-new/patch/prompt/message input fallbacks for safe scalar-only extraction (shell `-lc`/argv reduction, paths, patterns/queries/URLs, descriptions, AskUser, spawn-agent `agent_type`, patch headers, nested MCP scalars); adds TurnID/subagent lineage, two-pass call/result pairing with duplicate/orphan suppression; structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional bounds/mtime fallback."
    ]
  },
  {
    "agent": "codewhale",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "codewhale",
    "adapters": [
      "codewhale"
    ],
    "pathBundles": [
      "codewhale.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads one pretty JSON document per session under ${CODEWHALE_HOME:-~/.codewhale}/sessions/\u003cid\u003e.json with a read-only legacy fallback under ~/.deepseek/sessions only when CODEWHALE_HOME is unset (explicit CODEWHALE_HOME is an isolation boundary; symlinked sessions are refused and bookkeeping JSON is skipped): metadata id/workspace/created_at/updated_at/model_provider/model/total_tokens/parent_session_id fork lineage; messages with Anthropic-style text/thinking/tool_use/tool_result blocks; harness-injected \u003cturn_meta\u003e, \u003ccodewhale:runtime_event\u003e, and \u003csystem-reminder\u003e user blocks, system/developer/latest_reminder roles, assistant text, thinking, and tool outputs are never prompt-scanned or emitted; tool_use calls become classified actions with call IDs, tool_result blocks pair by tool_use_id with shell exit codes from the trailing Command exited with code N line; journal active-branch created_at stamps are used when alignable to messages, otherwise messages fall back to session start plus one millisecond per record; turns emit a zero-token session_rollup with model/tool-call metadata because only aggregate total_tokens is persisted; malformed JSON/header/messages emit content-free diagnostics. Live marker-block hooks in config.toml (CODEWHALE_HOME/CODEWHALE_CONFIG_PATH/DEEPSEEK_CONFIG_PATH aware, legacy ~/.deepseek/config.toml fallback; preserves foreign TOML, enables [hooks].enabled, refuses malformed/ambiguous hooks config): tool_call_before sets background:false and continue_on_error:false so host timeouts/spawn failures fail closed and prints decision:deny JSON on deny/hold/unreachable errors while staying silent on allow; message_submit scans stdin text, prints structured reason JSON and exits 2 on credential shapes without echoing, and fails open on endpoint outage by design. Operator hooks fire in the interactive TUI, Runtime API threads (tool_call_before), ACP foreground tool gate, and codewhale exec --hooks (tool_call_before only); operator tool_call_before never sees sub-agent tool calls, and message_submit does not fire outside the TUI; project .codewhale/hooks.toml requires workspace trust plus /hooks approve. Hosted Windows probes discovered the `~/.codewhale/sessions` bundle after `codewhale sessions`; session files remain unprobed. Forensic-depth hardening refuses configured/default symlinked non-regular roots and session artifacts (`unsafe-codewhale-artifact`) with transcript/limit diagnostics, tightens prompt gating (hidden/visibility/synthetic/agent/hook/sender/compaction flags, embedded reminder/XML stripping, raw JSON/subagent-session exclusion), replaces raw JSON inputs with safe scalar-only extraction (shell `-lc` reduction, safe patch header paths, paths/queries/descriptions/questions/MCP scalars; never contents/old-new/prompts/outputs), adds provenance/TurnID/SourceRef, deduped call/result pairing with subagent lineage, structured/text outcome exits/durations/denials with `Decision: deny` and no invented exits, and fractional timestamp bounds."
    ]
  },
  {
    "agent": "qoder",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "qoder",
    "adapters": [
      "qoder"
    ],
    "pathBundles": [
      "qoder.projects"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Claude-Code-shaped per-project JSONL transcripts under ${QODER_CONFIG_DIR:-~/.qoder}/projects/\u003cencoded-project\u003e/\u003csession-uuid\u003e.jsonl: user/assistant records with message.content text and tool_use/tool_result blocks, streaming assistant chunks deduplicated by requestId with fullest-tool-call semantics, per-turn usage from input_tokens/output_tokens/cache_read_input_tokens/cache_creation_input_tokens (Anthropic/Bedrock provider inference), git branch/bounds, tool_use actions with call IDs, paired tool_result actions by tool_use_id with derived durations and text-derived Exit Code values, and content-free malformed JSONL/header diagnostics; symlinks skipped. Prompt-secret scanning is limited to visible human user text blocks (sidechain/subagent turns, meta/compaction/summary/teammate records, injected reminder/command prefixes, reasoning, assistant text, and tool output excluded). The Qoder IDE state.vscdb store is not decoded. Live PreToolUse + UserPromptSubmit nested hooks in ~/.qoder/settings.json (QODER_CONFIG_DIR respected; preserves foreign config; malformed JSON refused): PreToolUse emits nested permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow; UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason without echoing and fails open on outage by design; host script errors fail open; project/local settings require folder trust. Windows paths unverified. Forensic-depth hardening adds bounded recursive discovery (file/depth/size/session/message/turn/action/call limits), `unsafe-qoder-artifact` symlink/non-regular refusal and content-free diagnostics; hardens prompt gating on record/message/block flags, reminders, raw JSON, sidechain/meta/compaction/teammate/hook/sender/automation/inter-agent records; removes raw JSON input fallbacks for safe scalar-only extraction (shell `-lc`/argv reduction, paths/patterns/URLs/descriptions/AskUser/patch headers/nested MCP scalars; no contents/old-new/prompts/outputs); adds provenance/TurnID, deduped native/synthesized call-result handling with first-result-wins duplicate suppression, orphan skipping and parent/subagent lineage; structured/text exits/durations/denials with `Decision: deny`, foreground bash 0, errors/denials 1, no invented exits; fixes no-usage assistant turn IDs/zero counters for schema v2; and preserves fractional timestamp bounds/mtime fallback. Hosted Windows probe confirmed the `%USERPROFILE%/.qoder` auth/logs/tmp root; session project files remain unprobed."
    ]
  },
  {
    "agent": "codebuddy",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "codebuddy",
    "adapters": [
      "codebuddy"
    ],
    "pathBundles": [
      "codebuddy.projects"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads OpenAI Responses-style JSONL transcripts under ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/\u003cmangled-cwd\u003e/\u003csession-id\u003e.jsonl plus subagent files under \u003cmangled-cwd\u003e/\u003csession-id\u003e/subagents/agent-*.jsonl: message user/assistant records (content input_text/output_text blocks), function_call (callId/name/arguments) into classified actions with call IDs, function_call_result paired by callId with structured or Exit Code text-derived shell exit codes and optional durationMs, reasoning/summary/title/topic/turn-metrics/session-meta ignored, and a zero-token session_rollup turn with model/tool-call metadata. Prompt-secret scanning is limited to real human user message text (providerData.skipRun/agent=compact, isMeta/isCompactInternal/isCompacted/isSummary/compactType/teammateMessage/isSidechain records and system/reminder/command/teammate/task-notification prefixes, reasoning, assistant text, and tool output excluded). Malformed JSONL produces content-free diagnostics; symlinks are skipped. Live PreToolUse + UserPromptSubmit hooks in ~/.codebuddy/settings.json (Claude-Code-shaped nested groups; CODEBUDDY_CONFIG_DIR respected; preserves foreign config; malformed JSON refused): PreToolUse prints nested permissionDecision:deny JSON on deny/hold/unreachable errors and stays silent on allow (never prints allow); UserPromptSubmit blocks credential-shaped prompts with continue:false without echoing and fails open on outage by design; host script crashes/timeouts fail open; project settings require folder trust. Windows paths unverified. Forensic-depth hardening adds 32 MiB transcript caps, bounded discovery/action/message limits and `unsafe-codebuddy-artifact` symlink/non-regular refusal with content-free diagnostics; stricter root/visible-human prompt gating with hidden/visibility/synthetic/sender/compaction flags and embedded reminder/XML/raw-JSON exclusion; safe scalar-only inputs (shell `-lc` reduction, paths, patterns/URLs, descriptions, AskUser, patch headers, nested MCP scalars; never contents/old-new/prompts/outputs); deduped call/result IDs with pending/orphan handling and SubAgentID lineage; artifact provenance/TurnID/SourceRef; structured/text exits/durations/denials, foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional timestamps/mtime bounds. Hosted Windows probe confirmed `%USERPROFILE%/.codebuddy/projects` discovery and logs/channels/profile directories; session files remain unprobed."
    ]
  },
  {
    "agent": "vibe",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "vibe",
    "adapters": [
      "vibe"
    ],
    "pathBundles": [
      "vibe.sessions"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Mistral Vibe session directories under ~/.vibe/logs/session (VIBE_HOME relocation, VIBE_SESSION_LOGGING__SAVE_DIR, or absolute session_logging.save_dir in config.toml) containing meta.json and messages.jsonl: session id/parent/git branch/bounds, child_sessions subagent lineage, system/user/assistant/tool LLMMessage rows (content strings or text-part arrays), assistant tool_calls into classified call/result actions with call IDs, tool_result duration (seconds converted to ms) and structured exit codes, and session_rollup usage from meta token_usage (cached_input_tokens split out of input) or legacy stats. Prompt-secret scanning is limited to human user prompts (injected/reminder messages, manual_shell context, system prompts, subagent prompts, reasoning, assistant text, and tool output excluded). Legacy JSONL stores are parsed; the newer append-only unified layout is not decoded. Live pre_tool + pre_agent hooks in ~/.vibe/hooks.toml (managed marker block; preserves foreign TOML; project hooks require folder trust): pre_tool sets strict:true and returns flat decision:deny JSON on deny/hold/unreachable errors; pre_agent matches main, blocks credential-shaped prompts with flat deny JSON without echoing, and fails open on outage by design. Hosted Windows probes observed the `~/.vibe` root (`logs/`, `trusted_folders.toml`, `vibehistory`) after `vibe -p probe-init` failed closed on missing Mistral API key; `logs/session` appears after a session. Forensic-depth hardening refuses symlinked/non-regular roots (including config save_dir), dirs, meta and messages with `unsafe-vibe-artifact`, size/session/message/action limits and content-free diagnostics; hardens prompt gating for hidden/visibility/synthetic/auto/injected/subagent/agent/hook/sender/automation/compaction/manual-shell flags with embedded reminder/XML/raw-JSON exclusion; removes raw JSON input fallback for safe scalar-only extraction (shell `-lc` reduction, paths, pattern/query/URL/description/question/patch-header/nested-MCP keys; rejects content/old-new/prompts/summaries/outputs); adds provenance/TurnID, deduped call/result handling with orphan suppression, child SubAgentID/ParentSessionID linkage; structured outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit/delta durations; and fractional timestamp bounds."
    ]
  },
  {
    "agent": "zcode",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "verified",
      "linux": "verified",
      "windows": "unverified"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-unverified"
    ],
    "hookAdapter": "zcode",
    "adapters": [
      "zcode"
    ],
    "pathBundles": [
      "zcode.db"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads the ZCode session SQLite store (~/.zcode/cli/db/db.sqlite; ZCODE_SESSION_DB_PATH/ZCODE_SESSION_DB override or absolute storage.sessionDbPath in ~/.zcode/cli/config.json) through bounded WAL-safe snapshots with dynamic session/message/part/tool_usage/turn_usage/model_usage columns. Parses session lineage/task type, message roles and synthetic/semantics flags, text parts (human user prompts only scanned; synthetic/hidden/reminder/subagent prompts, reasoning, assistant text, and tool output excluded), assistant tool parts into classified call/result actions with call IDs, derived durations, terminal JSON/usage exit codes and approval allow/deny/ask decisions, and usage turns from model_usage (fallback turn_usage or assistant message tokens) with input/output/cache write/cache read counters mapped directly. Live PreToolUse + UserPromptSubmit process hooks under ~/.zcode/cli/config.json hooks.events (hooks.enabled set true; preserves foreign config; project zcode.json/.zcode/config.json hooks require workspace trust). PreToolUse sets onError:deny and prints nested permissionDecision:deny JSON on deny/hold/errors; UserPromptSubmit scans prompt credential shapes and fails open on outage by design. Windows paths unverified. Forensic-depth hardening adds `unsafe-zcode-artifact` symlink/non-regular refusal for DB/sidecars/config/configured DB, config/session/message/part/tool-usage/usage/action/turn limits with content-free diagnostics and bounded WAL-safe snapshots; hardens root human-visible prompt gating (hidden/visibility/synthetic/auto/ignored/hook/sender/agent-runtime/subagent flags, embedded reminder/XML/raw-JSON exclusion); adds artifact provenance/SourceRef, message TurnID propagation, child SubAgentID actions, deduped call/result parts and unmatched-result skipping; removes raw JSON input fallback for safe scalar-only extraction (command/argv reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars); expands structured/text outcome exits/durations/status/denials/timeouts/background with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and preserves fractional timestamp bounds/mtime fallback."
    ]
  },
  {
    "agent": "hermes",
    "forensic": true,
    "liveCapture": true,
    "preAction": true,
    "managed": false,
    "enforcement": "trust-gated",
    "os": [
      "darwin",
      "linux",
      "windows"
    ],
    "osVerification": {
      "darwin": "partial",
      "linux": "partial",
      "windows": "partial"
    },
    "verification": "unverified",
    "labels": [
      "parser-backed",
      "live",
      "enforceable",
      "trust-gated",
      "unverified",
      "windows-partial"
    ],
    "hookAdapter": "hermes",
    "adapters": [
      "hermes"
    ],
    "pathBundles": [
      "hermes.home"
    ],
    "trustGates": [
      "explicit local hook install or MDM staging",
      "0600 local token file (no bearer token in agent config)",
      "loopback decision endpoint",
      "ML-DSA-65 signed policy bundle"
    ],
    "notes": [
      "Reads Hermes Agent homes (~/.hermes, %LOCALAPPDATA%/hermes, HERMES_HOME; HERMES_DATA_DIR_SUFFIX and profiles/*/ included): state.db SQLite through bounded WAL-safe snapshots with dynamic sessions/messages/session_model_usage columns, plus legacy sessions/*.json snapshots and sessions/\u003cid\u003e.jsonl divert fallbacks (state.db wins duplicate ids). Parses sessions lineage/cwd/branch/model/provider, OpenAI-shape messages (content text parts and \\x00json: prefix; assistant tool_calls JSON into classified actions with call IDs; tool results paired by call_id/id prefix with exit codes, allow/deny/ask decisions, and derived durations), session_model_usage per-model token aggregates as usage turns (Hermes input tokens are already uncached; output includes reasoning), and content-free malformed JSON/JSONL/tool-call/SQLite diagnostics. Prompt-secret scanning is limited to human user rows in scan-eligible sessions (cron/subagent/synthetic/display_kind marker prompts, system prompts, reasoning, assistant text, and tool output excluded). Live pre_tool_call + pre_llm_call shell hooks in ~/.hermes/config.yaml (preserves foreign YAML; first use may require Hermes per-hook consent unless hooks_auto_accept is set). pre_tool_call sets fail_closed:true and prints action:block JSON on deny/hold/errors; pre_llm_call scans extra.user_message for credential shapes and fails open on outage by design. Hosted Windows, hosted Linux, and self-hosted macOS probes discovered the Hermes home bundle (`~/.hermes` on Unix, `%LOCALAPPDATA%/hermes` on Windows) after `hermes --help`; `state.db` and session stores appear after a session. Forensic-depth hardening adds symlink/non-regular home/profile/sessions/state-DB/legacy/divert refusal (`unsafe-hermes-artifact`), bounded row/session/file/message/usage limits, WAL-safe snapshots and content-free diagnostics; extends state-DB/legacy/divert prompt gating for visibility/hidden/synthetic/auto/sender/hook/source/display-kind/cron/subagent/raw-JSON and reminder wrappers; replaces raw inputs with safe scalar-only extraction (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; never contents/old-new/prompts/outputs); adds provenance/TurnID/SourceRef and `SubAgentID`; pending/deduped call-result pairing with orphan suppression; structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional timestamps with mtime fallback."
    ]
  }
] as CoverageSurface[];

export const COVERAGE_VERIFICATION_EVIDENCE: CoverageVerificationEvidence = {
  "schemaVersion": 1,
  "summary": {
    "entries": 168,
    "status": {
      "darwin": {
        "verified": 46,
        "partial": 8,
        "unverified": 2
      },
      "linux": {
        "verified": 46,
        "partial": 8,
        "unverified": 2
      },
      "windows": {
        "verified": 15,
        "partial": 20,
        "unverified": 21
      }
    },
    "evidenceKind": {
      "none": 25,
      "real-host-bundle": 36,
      "real-host-session": 107
    },
    "sources": {
      "manual-lab": 75,
      "unix-probe": 50,
      "windows-probe": 43
    }
  },
  "entries": [
    {
      "surface": "claude-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.1.358",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.claude/projects"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "claude-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.1.358",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.claude/projects"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "claude-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.1.358",
      "observedAt": "2027-01-01T20:09:35Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53189423267",
      "observedPaths": [
        "%USERPROFILE%\\.claude.json"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "claude-desktop",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Claude/claude-code-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "claude-desktop",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.config/Claude/claude-code-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "claude-desktop",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "claude-cowork",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Claude/local-agent-mode-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "claude-cowork",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.config/Claude/local-agent-mode-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "claude-cowork",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "codex",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.180.0",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${CODEX_HOME:-~/.codex}/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "codex",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.180.0",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${CODEX_HOME:-~/.codex}/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "codex",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.codex"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "cursor",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Cursor/User/globalStorage/state.vscdb"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cursor",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.config/Cursor/User/globalStorage/state.vscdb"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cursor",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "cursor-cli",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CURSOR_CONFIG_DIR:-~/.cursor}/chats"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cursor-cli",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CURSOR_CONFIG_DIR:-~/.cursor}/chats"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cursor-cli",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Cursor CLI chat store requires an authenticated session on Windows."
    },
    {
      "surface": "opencode",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "opencode",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "opencode",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.local\\share\\opencode",
        "%USERPROFILE%\\.config\\opencode"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "gemini-cli",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.74.1",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${GEMINI_CLI_HOME:-~/.gemini}/tmp"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "gemini-cli",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.74.1",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${GEMINI_CLI_HOME:-~/.gemini}/tmp"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "gemini-cli",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.74.1",
      "observedAt": "2027-01-01T20:09:35Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53189423267",
      "observedPaths": [
        "%USERPROFILE%\\.gemini"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "copilot-cli",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${COPILOT_HOME:-~/.copilot}/session-state"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "copilot-cli",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${COPILOT_HOME:-~/.copilot}/session-state"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "copilot-cli",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.copilot",
        "%LOCALAPPDATA%\\copilot\\pkg"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "vscode",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Code/User/workspaceStorage"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "vscode",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_CONFIG_HOME:-~/.config}/Code/User/workspaceStorage"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "vscode",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "cline",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cline",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/saoudrizwan.claude-dev/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cline",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "roo",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "roo",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "roo",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "cline-standalone",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.cline/data/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cline-standalone",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.cline/data/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "cline-standalone",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.cline"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "kilo",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Code/User/globalStorage/kilocode.kilo-code/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "kilo",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/kilocode.kilo-code/tasks"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "kilo",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "goose",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_DATA_HOME:-~/.local/share}/goose/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "goose",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_DATA_HOME:-~/.local/share}/goose/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "goose",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Headless Windows probe did not create the Goose sessions store without an authenticated session."
    },
    {
      "surface": "zed",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Zed/threads/threads.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "zed",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/share/zed/threads/threads.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "zed",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "qwen-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.36.0",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${QWEN_HOME:-~/.qwen}/projects"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "qwen-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.36.0",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "${QWEN_HOME:-~/.qwen}/projects"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "qwen-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.36.0",
      "observedAt": "2027-01-01T20:09:35Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53189423267",
      "observedPaths": [
        "%USERPROFILE%\\.qwen"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "kiro",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "kiro",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${XDG_CONFIG_HOME:-~/.config}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "kiro",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "openhands",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.openhands/conversations"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "openhands",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.openhands/conversations"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "openhands",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "1.16.0",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "1.16.0 CLI exited during startup before creating %USERPROFILE%\\.openhands."
    },
    {
      "surface": "continue",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "continue",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "continue",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.continue\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "amp",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "amp",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "amp",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%LOCALAPPDATA%\\amp"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "lmstudio",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.lmstudio/conversations"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "lmstudio",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.lmstudio/conversations"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "lmstudio",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "aider",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "aider",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "aider",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Aider analytics logging is opt-in and no Windows analytics path was observed."
    },
    {
      "surface": "warp",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-*/warp.sqlite"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "warp",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/state/warp-terminal/warp.sqlite"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "warp",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "chatgpt-desktop",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/Library/Application Support/com.openai.chat",
        "~/.codex/sqlite/codex-dev.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "chatgpt-desktop",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.config/com.openai.chat",
        "~/.codex/sqlite/codex-dev.db"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "chatgpt-desktop",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI/IDE desktop surface; no headless Windows probe path observed."
    },
    {
      "surface": "windsurf",
      "os": "darwin",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Cascade is GUI/IDE-only; ~/.windsurf/transcripts is written only after configuring a desktop transcript hook, so no headless path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md)."
    },
    {
      "surface": "windsurf",
      "os": "linux",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Cascade is GUI/IDE-only; ~/.windsurf/transcripts is written only after configuring a desktop transcript hook, so no headless path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md)."
    },
    {
      "surface": "windsurf",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "GUI-only Cascade transcripts require a desktop transcript hook; no headless Windows path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md)."
    },
    {
      "surface": "kimi-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.9.1",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.kimi-code"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "kimi-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.9.1",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.kimi-code"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "kimi-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2.9.1",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.kimi-code"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "pi",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.73.1",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.pi/agent/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "pi",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.73.1",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.pi/agent/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "pi",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.73.1",
      "observedAt": "2027-01-02T05:24:18Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53248789979",
      "observedPaths": [
        "%USERPROFILE%\\.pi\\agent\\sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "openclaw",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2026.9.2",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.openclaw"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "openclaw",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2026.9.2",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.openclaw"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "openclaw",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "2026.9.2",
      "observedAt": "2027-01-02T05:24:18Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53248789979",
      "observedPaths": [
        "%USERPROFILE%\\.openclaw"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "factory-droid",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.factory/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "factory-droid",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.factory/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "factory-droid",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.factory\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "crush",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "v1.2.1",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.local/share/crush"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "crush",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "v1.2.1",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.local/share/crush"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "crush",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%LOCALAPPDATA%\\crush"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "auggie",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.augment/sessions-v2"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "auggie",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.augment/sessions-v2"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "auggie",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.augment\\sessions-v2"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "devin-cli",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/share/devin/cli"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "devin-cli",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/share/devin/cli"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "devin-cli",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%APPDATA%\\devin\\cli\\sessions.db"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "junie",
      "os": "darwin",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "JetBrains Junie CLI creates ~/.junie/sessions only after an authenticated session; a dead-proxy dummy-auth probe produced no data directory. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md."
    },
    {
      "surface": "junie",
      "os": "linux",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "JetBrains Junie CLI creates ~/.junie/sessions only after an authenticated session; a dead-proxy dummy-auth probe produced no data directory. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md."
    },
    {
      "surface": "junie",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Authenticated JetBrains Junie CLI probe created no store without a session. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md."
    },
    {
      "surface": "grok-build",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "1.0.122",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.grok/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "grok-build",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "1.0.122",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.grok/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "grok-build",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "1.0.122",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.grok\\sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "antigravity",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.gemini/antigravity-cli/brain"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "antigravity",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.gemini/antigravity-cli/brain"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "antigravity",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.gemini\\antigravity-cli\\brain"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "muse-code",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/share/muse/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "muse-code",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.local/share/muse/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "muse-code",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.local\\share\\muse\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "omp",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${PI_CODING_AGENT_DIR:-~/.omp/agent}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "omp",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${PI_CODING_AGENT_DIR:-~/.omp/agent}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "omp",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.omp\\agent\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "jcode",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${JCODE_HOME:-~/.jcode}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "jcode",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${JCODE_HOME:-~/.jcode}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "jcode",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "jcode session store was not created without an authenticated Windows session."
    },
    {
      "surface": "minimax-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.9.4",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.minimax"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "minimax-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.9.4",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.minimax"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "minimax-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.9.4",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.minimax"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "iflow-cli",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.19",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.iflow"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "iflow-cli",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.19",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.iflow"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "iflow-cli",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.19",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.iflow"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "freehand",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.freehand/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "freehand",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.freehand/sessions"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "freehand",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.freehand\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "tau",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.0",
      "observedAt": "2027-01-01T19:14:57Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.tau/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "tau",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.0",
      "observedAt": "2027-01-01T19:15:22Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53185450423",
      "observedPaths": [
        "~/.tau/sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "tau",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.5.0",
      "observedAt": "2027-01-01T20:09:35Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53189423267",
      "observedPaths": [
        "%USERPROFILE%\\.tau\\sessions"
      ],
      "notes": "2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "open-interpreter",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.0.75",
      "observedAt": "2027-01-02T03:03:30Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53238787047",
      "observedPaths": [
        "~/.openinterpreter/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "open-interpreter",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.0.75",
      "observedAt": "2027-01-02T03:06:26Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53238787047",
      "observedPaths": [
        "~/.openinterpreter/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "open-interpreter",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.0.75",
      "observedAt": "2027-01-02T06:12:25Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53254454812",
      "observedPaths": [
        "%USERPROFILE%\\.openinterpreter\\sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape."
    },
    {
      "surface": "mimo-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.1.18",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.local/share/mimocode/mimocode.db"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "mimo-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.1.18",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.local/share/mimocode/mimocode.db"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "mimo-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.1.18",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.local\\share\\mimocode\\mimocode.db"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "letta-code",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.34.145",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.letta"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "letta-code",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.34.145",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.letta"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "letta-code",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.34.145",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.letta"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "reasonix",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "v2.61.0",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.reasonix"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "reasonix",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "v2.61.0",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.reasonix"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "reasonix",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "v2.61.0",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%APPDATA%\\reasonix"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "deepseek-harness",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.4.0-rc.1",
      "observedAt": "2027-01-02T14:28:53Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-macos:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.dsh/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "deepseek-harness",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.4.0-rc.1",
      "observedAt": "2027-01-02T14:29:20Z",
      "source": "unix-probe",
      "artifactRef": "unix-path-probe-linux:deep-probe-report.json",
      "runId": "53309792124",
      "observedPaths": [
        "~/.dsh/sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "deepseek-harness",
      "os": "windows",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "0.4.0-rc.1",
      "observedAt": "2027-01-02T15:00:29Z",
      "source": "windows-probe",
      "artifactRef": "windows-path-probe:deep-probe-report.json",
      "runId": "53309795043",
      "observedPaths": [
        "%USERPROFILE%\\.dsh\\sessions"
      ],
      "notes": "2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema."
    },
    {
      "surface": "paseo",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.paseo/paseo.db"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "paseo",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.paseo/paseo.db"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "paseo",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.paseo\\paseo.db"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "trae",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "trae",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "trae",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "Trae CLI session store requires an authenticated session on Windows."
    },
    {
      "surface": "codewhale",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CODEWHALE_HOME:-~/.codewhale}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "codewhale",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CODEWHALE_HOME:-~/.codewhale}/sessions"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "codewhale",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.codewhale\\sessions"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "qoder",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${QODER_CONFIG_DIR:-~/.qoder}/projects"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "qoder",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${QODER_CONFIG_DIR:-~/.qoder}/projects"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "qoder",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.qoder"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "codebuddy",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "codebuddy",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "codebuddy",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.codebuddy\\projects"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "vibe",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${VIBE_SESSION_LOGGING__SAVE_DIR:-${VIBE_HOME:-~/.vibe}/logs/session}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "vibe",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${VIBE_SESSION_LOGGING__SAVE_DIR:-${VIBE_HOME:-~/.vibe}/logs/session}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "vibe",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%USERPROFILE%\\.vibe"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "zcode",
      "os": "darwin",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${ZCODE_SESSION_DB_PATH:-${ZCODE_SESSION_DB:-~/.zcode/cli/db/db.sqlite}}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "zcode",
      "os": "linux",
      "status": "verified",
      "evidenceKind": "real-host-session",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "manual-lab",
      "artifactRef": "baseline:registry-osVerification",
      "runId": "unrecorded",
      "observedPaths": [
        "${ZCODE_SESSION_DB_PATH:-${ZCODE_SESSION_DB:-~/.zcode/cli/db/db.sqlite}}"
      ],
      "notes": "Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report."
    },
    {
      "surface": "zcode",
      "os": "windows",
      "status": "unverified",
      "evidenceKind": "none",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21",
      "runId": "unrecorded",
      "observedPaths": [],
      "notes": "ZCode session database requires a real Windows session."
    },
    {
      "surface": "hermes",
      "os": "darwin",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.hermes"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "hermes",
      "os": "linux",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "unix-probe",
      "artifactRef": "workflow:unix-path-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "~/.hermes"
      ],
      "notes": "Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed."
    },
    {
      "surface": "hermes",
      "os": "windows",
      "status": "partial",
      "evidenceKind": "real-host-bundle",
      "appVersion": "unrecorded",
      "observedAt": "2026-12-30T00:00:00Z",
      "source": "windows-probe",
      "artifactRef": "workflow:windows-probe",
      "runId": "unrecorded",
      "observedPaths": [
        "%LOCALAPPDATA%\\hermes"
      ],
      "notes": "Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed."
    }
  ]
};
