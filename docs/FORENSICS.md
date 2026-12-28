# Offline investigation and case bundles

Aperture's forensic commands are read-only and work without the server.

## Inventory

```bash
aperture-sensor agents
aperture-sensor agents --all --json
```

`agents` combines the capability registry, locally discovered artifact roots,
and installed hook status. By default it prints agents with local signals;
`--all` lists the full supported catalog. It never executes an agent binary or
modifies configuration.

## Timeline

```bash
aperture-sensor timeline
aperture-sensor timeline --format json --include-input
aperture-sensor timeline --path /mnt/acquired-host-home --agent claude-code
```

`timeline` reconstructs sessions and orders events chronologically, preserving
session lineage (`parentSessionId`, `sessionTreeId`, `subAgentId`), tool-call
IDs, normalized event types, targets, outcomes, and native source references.

- Redacted input is omitted unless `--include-input` is explicit.
- `--path` inspects a copied/mounted home-layout snapshot with the current OS
  path registry; it never runs host discovery scanners against the analysis
  machine. Repeat `--path` to analyze multiple snapshots.
- `--agent` filters by `toolSlug` or `agentId` (repeatable).
- Events are read-only. Timeline reconstruction evaluates no detection rules.

## Portable case bundles

```bash
# Create a signing key once (seed stays in a mode-0600 file / vault)
aperture-sensor case keygen \
  --seed-file ~/.aperture/case-signing.seed \
  --public-key-file ~/.aperture/case-signing.pub

# Run an observe scan with local findings
aperture-sensor scan --findings --json > scan.json

# Build a bundle (default: metadata/redacted records only, no source files)
aperture-sensor case build CASE-2026-001 \
  --from scan.json \
  --out ./case-2026-001 \
  --signing-key-file ~/.aperture/case-signing.seed

# Verify integrity and trust
aperture-sensor case verify ./case-2026-001 \
  --public-key ~/.aperture/case-signing.pub --require-signature --json
```

### Inputs

`--from` accepts:

- `aperture-sensor scan --findings --json` output (`{batch, findings}`)
- `aperture-sensor scan --emit ... --output records.ndjson` versioned record
  envelopes (session/event/finding records; indicator/summary/enforcement
  metadata is ignored; see `docs/RECORDS.md`)
- a schema v1/v2 batch JSON document
- NDJSON records using envelope keys or direct records:
  - `{"finding": {...}}` or an object with `ruleId`
  - `{"session": {...}, "event": {...}}`, `{"session": {...}}`,
    `{"event": {...}}`, or direct objects with `eventId` / `startedAt`
  - direct objects with `eventId` synthesize minimal session context when no
    session record was supplied

Sessions are deduplicated by ID and merged; findings lose exact duplicates.
Events/sessions/findings are written in deterministic order.

### Bundle layout

```text
case-2026-001/
  manifest.json          SHA-512 index, case metadata, evidence mode
  manifest.json.sig      optional raw ML-DSA-65 signature over manifest bytes
  signing.pub            optional raw ML-DSA-65 public key (listed in manifest)
  sessions.ndjson
  events.ndjson
  findings.ndjson
  evidence/              optional copied evidence files
```

Manifest file entries carry path, kind, SHA-512 digest, byte size, record count
for NDJSON files, and original source path/hash for copied evidence.

### Evidence modes

- `none` (default) — no source files copied; only references/digests in event
  records
- `redacted` — copies referenced regular files up to 16 MiB after local
  redaction (UTF-8 text only)
- `raw` — explicit local-only opt-in that copies referenced bytes verbatim

Symlinks, non-regular files, missing files, and oversized evidence are skipped
with warnings. Output is created in a sibling temporary directory and renamed
into place only after all files succeed; existing output directories are never
overwritten.

### Verification guarantees

`case verify` fails on:

- modified content or byte-size/digest mismatch
- missing manifest-listed files
- unlisted files or unexpected directories
- symlinks or non-regular files
- unsafe manifest paths (absolute paths, `..`, backslashes, duplicates)
- invalid NDJSON or record-count mismatch
- missing/invalid signature when an explicit public key is supplied
- signature mismatch against the trusted key

An unsigned bundle verifies integrity only and is reported as `signed=false`.
A bundled signature without an explicit `--public-key` is verified for
self-consistency only (`trusted=false`) and emits a warning. Supply a trusted
public key to establish authenticity. No raw signing seed is ever written to a
bundle.

The sensor verifier also accepts server-signed case bundles (`tool:
"aperture-server"`) with the optional `indicators.ndjson`, `audit.ndjson`, and
`case.json` entries produced by the server case API; see `docs/CASES.md`.

## Deferred-store and compressed-artifact safety

- SQLite-backed sources (Cursor IDE/CLI, OpenCode, Warp, Zed, ChatGPT
  desktop catalog, Goose `sessions.db`, Crush `crush.db`, OpenClaw
  `openclaw-agent.sqlite`, browser history, OS assistant usage, and app
  identity) open stores through
  `sensor/sqlitesafe`: symlinks/non-regular paths are refused, small/medium
  stores are read via SQLite's online backup API into a private `0700`/`0600`
  snapshot directory (consistent committed WAL view without mutating the app
  database, snapshot removed after the scan), and stores above
  `MaxSnapshotBytes` are opened directly read-only with a busy timeout rather
  than copying multi-gigabyte files.
- Goose reads `sessions.db` when present and skips legacy per-session JSONL
  files whose session id is already in SQLite to avoid double counting; older
  schemas use dynamic column discovery.
- Devin CLI reads the data root `cli/` directory
  (`~/.local/share/devin` on Linux/macOS, legacy macOS
  `~/Library/Application Support/devin`, `%APPDATA%/devin`; Linux legacy
  config/home roots; `DEVIN_SESSIONS_DIR` override with `cli/` appended by
  the current CLI, plus `DEVIN_DATA_DIR` compatibility probe): `sessions.db` SQLite through
  `sensor/sqlitesafe` bounded WAL-safe snapshots with dynamic
  `sessions`/`message_nodes`/`subagent_heads` columns and active-chain parent
  walking from `main_chain_id` (falling back to all nodes when absent), plus
  file-backed `sessions/<id>/{meta.json,log.jsonl}` stores. `chat_message` JSON
  parses user/assistant/tool/system roles with `message_id`/`request_id` dedupe,
  assistant `tool_calls` (and v1-style nested `function` tool calls) into
  actions with call IDs, paired `role: tool` results with derived durations,
  `metadata.metrics` token counts into usage turns, and `subagent_heads` into
  child sessions with parent/`SubAgentId` lineage. Prompt-secret scanning is
  limited to human-authored main-chain user messages (`is_user_input` not
  false); subagent prompts, system messages, thinking, and tool output are
  excluded. Malformed JSON/JSONL/rows produce content-free diagnostics.
  Hosted Windows, hosted Linux, and self-hosted macOS probes confirmed the
  `devin/cli` store (`sessions.db` plus WAL/SHM) after `devin list`; the
  current macOS CLI uses the XDG-style `~/.local/share/devin/cli` path rather
  than `~/Library/Application Support/devin/cli`.
  Forensic-depth hardening adds symlink/non-regular refusal for the CLI root, sessions DB/sidecars, and file-store artifacts (`unsafe-devincli-artifact`), bounded SQLite query/session/node/log limits and content-free parse diagnostics; root-session-only visible-human prompt gating (hidden/visibility/synthetic/agent/hook/sender flags, reminder/XML/raw-JSON exclusion); safe scalar-only inputs (shell `-lc` reduction, paths/`file://` targets, queries/descriptions/AskUser/patch headers/nested MCP scalars; never contents/old-new/prompts/outputs); deduped call IDs with call/callId/command-ID result pairing and orphan/duplicate suppression plus subagent lineage; provenance/TurnID/SourceRef; structured/text exits/durations/denials with `Decision: deny` and no invented exits; and fractional SQLite/file timestamps with mtime fallback.
- Junie reads `${JUNIE_HOME:-~/.junie}/sessions/<session-id>/events.jsonl`
  plus `sessions/index.jsonl` metadata (created/updated timestamps and
  optional parent lineage, with session-ID timestamp fallback). It parses
  top-level `UserPromptEvent` prompts for prompt-secret scanning
  (`presentablePrompt` preferred), nested `SessionA2uxEvent` `agentEvent`
  payloads including `LlmResponseMetadataEvent` `modelUsage` turns
  (provider/model/input/output/cache read/cache write with replay
  deduplication), and coalesces block updates by `stepId` (last write wins)
  into actions: `TerminalBlockUpdatedEvent` commands with exit codes,
  `ViewFilesBlockUpdatedEvent` per-file read actions,
  `FileChangesBlockUpdatedEvent` write/edit actions, and
  `ToolBlockUpdatedEvent` toolType classification. Assistant markdown/result
  blocks, tool output, and changed file contents are never prompt-scanned or
  emitted; malformed JSONL/index lines produce content-free diagnostics.
  Forensic-depth hardening adds `unsafe-junie-artifact` symlink/non-regular refusal for sessions/index/events, index/event size and block/action/turn/session limits with content-free diagnostics; hardens prompt gating across nested session wrappers (hidden/visibility/synthetic/auto/sender/hook/agent root-session checks, reminder stripping, raw JSON/non-text exclusion, subagent index suppression); removes raw fallback inputs for safe scalar-only extraction (shell `-lc` reduction, paths/file URIs, patch headers, MCP nested scalars, AskUser/task descriptions; never contents/old-new/prompts/outputs); adds block outcome inspection (structured/text exits/denials/cancels/timeouts/backgrounds, `Decision: deny`, explicit-over-coalesced-delta durations), provenance/TurnID/ToolCallID synthesis and dedupe, fractional timestamp bounds, and subagent lineage.
- Gemini CLI reads per-project chat recordings under
  `${GEMINI_CLI_HOME:-~/.gemini}/tmp/<project>/chats` and the sandbox runtime
  root `~/.cache/.gemini/tmp` (including nested subagent transcripts, bounded
  `.jsonl.zst`/`.jsonl.zstd` and legacy `.json`/`.json.zst`/`.json.zstd`
  variants; JSONL preferred over duplicate legacy JSON), with symlink/
  non-regular refusal and content-free diagnostics. Repeated message records
  are accumulated by id (latest line wins, first position preserved);
  `$rewindTo`, `$patch` content/toolCalls/removeIds/orderIds, `$set`
  metadata/messages, repeated header metadata, and legacy
  `message_update` token backfill are handled. Prompt-secret scanning is
  limited to genuine human user text in root sessions: visible text parts on
  user messages without `functionResponse` carriers, excluding thought parts,
  `displayContent`, `/`/`?` and `<session_context>`/`<hook_context>` harness
  messages, assistant content/thoughts, tool arguments/outputs, subagent
  prompts, and raw JSON/JSONL. Token summaries fold tool-use prompt tokens
  into input and thoughts into output (fresh input =
  `input + tool - cached` clamped; cached read preserved) with provider
  inference and per-message tool-call counts; sessions without usage emit a
  zero-token `session_rollup` with tool-call count. Tool calls from
  `functionCall` content parts and `toolCalls` metadata merge/dedupe by id
  with native/synthetic call IDs and safe scalar inputs only (commands, paths,
  patterns, URLs/queries, questions, skill names, safe MCP scalars;
  `apply_patch` header path only; never prompts, file contents, edit
  hunks/patches, or outputs), pairing with `functionResponse` parts and
  `toolCalls.result`/status/timestamp. Results preserve structured exit codes,
  status-error/denied/rejected exit 1, shell foreground success 0, in-memory
  exit-code text fallback, cancelled/timeout/background acknowledgements
  without invented exits, explicit durations over call-to-result timestamp
  deltas, and never emit output. Subagent metadata/path lineage supplies
  `ParentSessionId`/`SubAgentId` (child actions carry `SubAgentId`). Malformed
  JSONL/JSON/records, compressed/read failures, symlink refusals, and parse
  limits emit content-free diagnostics.
- VS Code/Copilot Chat reads VS Code-family chat storage under
  `workspaceStorage` roots (Code, Code - Insiders, VSCodium, remote/server
  data roots) plus sibling `globalStorage/emptyWindowChatSessions` and
  `globalStorage/transferredChatSessions` and `workspaceStorage/no-workspace`,
  honoring `VSCODE_APPDATA`, `VSCODE_AGENT_FOLDER`, and Linux
  `XDG_CONFIG_HOME` (Win32 avoids XDG environment overrides), with bounded
  recursive discovery, `.json`/`.jsonl`/`.json.zst`/`.json.zstd`/
  `.jsonl.zst`/`.jsonl.zstd` variants (JSONL preferred over duplicate legacy
  JSON per base), symlink/non-regular refusal, and content-free diagnostics.
  Append-only CRDT logs are replayed (kind 0 initial root, kind 1 set
  key-path, kind 2 push with optional `i` truncation before append, kind 3
  delete preserving nil array slots) with malformed operation/line and
  path/type guards; legacy snapshots are parsed directly. Optional
  `GitHub.copilot-chat/transcripts` JSONL records (`session.start`,
  `user.message`, `assistant.message`/`toolRequests`,
  `tool.execution_start`, `tool.execution_complete`, `assistant.turn_end`)
  are also parsed, with chatSessions winning over duplicate transcript ids.
  Prompt-secret scanning is limited to visible human root prompt text:
  request `message` string/text (or only `parts` with `kind:"text"`) and
  transcript `user.message` content; system-initiated, hidden/request-hidden,
  request-source-tagged, confirmation, and labelled synthetic requests are
  excluded, as are variable/attachment values, thinking/assistant text, edit
  groups, tool arguments/outputs, result metadata/errors/timings, and raw
  JSON. Each request slot emits a turn with native `requestId` (fallback
  `extId:index`), ms-precision `RFC3339Nano` timestamps, bounds from
  `creationDate`/`lastMessageDate`/request/response/modelState timestamps or
  file-mtime fallback, preserved `promptTokens`/`completionTokens` counters
  (fallbacks `lastCallCompletionTokens`, `modelTotals`, `latestModelCall`,
  `result.metadata`) with explicit cache read/write buckets only,
  per-request tool-call counts, and `result.metadata.resolvedModel`-over-
  `modelId` provider inference retaining raw slugs. Tool invocations
  (`toolInvocationSerialized`/`toolInvocation`) become classified actions
  with native `toolCallId`/raw `toolId` and safe scalar inputs only (executed
  terminal `commandLine` `userEdited`/`toolEdited`/`original`, safe
  tool-family/MCP keys, `apply_patch` header path; never invocation/past
  text, file contents, edit hunks, prompts, or output), paired with result
  actions for completed/terminal states carrying `terminalCommandState`
  exit code/duration/timestamp, `resultDetails.isError`/`resultError`,
  denied bool false/type 0 (type 5 skipped), in-memory exit-code text
  fallback, shell foreground success 0, error/denied 1, no invented exits
  for cancelled/timeout/background acknowledgements, explicit duration over
  `startedAt`/`completedAt` deltas, dedupe by `toolCallId`, and
  `subAgentInvocationId` action lineage. Transcript tools pair
  `execution_start`/`execution_complete` by `toolCallId` and never emit
  result/reasoning content. Malformed JSON/JSONL/CRDT operations/requests,
  compressed/read failures, symlink refusals, and parse limits emit
  content-free diagnostics. Copilot Chat retains its shared Copilot hook
  adapter; Windows globalStorage paths remain unverified.
- Antigravity reads CLI/desktop/IDE/backup brain transcripts under
  `~/.gemini/{antigravity-cli,antigravity,antigravity-ide,antigravity-backup}/brain/<conversation-id>/.system_generated/logs/`
  through the `antigravity.brain` path bundle. For each conversation it
  prefers `transcript_full.jsonl`, then concatenated
  `chunks/transcript_full/*.jsonl` (preserving lines cut across chunk
  boundaries), then `transcript.jsonl`, then concatenated
  `chunks/transcript/*.jsonl`; symlinked/non-regular transcript and chunk
  files are refused. Step-indexed JSONL records parse `USER_INPUT` prompts by
  unwrapping `<USER_REQUEST>` and dropping `<ADDITIONAL_METADATA>`/
  `<USER_SETTINGS_CHANGE>` blocks, scanning only visible `USER_EXPLICIT`
  prompt text (backend `USER_IMPLICIT`, settings/metadata blocks, system
  messages, assistant content/thinking, tool output, and results are
  excluded). Model selection changes are read from the last settings block
  (ignoring prose in the user request) and overridden by planner `model`
  fields. `PLANNER_RESPONSE` token fields (`input_tokens`,
  `cache_read_tokens`, `output_tokens`) become per-step usage turns with
  provider inference and tool-call counts; `tool_calls` (object or JSON-string
  args, including quoted values) become classified actions with synthesized
  or native call IDs; sequential tool-result records
  (`RUN_COMMAND`/`VIEW_FILE`/`LIST_DIRECTORY`/`GREP_SEARCH`/`CODE_ACTION`/
  `SEARCH_WEB`/`GENERIC` and unknown `MODEL` results) pair with pending calls
  and carry derived durations and exit codes. `CHECKPOINT`,
  `CONVERSATION_HISTORY`, and `SYSTEM_MESSAGE` stay ignored metadata.
  Timestamp ranges use `created_at` with transcript mtime fallback;
  malformed JSONL, `tool_calls`, usage token counts, missing step records,
  and truncated-field markers produce content-free diagnostics.
  Forensic-depth hardening adds bounded brain/transcript/chunk discovery with `unsafe-antigravity-artifact` symlink/non-regular refusal and size/parse limits, stricter root/visible-human prompt gating (hidden/visibility/synthetic/agent/hook flags, embedded reminder/XML stripping, raw JSON exclusion), safe scalar-only inputs (shell `-lc` reduction, paths/URIs/file targets, patch header paths, nested MCP scalars, AskUser questions; never contents/old-new/prompts/outputs), deduped call IDs with ID-based result pairing and orphan/duplicate suppression, artifact provenance/TurnID/SourceRef, structured/text outcome exits/durations/denials with `Decision: deny` and no invented exits, and fractional `RFC3339Nano` bounds.
- Pi reads per-session JSONL transcripts under
  `${PI_CODING_AGENT_SESSION_DIR:-${PI_CODING_AGENT_DIR:-~/.pi/agent}/sessions}`
  through a shared Pi-format parser (reused by omp and Auggie 1.x):
  version-guarded session headers, `parentSession` fork lineage, entry trees
  linked by `id`/`parentId` reconstructed along the active branch from the last
  leaf with cycle guard (v1 linear line-order fallback), `model_change`,
  `thinking_level_change`, `message` system/user/assistant/toolResult/
  bashExecution/custom (legacy hookMessage) records, `usage`, `compaction`,
  `branch_summary`, `context_edit`, `custom_message`, `custom`, `label`, and
  `session_info` entries. Prompt-secret scanning is limited to visible human
  user text in message entries (string content or text blocks; images/payloads
  excluded; leading runtime reminder wrappers stripped); system/custom/
  developer messages, custom_message/compaction/branch summaries and
  replacements, assistant text/thinking, tool arguments/results, bash output,
  metadata, and titles/labels are never prompt-scanned or emitted. Assistant
  usage, toolResult usage, `usage` entries (including unknown kinds), and
  compaction/branch_summary usage emit turns with provider/model inference,
  preserved input/output/cache read/cache write counters, and per-message
  tool-call counts; sessions without usage emit a zero-token `session_rollup`
  with tool-call count. ToolCall blocks become classified actions with
  native/synthesized call IDs and safe scalar inputs only (commands, paths,
  patterns/URLs/queries, descriptions, safe MCP scalars, `apply_patch` header
  path; never file contents, edit old/new text, patches, prompts, or outputs),
  paired with toolResult messages by `toolCallId` using structured
  exit-code/duration/details metadata or bash exit-code text fallback,
  foreground success 0, errors/denials 1, cancelled/timeout/background
  acknowledgements without invented exits, explicit `durationMs` over
  call-to-result timestamp durations, and no output emission. `bashExecution`
  records emit paired bash call/result actions preserving explicit exitCode
  (unknown exits stay unknown, cancelled stays exit-less) without emitting
  commands' output/truncation paths. Symlinked/non-regular roots and artifacts
  are refused; malformed headers/entries/JSONL, unsupported future versions,
  compressed decode failures, and parse limits emit content-free diagnostics.
- oh-my-pi (omp) reads Pi-format session JSONL transcripts under
  `~/.omp/agent/sessions` (`PI_CODING_AGENT_DIR` override), named profiles
  under `~/.omp/profiles/<name>/agent/sessions`, and XDG roots under
  `$XDG_DATA_HOME/omp[/profiles/<name>]/sessions`. The shared Pi session parser
  is reused with the `omp` slug: active-branch tree reconstruction, session
  headers/version guards, `model_change`, user/assistant/toolResult/developer/
  bashExecution messages, usage/compaction turns, paired tool-call/result
  actions with safe scalar inputs/outcomes/durations, `parentSession` lineage,
  and prompt-secret scanning limited to user text (developer, assistant,
  thinking, tool results, and shell output excluded). Symlinks are refused;
  malformed headers/entries/JSONL produce content-free diagnostics.
  Forensic-depth hardening adds bounded wrapper discovery/walking, file/session/size/entry limits, candidate-root probing including dangling symlinks, named-profile/XDG preservation and `unsafe-omp-artifact` symlink/non-regular refusal diagnostics without modifying the shared Pi parser; wrapper-side validation re-derives visible root-session prompts with hidden/visibility/synthetic/hook/sender/reminder/XML/image/subagent exclusions and replaces prompt hits; recomputes safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; no raw fallback for unknown/content tools), normalizes structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-duration precedence, preserves orphan/duplicate suppression, and restores fractional `RFC3339Nano` bounds and `beforeSince`.
- jcode reads session snapshots under `${JCODE_HOME:-~/.jcode}/sessions/<id>.json`
  plus optional append-only `<id>.journal.jsonl` entries. Snapshot metadata
  supplies id, `parent_id` fork lineage, created/updated bounds, model,
  provider_key/route_api_method, and git branch from
  `env_snapshots[].working_git.branch`. Messages carry text, reasoning/thinking
  variants, `tool_use`, and `tool_result` content blocks; images/video and
  provider-native payloads are never emitted. Prompt-secret scanning is limited
  to human user messages (role=`user` with no `display_role` or
  `display_role=jarvis_user`), excluding `tool_result` messages, internal
  `<system-reminder>` messages, scheduled-task prompts, and legacy runtime
  delivery envelopes (swarm/DM/background/restore/scheduled notices);
  reasoning, assistant text, images, provider-native items, and tool output are
  never scanned or emitted. `tool_use` blocks become classified actions with
  call IDs and redacted inputs (web search/fetch normalized to fetch,
  `multiedit` to edit); `tool_result` blocks pair by `tool_use_id` with trailing
  `Exit code: N` text extraction and `tool_duration_ms` durations. Assistant
  `token_usage` records become usage turns preserving the stored raw provider
  input/output/cache read/cache write counters with per-message tool-call
  counts; sessions without usage records emit a zero-token `session_rollup`.
  Journal entries replay `append_messages` with message-id dedupe and
  stale-entry skipping against the snapshot update time. Symlinked snapshots
  are refused and malformed snapshot/journal JSON emits content-free
  diagnostics; `.bak` backups and journal files are not mistaken for session
  snapshots.
  Forensic-depth hardening adds symlink/non-regular root/snapshot/journal/dir-entry refusal (`unsafe-session-artifact`), bounded snapshot/journal/message/action/turn limits and content-free diagnostics; hardens prompt gating (mixed reminders+human text, hidden/visibility/synthetic/auto/sender/hook/inter-agent flags, raw JSON/residual XML, subagent sessions excluded while fork-parent prompts preserved); adds `TurnID`, subagent lineage and dedupe/orphan handling; replaces content/message/old-new/patch-body/raw-JSON input fallbacks with safe scalar-only extraction (shell reduction, patch headers, paths/queries/descriptions/questions/nested MCP scalars); adds structured status/acknowledgement/denial/cancel/timeout/background outcomes, `Decision: deny`, explicit-duration precedence, timestamp-delta durations, and provenance; preserves fractional timestamps and usage/model semantics.
- MiniMax Code reads v2 session directories under
  `${MINIMAX_DATA_DIR:-${MAVIS_DATA_DIR:-~/.minimax}}/v2/sessions/YYYY/MM/DD/`
  (`<stamp>-session_<base64url>/manifest.json`), including profile directories
  `~/.minimax-<profile>` / `MINIMAX_PROFILE` and the legacy `~/.mavis` root
  when the primary is absent (explicit data-dir env values isolate discovery).
  Primary history is canonical `messages.jsonl` envelopes (`message_id`,
  `turn_id`, `message` with Pi user/assistant/toolResult/bashExecution
  records). When `messages.jsonl` is absent or empty, the adapter replays
  legacy `snapshot.json` `piHistory` plus `ledger.jsonl` events
  (`session.created`/`metadata_updated`/`deleted`, `pi_history_appended`/
  `replaced`, `turn_retracted`, `state_deleted`). `v2/sqlite/runtime-state.sqlite`
  `local_runtime_sessions` metadata is read through bounded WAL-safe snapshots
  to enrich parent lineage, task/subagent classification, and effective model.
  Prompt-secret scanning is limited to genuine human user text: when
  `genuineUserQueryText` is present only that recorded text is scanned (empty
  synthetic queries are skipped); otherwise content text has `<wake .../>`
  lines and leading `<system-reminder>` blocks stripped. Host
  `backgroundTaskOrigin` messages, `archonCompaction` markers,
  questionnaire/permission responses, task-report deliveries,
  compaction/branch summaries, custom messages, tool results, reasoning,
  assistant text, and tool output are never scanned or emitted. Assistant
  `toolCall` blocks become classified actions with call IDs and redacted
  inputs; `toolResult` messages pair by `toolCallId` with structured
  `details` exit codes or trailing `Exit code: N` text and derived durations;
  `bashExecution` records emit paired bash call/result actions. Assistant
  `usage` counters become turns preserving raw provider
  input/output/cache read/cache write counters plus per-message tool-call
  counts; sessions without usage emit a zero-token `session_rollup`.
  Symlinked/non-regular artifacts are refused and malformed
  manifests/snapshots/ledgers/JSONL emit content-free diagnostics. Legacy
  display-only `display.jsonl` history without Pi history is not decoded.
  Forensic-depth hardening adds symlink/non-regular refusal (`unsafe-session-artifact`) across data/session/dated/manifest/messages/snapshot/ledger/DB/sidecar artifacts with bounded limits and content-free diagnostics; restricts prompt gating to root-session visible human text (hidden/visibility/synthetic/auto/sender/hook/source/inter-agent flags, embedded reminder/XML/raw-JSON exclusion, subagent prompts unscanned); adds message `TurnID`/subagent lineage, deduped native/synthesized IDs and provenance; safe scalar-only inputs (shell `-lc` reduction, paths/URLs/patterns/descriptions/questions/patch headers/nested MCP scalars; no raw JSON/content fallbacks); structured/text outcome exits/durations/denials with `Decision: deny`, foreground bash 0, errors/denials 1, no invented exits and explicit-duration precedence; preserves fractional timestamps and usage semantics.
- iFlow CLI reads per-project append-only JSONL history under
  `${IFLOW_HOME:-~/.iflow}/projects/<encoded-project>/<session-id>.jsonl`
  (explicit `IFLOW_HOME` isolates discovery; tilde paths expand). Records
  cover user prompts (string or mixed text/image content blocks), assistant
  messages with text/thinking/`tool_use` blocks plus model/usage metadata, and
  user `tool_result` records with `toolUseResult` metadata. Prompt-secret
  scanning is limited to visible human user text: `tool_result` records,
  compaction summaries, `isMeta` messages, sidechain turns, non-external user
  records, image payloads, reasoning/thinking, assistant text, and tool output
  are never scanned or emitted. `tool_use` blocks become classified actions
  with call IDs (`run_shell_command` mapped to bash, write/read/replace to
  file actions, directory/search tools to search, web fetch to fetch, task to
  agent, `mcp__*` preserved, shell argv `-lc` arrays reduced to the script);
  duplicate interactive tool-loop blocks dedupe by call ID. `tool_result`
  blocks pair by `tool_use_id` with structured `exitCode`/`exit_code` fields
  or host `Command exited with code: N` / `Process exited with code: N` /
  `Exit Code: N` text and derived call-to-result durations. Assistant usage
  records with nonzero counters become turns preserving
  input/output/cache read/cache write tokens with per-message tool-call
  counts; interactive sessions whose usage counters are always 0/0 emit a
  zero-token `session_rollup` with model/tool-call metadata. Checkpoint files
  under `${IFLOW_HOME:-~/.iflow}/tmp` are not sessions and are not decoded.
  Symlinked/non-regular artifacts and roots are refused and malformed JSONL
  emits content-free diagnostics.
  Forensic-depth hardening adds symlink/non-regular root/project/session artifact refusal (`unsafe-session-artifact`), bounded transcript/discovery/record/action/turn limits and content-free diagnostics; expands root/visible-human prompt gating (hidden/visibility/synthetic/auto/hook/sender/inter-agent/subagent flags, reminder/XML/raw-JSON exclusion); adds `TurnID` and parent/subagent lineage on sessions/actions; replaces raw/prompt/summary/content input fallbacks with safe scalar-only extraction (shell `-lc` reduction, paths/patterns/queries/URLs, descriptions, questions, patch headers, nested MCP scalars); adds structured/text outcomes/denials with explicit-over-derived durations, no invented exits and `Decision: deny`; and preserves fractional timestamps/usage semantics.
- Freehand reads session directories under
  `${FREEHAND_HOME:-~/.freehand}/sessions/<session-id>/`: `session.json`
  supplies identity, creation bound, cwd/project metadata, and worktree
  branch; `config.json` supplies provider/model metadata (normalized
  provider: `openai-responses`/`openai-chat` -> `openai`, `anthropic`,
  `copilot`); optional `task.md` supplies the initial headless task; and
  append-only `log/journal.jsonl` supplies user, assistant, `model_call`,
  `tool_call`, `tool_result`, `tool_error`, `reasoning`, and bookkeeping
  events. Prompt-secret scanning is limited to genuine human user text:
  `context_only=true` shared shell/context entries are skipped, a leading
  `<context>...</context>` block is stripped from journal user text and
  `task.md`, and assistant text, reasoning, tool argument descriptions/file
  contents, tool results/output files, turn/finish summaries, and
  synthetic/internal events are never scanned or emitted. Journal
  `tool_call` entries have no call IDs, so actions use synthesized stable
  call IDs (`freehand:call:N`) and pair sequentially by tool name with the
  next matching `tool_result`/`tool_error`, preserving `exit_code` and
  `duration_s` (rounded seconds converted to milliseconds) or deriving
  duration from call/result timestamps; `finish` pseudo-tool calls are
  ignored. `model_call` records become usage turns splitting
  `cached_tokens` and `cache_write_tokens` out of `input_tokens` (Freehand
  normalizes input to include both) with per-response tool-call counts;
  sessions without usage emit a zero-token `session_rollup` with model and
  tool-call metadata. Self-edited/rewound transcript views never hide raw
  journal events. Symlinked/non-regular artifacts and roots are refused;
  malformed `session.json`/`config.json`/JSONL emits content-free
  diagnostics, and task.md is read only through bounded regular files.
  Forensic-depth hardening refuses symlinked/non-regular roots, session dirs, journals, metadata and task artifacts (`unsafe-session-artifact`) with size/limit diagnostics; hardens visible-root prompt gating (hidden/visibility/synthetic/auto/hook/sender/inter-agent/subagent flags, reminder/XML/raw-JSON exclusion); adds safe scalar-only inputs (shell `-lc` reduction, patch header paths, paths/queries/descriptions/questions/nested MCP scalars; never prompt/summary/content/output keys or raw fallbacks); adds provenance/TurnID/SubAgent lineage, optional native call/command ID pairing with dedupe/orphan suppression, structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations, and fractional timestamps.
- Tau reads per-project append-only JSONL session trees under
  `${TAU_HOME:-~/.tau}/sessions/<project-dir>/<session-id>.jsonl`
  (`TAU_HOME` supports leading `~`; `default.jsonl` maps to the host
  `default-<project-dir>` id) plus child subagent transcripts under
  `<project-dir>/<session-stem>.subagents/<id>.jsonl` with `<id>.json`
  sidecars providing `parentId`/`rootSessionId` lineage, model, and time
  bounds (directory parent fallback when the sidecar is absent or malformed).
  Parses `session_info`, `model_change`, `message` entries with Pi-compatible
  user/assistant/toolResult/bashExecution/custom/summary shapes, legacy v1
  assistant `tool_calls`/`toolCalls` and `role=tool` results, compaction and
  branch_summary usage entries, while ignoring label/leaf/custom bookkeeping.
  Prompt-secret scanning is limited to visible human user text in main
  sessions: user text blocks (images excluded) are scanned; subagent-session
  prompts, custom_message/notification entries, compaction/branch summaries,
  reasoning/thinking, assistant text, tool argument descriptions/file
  contents, tool output, bashExecution output, and session titles are never
  scanned or emitted. Append-only tree history is audited as recorded;
  rewound/abandoned branches are not hidden. Assistant `toolCall` blocks
  become classified actions with native call IDs; `toolResult` messages pair
  by `toolCallId` with structured `details.exit_code`/`duration_seconds`, or
  legacy data/text exit-code parsing and derived durations; `bashExecution`
  records emit paired bash call/result actions. Assistant usage turns preserve
  input/output/cache read/cache write counters (Tau's input already excludes
  cache reads/writes) with per-message tool-call counts; compaction and
  branch-summary entries with usage emit turns; sessions without usage emit
  a zero-token `session_rollup` with model/tool-call metadata. Symlinked or
  non-regular artifacts and roots are refused; malformed entries, JSONL, and
  subagent sidecars emit content-free diagnostics.
  Forensic-depth hardening adds symlink/non-regular refusal for roots, project/subagent dirs, transcripts and sidecars (`unsafe-session-artifact`), 64 MiB transcript/sidecar caps, turn/action/parse-limit diagnostics within six kinds; hardens entry/message hidden/visibility/synthetic/auto/sender/hook/custom/display/origin gating with embedded reminder/XML/raw-JSON exclusion; adds entry TurnID and child SubAgentID provenance while retaining dedupe/pending/orphan handling; safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; removes prompt/summary/raw fallbacks); structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits (cancelled bash executions suppress raw exit codes), explicit-over-delta durations; fractional epoch/RFC3339Nano timestamps and sidecar/mtime bounds.
- Codex CLI/Desktop reads rollout JSONL under
  `${CODEX_HOME:-~/.codex}/sessions/YYYY/MM/DD` and `archived_sessions/`
  (live copies win over archived duplicates, including bounded
  `.jsonl.zst`/`.jsonl.zstd`; filename fallback uses the stable thread UUID
  before any resumed suffix) with bounded traversal, symlink/non-regular
  refusal, and content-free diagnostics. Parses `session_meta` (id/session
  id, git branch, model provider, `source.subagent.thread_spawn` and
  `forked_from_id` lineage), `turn_context`/`thread_settings_applied`
  model/provider updates, `event_msg` (`user_message`, `item_completed`,
  `token_count`, `agent_message`, `task_complete`/`turn_aborted`, and legacy
  `exec_command_end`/`mcp_tool_call_begin`/`mcp_tool_call_end`/
  `patch_apply_end` outcomes), `response_item` (`message`,
  `function_call`/`custom_tool_call`/`local_shell_call` and matching
  `*_output` items, `web_search_call`, `reasoning`), `token_usage_record`,
  `compacted`, and legacy flat lines with top-level `usage`.
  Prompt-secret scanning is limited to genuine human prompts in root
  sessions: `event_msg user_message` and `item_completed UserMessage` text
  (deduped by text + turn id or a five-second mirror window).
  `response_item` role=`user` runtime/environment injections,
  system/developer/assistant messages, agent messages/narration, reasoning,
  compaction summaries, tool arguments and outputs, subagent/guardian-review
  prompts, and raw JSONL content are never prompt-scanned or emitted. Tool
  calls become classified actions with native call IDs and safe scalar
  inputs only (`shell`/`exec`/`exec_command`/`local_shell` commands with
  `shell -lc` arrays reduced; `apply_patch` header path only; `write_stdin`
  session ids; web search queries; collaboration task names/targets without
  messages; MCP safe scalars; never file contents, patches, prompts/messages,
  or outputs). Results pair by `call_id` with structured output metadata
  (`exit_code`/`exitCode`/`duration_seconds`/`duration_ms`), status/exit
  outcomes from `exec_command_end`/`mcp_tool_call_end`/`patch_apply_end`/
  `item_completed`, in-memory exit-code text fallback, explicit-duration
  precedence over call-to-result timestamp deltas, and never emit output.
  Usage preserves input/output/cache read/cache write counters with fresh
  input `input_tokens - cached - cache_write` clamped;
  `token_usage_record` response ids are deduped and preferred over
  `token_count` snapshots when both exist, with per-record model/provider
  overrides. Subagent/fork lineage supplies `ParentSessionId`/`SubAgentId`
  (child actions carry `SubAgentId`); sessions without usage emit a
  zero-token `session_rollup` with model/tool-call metadata. Malformed
  JSONL/records, compressed/read failures, symlink refusals, and parse
  limits emit content-free diagnostics.
- Open Interpreter (the Rust Codex-family fork) reads append-only rollout
  JSONL under `${INTERPRETER_HOME:-~/.openinterpreter}/sessions/YYYY/MM/DD`
  and `archived_sessions/` (including bounded `.jsonl.zst`). `INTERPRETER_HOME`
  is the only honored home override and is used verbatim (no leading-tilde
  expansion); `CODEX_HOME` is deliberately ignored so Codex user config and
  session state stay isolated. Live copies win over archived duplicates, and
  filename fallback uses the stable thread UUID before any resumed segment
  suffix (`_<rollout-id>`). Parses `session_meta` (id/session id, timestamp
  bounds, git branch, model_provider, `source.subagent.thread_spawn` parent
  links and `forked_from_id` lineage), `turn_context` model/provider,
  `event_msg` (`user_message`, `item_completed`, `token_count`,
  `agent_message`, `task_complete`/`turn_aborted`, and legacy
  `exec_command_end`/`mcp_tool_call_end`/`patch_apply_end` outcomes),
  `response_item` (`message`, `function_call`/`custom_tool_call`/
  `local_shell_call` and matching `*_output` items, `web_search_call`,
  `reasoning`), `token_usage_record`, and `compacted` records while ignoring
  bookkeeping/world-state/realtime data. Prompt-secret scanning is limited to
  genuine human prompt evidence: `event_msg user_message` and
  `item_completed UserMessage` content text, deduplicated by text + turn id or
  a five-second mirror window. `response_item` role=`user` runtime/environment
  injections, system/developer/assistant messages, agent messages/narration,
  reasoning, compaction summaries, tool arguments, tool outputs, and raw JSONL
  content are never prompt-scanned or emitted as prompt text. Tool calls become
  classified actions with native `call_id` pairing to function/custom/local
  shell outputs; shell/`exec_command`/`local_shell` normalize to bash and hosted
  `web_search` to an egress fetch. Structured end-event and item-completed
  status/exit/duration enrich results (explicit outcome duration overrides
  timestamp-derived duration), with trailing `Command/Process exited with code`
  or `Exit code` text fallback and derived call-to-result durations. Usage
  turns preserve input/output/cache read/cache write counters with fresh input =
  `input_tokens - cached_input_tokens - cache_write_input_tokens` (the host's
  input counter includes both cache classes); `token_usage_record` response ids
  are deduplicated and preferred over `token_count` snapshots when both exist,
  with per-response model override and per-turn tool-call counts. Sessions
  without usage emit a zero-token `session_rollup` with model/tool-call
  metadata. Symlinked/non-regular rollouts and roots are refused; malformed
  JSONL/entries emit content-free diagnostics.
  Forensic-depth hardening adds diagnostics-aware bounded walking (root/file symlink and non-regular refusal via `unsafe-session-artifact`, depth/file/size/event/action/turn/session limits, content-free diagnostics); rooted visible-human prompt gating excludes subagent/foreign-thread/hidden/visibility/synthetic/auto/hook/sender/source/raw-JSON and reminder wrappers; adds TurnID/SubAgentID lineage, deduped native/synthesized IDs, pending result pairing, artifact provenance and orphan/duplicate suppression; safe scalar-only inputs (shell `-lc`/local-shell arrays, patch headers, paths/URIs/queries, descriptions, AskUser, nested MCP scalars; no raw JSON/content fallbacks); structured/legacy outcome parsing with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional min/max timestamp bounds with mtime fallback.
- OpenCode reads its SQLite store at
  `${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db`
  (`XDG_DATA_HOME` absolute overrides, `OPENCODE_DB` absolute/relative/
  `:memory:`, and non-standard `OPENCODE_CHANNEL` database names are honored)
  plus the legacy `storage/` JSON trees (`session/<project>/<id>.json`,
  `message/<session>/<id>.json`, `part/<message>/<id>.json`; database
  sessions win over legacy duplicates) through bounded WAL-safe snapshots,
  bounded recursive traversal, symlink/non-regular refusal, and content-free
  diagnostics. Both v1 `session`/`message`/`part` tables and v2
  `session_v2`/`session_message` tables are supported (v2 preferred when
  populated, with dynamic column projections). Prompt-secret scanning is
  limited to genuine human user text parts in root sessions: non-summary,
  non-internal-agent user messages and non-synthetic, non-ignored text parts
  (v2 user message text). Synthetic/ignored/system/skill text, file and
  attachment payloads, internal agents, compaction summaries, assistant text,
  reasoning, subtask prompts, tool arguments/outputs, child-session prompts,
  and raw DB/JSON payloads are never prompt-scanned or emitted. Assistant
  message token counters become usage turns preserving OpenCode's disjoint
  counters (fresh input, output + reasoning folded into output, cache
  read/write) with per-message tool-call counts and step-finish token
  fallback; sessions without usage emit a zero-token `session_rollup` using
  session aggregate counters when no per-message turns exist. Tool parts
  become classified actions with native call IDs and safe scalar inputs only
  (commands, paths, patterns, URLs/queries, task description/subagent type,
  question text, skill names, safe MCP scalars; `apply_patch` header path
  only; never prompts, file contents, edit hunks/patches, messages, or
  outputs), paired call/results for completed/error states with metadata exit
  codes, status-error exit 1, shell output exit-code text fallback, and
  state start/end durations (pending/running parts remain call-only).
  Parent/child sessions emit with `ParentSessionId`/`SubAgentId` lineage and
  child actions carry `SubAgentId`. Malformed rows/JSON, snapshot/query
  failures, symlink refusals, and parse limits emit content-free diagnostics.
- MiMo Code reads its OpenCode-lineage SQLite store at
  `<MIMOCODE_HOME>/data/mimocode.db` when `MIMOCODE_HOME` is an absolute path,
  otherwise `${XDG_DATA_HOME:-~/.local/share}/mimocode/mimocode.db`
  (`MIMOCODE_DB` may override absolute/relative/`:memory:`; a relative
  `MIMOCODE_HOME` is rejected like the host), through bounded WAL-safe
  snapshots with symlink/non-regular refusal. Parses `session` rows (id,
  `parent_id` child lineage, millisecond created/updated bounds), `message`
  JSON (user/assistant roles, `agent`, model `providerID`/`modelID`, fresh
  input/output plus cache read/write token counters, summary/provenance
  envelopes), and `part` JSON (text, reasoning, tool callID/tool/state
  input/output/error/metadata/time, file, step, compaction, checkpoint, and
  other structured parts). Prompt-secret scanning is limited to genuine human
  user text in root sessions (`parent_id` empty): non-synthetic, non-ignored
  text parts on user messages with no provenance or summary envelope; internal
  background agents (`title`/`summary`/`compaction`/`checkpoint-writer`/
  `dream`/`distill`/`reflection`/`init`/`recall`/`memory`), child-session
  prompts, file/image/audio payloads, assistant text, reasoning, tool
  input/output/errors, and raw DB payloads are never prompt-scanned or emitted
  as prompt text. Tool parts become classified actions with native `callID`
  dedupe (`bash`/`exec_command`/`shell` normalize to bash, `websearch` to an
  egress fetch, `actor` to agent, `apply_patch` file paths extracted);
  `completed`/`error` states emit paired result actions preserving bash
  `metadata.exit`, error-state exit 1, trailing exit-code text fallback, and
  start/end durations, while `pending`/`running` parts emit call-only actions.
  Assistant messages with token counters become usage turns preserving the
  store's fresh input plus cache read/write counters (MiMo already subtracts
  cache reads/writes from input) and per-message tool-call counts; sessions
  without usage emit a zero-token `session_rollup`; child sessions carry
  `SubAgentId`/`ParentSessionId`. Malformed rows and snapshot/query failures
  emit content-free diagnostics.
  Forensic-depth hardening adds SQLite/sidecar/parent/DB symlink/non-regular refusal (`unsafe-session-artifact`) with bounded WAL snapshots, 11-kind parse diagnostics and session/message/part/turn/action limits; adds message/part hidden/visibility/synthetic/auto/sender/hook/origin/custom-author gating and embedded reminder/XML/raw-JSON stripping; adds message `TurnID` and child `SubAgentId` provenance; safe scalar-only inputs (shell `-lc` reduction, paths/URIs, patterns/queries, descriptions, AskUser, patch headers, nested MCP scalars; no raw patch/content/prompt/summary fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional millisecond bounds with DB mtime fallback.
- Letta Code reads local-backend conversation transcripts under
  `${LETTA_LOCAL_BACKEND_DIR:-${LETTA_CONFIG_DIR:-$HOME/.letta}/lc-local-backend}/conversations/`.
  An absolute `LETTA_CONFIG_DIR` overrides the default `~/.letta` config dir;
  a relative value is rejected like the host, and legacy `LETTA_HOME` is not a
  local-backend override. Letta Cloud/API server-side conversations and the
  client-side memory-reflection `transcripts/` cache are not decoded. Each
  conversation directory has `conversation.json` (id, agent_id,
  created/updated/last-message bounds, model, `is_subagent`,
  `parent_agent_id`, `agent_free`), `manifest.json` (`schema_version` 2
  `pi-session-entry-jsonl` or legacy `schema_version` 1
  `pi-ai-message-jsonl`, both with `provider_stack: pi-ai`; a missing manifest
  sniffs the row shape), and `messages.jsonl` (session header, message
  entries, compaction entries, or bare legacy message rows). Parses
  user/assistant/toolResult messages with text/thinking/image/audio/video
  parts, provider/model/responseModel, fresh input/output plus separate cache
  read/write usage counters (Letta's pi-ai input excludes cache), toolCall
  callIDs/names/arguments, and toolResult callID/toolName/isError/content.
  Prompt-secret scanning is limited to genuine human user text in root
  conversations (excluding `is_subagent`, `parent_agent_id`, and `agent_free`
  sessions): text parts only, excluding compaction summaries and leading
  runtime-injected `<system-reminder>`, `<task-notification>`,
  `<system-alert>`, and skill wrappers; image/audio/video/file payloads,
  assistant text/reasoning, tool arguments' file contents, tool
  results/outputs, compaction summaries, subagent/agent-free prompts, and raw
  JSONL payloads are never prompt-scanned or emitted as prompt text. Tool
  calls become classified actions with native callID dedupe
  (`Bash`/`ExecCommand`/`WriteStdin`/`KillBash`/`BashOutput`/shell aliases
  normalize to bash, `web_search`/`WebFetch` to an egress fetch,
  `Handoff`/agent messaging to agent, and `ApplyPatch` inputs extract the
  first affected path); toolResult messages pair by `toolCallId` preserving
  bash exit-code text fallback, foreground-success exit 0 (background
  unknown), error exit 1, and derived call-to-result durations. Duplicate
  message-id snapshots use the latest snapshot; append-only history is
  audited as recorded. Assistant token messages become usage turns with
  per-message tool-call counts; sessions without usage emit a zero-token
  `session_rollup`. Child subagent conversations carry `SubAgentId`
  (`parent_agent_id` is an agent id, not a conversation id, so
  `ParentSessionId` is not guessed). Symlinked/non-regular artifacts and roots
  are refused; malformed manifests/rows/JSONL emit content-free diagnostics.
  Forensic-depth hardening adds 128 MiB transcript/size caps, consolidated parse-limit diagnostics (12-kind cap), symlink/non-regular root/dir/artifact refusal (`unsafe-session-artifact`) and malformed tool call/result diagnostics; hardens visible-root prompt gating (hidden/visibility/synthetic/auto/sender/hook/custom/origin/source flags, embedded reminder/XML/raw-JSON exclusion); adds message `TurnID` (inherited by results) and retains subagent lineage; safe scalar-only inputs with shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars (no prompt/message/summary/title/content fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; fractional timestamps and mtime fallback.
- Reasonix reads session transcripts under the state root
  (`REASONIX_STATE_HOME` when expanded/absolute, otherwise `REASONIX_HOME`
  expanded/absolute; Unix default `~/.reasonix`, Windows default
  `%APPDATA%/reasonix` with `%USERPROFILE%/AppData/Roaming/reasonix`
  fallback): `<state>/sessions/`, per-project
  `<state>/projects/<slug>/sessions/`, and persisted subagent
  `<sessions>/subagents/<ref>.jsonl` transcripts with `<ref>.meta.json`
  sidecars. Upstream Reasonix is archived/discontinued (final release
  v2.61.0, 2026-11-12); this adapter decodes the final local format.
  `<session>.events.jsonl` is authoritative when present, replaying native
  `replace`/`append` records (schemas 1, 3, 4, and 5) or legacy schema 2
  message DAGs (selected-head materialization with patch, redaction,
  system-override, fork, rewind, select, and retire markers; unknown entry
  types and foreign/future logs fall back to the primary transcript with
  content-free diagnostics). When no usable event log exists,
  `<session>.jsonl` is read as one `provider.Message` JSON per line.
  `<session>.jsonl.meta` branch metadata supplies id/created/updated/model and
  superseded version snapshots are skipped. Prompt-secret scanning is limited
  to genuine human user text in root sessions: it prefers `raw_content`,
  excludes `host_authored` and `origin: "host"` rows, strips leading
  transient blocks from `TransientUserBlockTags`, executor handoff wrappers,
  trailing delivery-runtime/execution-policy/memory-recall blocks, plan-mode
  markers, synthetic host turns, and mid-turn host notices;
  subagent/compaction prompts, assistant text/reasoning, images, tool
  arguments' file contents, tool results/outputs, and raw JSONL payloads are
  never prompt-scanned or emitted as prompt text. Assistant `tool_calls`
  become classified actions with native `tool_call_id` pairing (shell aliases
  normalize to bash, web/browser tools to an egress fetch, task/fleet tools
  to agent, and command/argv/path/edits inputs are extracted from raw JSON
  string arguments); tool results preserve structured `tool_execution` exit
  codes/durations and `tool_failure` error state, bash exit-code text
  fallback, foreground-success exit 0, error exit 1, background results
  without invented exit codes, and derived call-to-result durations. Messages
  carry no per-turn usage, so sessions emit one aggregate `session_rollup`
  turn from `<session>.jsonl.telemetry.json` (usage report version 1; fresh
  input = `promptTokens - cacheHitTokens`, cache read = `cacheHitTokens`,
  cache write = 0, output = `completionTokens`) or a zero-token fallback;
  daily global `stats/YYYY-MM-DD.jsonl` files lack session ids and are not
  used. Subagents carry `SubAgentId` and `ParentSessionId` from their
  metadata `parentSession` stem, and their prompts are never scanned. The
  archive directory, legacy flat `subagent-*.jsonl` files, frontend
  wire/turn/context sidecars, and malformed/foreign event logs are not
  decoded; symlinked/non-regular artifacts and roots are refused and
  malformed artifacts emit content-free diagnostics.
  Forensic-depth hardening adds 128 MiB primary/event transcript caps, meta/telemetry size limits, consolidated limit diagnostics (12-kind cap) and symlink/non-regular artifact refusal (`unsafe-session-artifact`); adds hidden/visibility/synthetic/auto/sender/hook/custom/origin flags and embedded reminder/XML/raw-JSON stripping; adds message TurnID (deterministic fallback), retains subagent lineage/dedupe/orphan handling and provenance; safe scalar-only inputs (shell `-lc` reduction, paths, queries/patterns/URLs, descriptions, AskUser, patch headers, nested MCP scalars; removes prompt/message/summary/title fallbacks); generic plus legacy tool_execution/tool_failure outcome parsing with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; fractional millisecond timestamp bounds.
- DeepSeek Harness (`dsh`) reads local session logs under `<DSH_HOME>/sessions/`
  (`DSH_HOME` trimmed, tilde-expanded, and relative paths absolutized;
  default `~/.dsh` on every platform) in
  `<project-dir>/<encoded-session-id>/` directories. Each session directory
  selects the numerically highest canonical generation `session.jsonl[.zstd]`
  (v0) or `session.vN.jsonl[.zstd]` (vN); current writer format is v4, the
  default physical encoding is checksummed concatenated Zstandard frames, raw
  JSONL is supported, and future header versions are refused. The first line
  is the session header (`type:"session"`, version, id, createdAt, optional
  cwd/parentSession/origin/delegationDepth/agentPreset) and remaining lines
  are append-only event envelopes (`type`, `seq`, `time`, `data`, optional
  `surfaceOp`/`sourceEventSeqs`/`ignorable`). The adapter parses the
  `user/message`, `assistant/message`, `tool/call`, `tool/result`,
  `job/settled`, `request/header`, `request/context`, and `model/selection`
  event subset; released v0-v3 logs are read best-effort for that subset
  including v3 wrapped `tool-result` blocks, while packed historical
  assistant-delta rows, full host format-migration semantics, and unrelated
  log-only events are not replayed. Prompt-secret scanning is limited to
  genuine human user text in root sessions: only `user/message` events whose
  `source.kind` is `user`, only `text` content blocks (images/files excluded),
  with leading `<system-reminder>` wrappers stripped; `runtime-context`,
  hooks, plugin, compaction, other host-injected sources, queued
  `agent/inbox/spliced` prompts, subagent sessions
  (`origin:"subagent"` or `delegationDepth > 0`), inherited fork history before
  a tagged `session/end-seed { inherited: true }` marker, assistant
  text/reasoning, tool arguments' file contents, tool results/outputs, and raw
  JSONL payloads are never prompt-scanned or emitted as prompt text.
  `assistant/message` events carrying `usage` become turns preserving the
  host's disjoint input/output plus cache read/cache write counters and
  per-message tool-call counts; sessions without usage emit a zero-token
  `session_rollup`. `tool/call` events become classified actions with native
  `tool_call_id` pairing (bash/pwsh/shell aliases normalize to bash, web
  search/fetch to an egress fetch, subagent/fleet tools to agent, and
  command/argv/path/`file_paths`/`edits`/apply_patch inputs are extracted);
  `job/settled` completion supplies exit codes/durations for foreground jobs,
  bash `[exit code: N]` text is a fallback, foreground-success bash emits
  exit 0, errors use exit 1, background acknowledgements invent no exit code,
  and call-to-result durations are derived when needed. Subagent children
  carry `SubAgentId` and `ParentSessionId` from header
  `origin`/`parentSession`/`delegationDepth` and their prompts are never
  scanned. Symlinked/non-regular roots, project/session directories, and logs
  are refused; malformed headers, future versions, malformed JSONL lines or
  events, and unreadable/oversize logs emit content-free diagnostics.
  Forensic-depth hardening adds bounded 64 MiB session-log reads, size/action/turn/session/limit diagnostics and non-regular artifact refusal with content-free diagnostics; excludes hidden/visibility/synthetic/auto/hook/sender/subagent/seeded-history prompts and embedded reminder/XML/raw JSON; removes prompt/message/summary/code input fallbacks in favor of safe scalar-only inputs (shell/argv `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers including double-encoded patches, nested MCP scalars); adds TurnID provenance and deduped call/result pairing with orphan suppression; adds structured metadata/text outcomes with foreground bash 0, errors/denials 1, denials `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations, and fractional timestamps.
- Paseo reads the daemon SQLite store `<PASEO_HOME>/paseo.db`
  (`PASEO_HOME` blank counts as unset, non-blank values expand `~/` and resolve
  relative paths, default `~/.paseo` on every platform) through bounded
  WAL-safe snapshots; symlinked/non-regular paths are refused. The `agents`
  table supplies agent identity, provider, cwd, timestamps, labels
  (`paseo.parent-agent-id` for delegated agents), and runtime/config model;
  malformed `record_json` emits a diagnostic and falls back to columns. The
  `timeline_scopes` and `timeline_rows` tables hold projected histories for
  root agents and provider-subagent child scopes. `timeline_rows` row JSON
  supplies root `user_message` text, `tool_call` metadata/details, and
  assistant/reasoning/plugin/notification row presence; streamed
  assistant/reasoning text chunks in `timeline_text` are never decoded or
  emitted. Rewind-retired rows remain stored and are audited as recorded
  (rewound history is not hidden). Prompt-secret scanning is limited to
  root-scope human `user_message` rows with non-empty item text, skipping
  rejected submitted prompts and leading `<system-reminder>` wrappers;
  provider-subagent scopes, delegated child agents, queued/injected agent
  messages projected into `tool_call` rows, `providerPromptText`, images,
  assistant text/reasoning, tool arguments' file contents, tool outputs, and
  raw DB payloads are never prompt-scanned or emitted as prompt text. Tool
  calls become classified actions with native call IDs from normalized detail
  types (`shell` -> bash, `read`/`edit`/`write`, search, `fetch` ->
  egress fetch, `sub_agent` -> agent, `worktree_setup` commands expanded into
  paired bash actions, `plain_text`/`plan`/`unknown`; MCP identities normalize
  to MCP), preserving explicit shell exit codes and `[exit code: N]` output
  fallback, failed/canceled exit 1, explicit search/fetch durations, and
  call-only actions for running calls. Paseo stores no raw token counters
  (`sessionMetrics`/`turnMetrics` are preformatted display strings and are
  ignored), so each session emits one zero-token `session_rollup` with
  provider, model, and total tool-call count. Subagent scopes and delegated
  child agents carry `SubAgentId` and `ParentSessionId` and their prompts are
  never scanned. Legacy JSON stores and migrated directories are not decoded;
  malformed rows, unsafe artifacts, and query failures emit content-free
  diagnostics. Hosted Windows, hosted Linux, and self-hosted macOS probes
  confirmed the `paseo.db` bundle after a brief `paseo daemon run`
  initialization; agent/session rows remain unprobed.
  Forensic-depth hardening adds resolved-home and SQLite `-wal`/`-shm` symlink/non-regular refusal (`unsafe-session-artifact`) alongside bounded WAL snapshots, 12-kind content-free diagnostics and query/limit bounds; row/item/metadata hidden/visibility/synthetic/auto/rejected/sender/hook/subagent/reminder/XML/raw-JSON prompt gating; safe scalar-only inputs (AskUser, nested MCP scalars, patch headers including typed detail rows, shell `-lc`/argv reduction; no prompt/text/output/metadata fallbacks or unknown-tool raw strings); TurnID/dedupe/running-to-terminal pairing, unique tool-call rollup counts and worktree command outcome lineage; structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations and structured metadata timestamps; and fractional `RFC3339Nano` bounds.
- Continue reads local chat sessions under
  `${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions/<session-id>.json` with
  bounded `.json.zst`/`.json.zstd` compressed variants and the
  `sessions.json` metadata index. `CONTINUE_GLOBAL_DIR` is used verbatim when
  non-blank (whitespace falls back to `~/.continue`). The index's
  `dateCreated` epoch-milliseconds string supplies the start bound; the
  session file mtime supplies the end bound and the fallback timestamp for
  every turn/action because Continue persists no per-message timestamps or
  tool durations (no durations are invented). History items parse
  user/assistant/thinking/system/tool roles with string or text/`imageUrl`
  content parts, assistant `toolCalls`/`toolCallStates`
  (`toolCallId`, `toolCall.function.name/arguments`, `parsedArgs`, `status`,
  `output`), and legacy standalone `tool` result messages. Compaction items
  carrying `conversationSummary` and Continue's synthetic post-compaction
  user turn `"continue"` are excluded. Prompt-secret scanning is limited to
  visible human user text in lineage-free root sessions: images,
  `contextItems`, `editorState` duplicates, `promptLogs`, system/thinking
  roles, compaction summaries, synthetic continuation turns, assistant
  text/reasoning, tool arguments' file contents/edit hunks, tool results and
  outputs, and raw JSON payloads are never prompt-scanned or emitted as
  prompt text. Tool calls become classified actions with call IDs for
  Continue's built-in `Bash`/`Read`/`Write`/`Edit`/`MultiEdit`/`Fetch`/
  `Search`/`List`/`AskQuestion`/`Skills`/`Diff`/`Checklist`/
  `CheckBackgroundJob`/`Exit`/`ReportFailure`/`UploadArtifact`/`Subagent`/
  `Status` tools plus MCP identities (only scalar command/path/url/pattern/
  question/description/job/status inputs are extracted; Write content, Edit
  hunks, MultiEdit edits, and Subagent prompts are never emitted).
  Completed `toolCallStates` (`done`/`errored`/`canceled`) pair call/result
  actions, `generated`/`generating`/`calling` states emit call-only actions,
  and standalone `tool` messages pair results by call ID and are
  deduplicated against `toolCallStates`. Bash output supplies exit-code
  fallback from `Command failed with exit code N` and
  `Error (exit code N):` forms; foreground successes emit exit 0,
  errored/canceled results emit exit 1, and background/timeout
  acknowledgements invent no exit code. Assistant `message.usage` turns are
  preferred when present with per-message tool-call counts; cumulative
  session `usage` is only an aggregate `session_rollup` fallback (never
  double-counted), and sessions without usage emit a zero-token
  `session_rollup` with model/tool-call metadata. Continue's normalized
  `promptTokens` and openai-adapters Anthropic/Vercel-shaped
  `prompt_tokens_details.cache_read_tokens`/`cache_write_tokens` report cache
  classes separately from fresh prompt input and are not subtracted; standard
  OpenAI-shaped `prompt_tokens_details.cached_tokens` without
  `cache_read_tokens` is a subset of `prompt_tokens` and is subtracted to
  derive fresh input. Model metadata comes from per-message usage `model` or
  session `chatModelTitle` with provider inference. Continue does not persist
  session parent/subagent lineage or subagent conversations: `Subagent` tool
  calls emit agent actions only. Symlinked/non-regular roots, index, and
  session artifacts are refused; malformed JSON/index/history items and
  compressed/read failures emit content-free diagnostics. Upstream Continue
  contains a Claude-Code-compatible command-hook subsystem in
  `extensions/cli/src/hooks/`, but its `firePreToolUse`/`fireUserPromptSubmit`
  functions have no callers in Continue's tool or prompt execution paths and
  are not fired by the current host, so live capture and pre-action
  enforcement are not claimed.
- Goose reads the SQLite `sessions.db` store through bounded WAL-safe
  snapshots (dynamic `sessions`/`messages`/`usage_ledger` columns across schema
  versions) plus legacy per-session JSONL (`.jsonl`/`.jsonl.zst`/`.jsonl.zstd`;
  database sessions win over duplicate legacy ids) under an absolute
  `GOOSE_PATH_ROOT` (`<root>/data/sessions`), Unix
  `${XDG_DATA_HOME:-~/.local/share}/goose/sessions`, and Windows
  `%APPDATA%/Block/goose/data/sessions`, with bounded discovery, symlink/
  non-regular refusal, and content-free diagnostics. Parses session metadata
  (`provider_name`, `model_config_json`, `parent_session_id`,
  `session_type` `sub_agent`, `created_at`/`updated_at`, accumulated token
  columns), content blocks (`text`, `toolRequest`/`toolCall` compatibility,
  `toolResponse`/`toolResult`, `thinking`/`redactedThinking`, `image`/
  `document`, `systemNotification`/`error`, ignored
  `toolConfirmationRequest`/`actionRequired`), and legacy message shapes.
  Prompt-secret scanning is limited to visible human user text in root
  sessions: user text blocks with `userVisible`/`agentVisible` not false,
  without `turnContext`/`compactionSummary` flags and with user audience
  allowed; child/subagent prompts, hidden/agent-only text, compaction
  summaries, turn-context events, assistant text, thinking/reasoning, images/
  documents, `actionRequired`/`toolConfirmationRequest` payloads, tool
  arguments/outputs, and raw JSON/SQLite payloads are never prompt-scanned or
  emitted. Tool calls preserve native ids and raw tool names with safe scalar
  inputs only (`developer__shell` command, write/edit/tree/read paths,
  `read_image` path/url, web fetch/search URL/query, `apply_patch` header path,
  MCP safe scalars; never file contents, before/after edits, patch bodies,
  prompts, or outputs); `toolResponse`/`toolResult` blocks pair by id with
  structured `structuredContent` exit code/`timed_out`/duration, result
  wrapper error/`isError`, in-memory `Command exited with code`/`Exit code`
  text fallback, declined/denied exit 1, shell foreground success 0, errors
  exit 1, cancelled/background/timeout acknowledgements without invented exit
  codes, explicit duration over message-timestamp deltas, duplicate response
  dedupe, and child-action `SubAgentId`. Usage prefers `usage_ledger`
  per-provider-call rows (per-row model, fresh input =
  `input_tokens - cache_read_tokens - cache_write_tokens` clamped, cache
  read/write preserved, output preserved), falling back to assistant
  `metadata_json.usage` with `inference` provider/resolved model and
  per-message tool-call counts, then session aggregate columns as a
  `session_rollup`; sessions with messages but no usage emit a zero-token
  `session_rollup` with tool-call count. Child/subagent sessions carry
  `ParentSessionId`/`SubAgentId` lineage and their prompts are never scanned.
  Malformed rows/content/metadata/usage/tool calls, SQLite/read failures,
  symlink refusals, and parse limits emit content-free diagnostics. Goose
  retains its live PreToolUse hook plugin; host `UserPromptSubmit` is
  observation-only so prompt-secret blocking is unavailable; Windows desktop
  paths remain unverified.
- Zed reads agent-panel threads from the `threads` SQLite store
  (`threads.db` path bundle per OS) through bounded WAL-safe snapshots with
  dynamic column discovery (`id`, `updated_at`, created_at, parent_id and
  data_type/data when present; summary/folder_paths are not emitted).
  `data_type='zstd'` blobs are decompressed with explicit compressed and
  decompressed bounds; plain JSON rows are also supported. Current
  DbThread 0.3.0 and SharedThread 1.0.0 documents parse `messages` as
  `User`, `Agent`, `Resume`, or `Compaction` variants: user content
  `Text`/`Mention`/`Image` parts, agent `Text`/`Thinking`/`RedactedThinking`
  and `ToolUse` items with `tool_results` maps. Legacy 0.2.0/0.1.0 and
  pre-version thread JSON parse `segments`/`text`, `tool_uses`, and
  `tool_results` best-effort; unknown future versions are refused with a
  diagnostic. Prompt-secret scanning is limited to genuine human user text in
  root sessions (no `parent_id`/`subagent_context` parent or depth): current
  `UserMessageContent::Text` parts and legacy non-hidden user text/segments
  only. Mentions (attached files, symbols, selections, rules, threads, diffs,
  merged conflicts, fetched URLs, diagnostics, skills), images, compaction
  summaries/provider-native compaction, `Resume` markers, system/thinking/
  assistant text, tool argument contents (Write content, Edit hunks,
  `spawn_agent`/`create_thread` prompts), tool results/outputs, `draft_prompt`,
  `detailed_summary`, `initial_project_snapshot`, `sandbox_grants`, and raw
  JSON/DB payloads are never prompt-scanned or emitted as prompt text.
  Tool uses become classified actions with native call IDs (`terminal`/
  `sandboxed_terminal` -> bash, `edit_file`/`write_file`/`read_file`,
  `grep`/`find_path`/`list_directory`, `search_web`/`fetch` -> egress fetch,
  `spawn_agent` -> agent, `create_thread`/`ask_user`/`skill`/`diagnostics`/
  `apply_code_action`/`rename_symbol`/path operations and `mcp:` identities);
  extraction keeps only scalar command/path/regex/glob/url/query/label/title/
  question inputs, never file contents or model prompts. Tool results pair by
  `tool_use_id` (deduplicated); terminal output supplies
  `failed with exit code N` and structured `exit_code` fallbacks, foreground
  terminal success emits exit 0, errored results emit exit 1, and
  timeout/user-stopped/unexpected-termination acknowledgements invent no exit
  code. Thread documents carry no per-message timestamps or tool durations, so
  turns/actions use row `updated_at` fallback and no durations are invented.
  Request token usage (current user-id map or legacy array) emits turns with
  fresh input plus cache read/creation counters (Zed's `input_tokens`
  excludes cache), per-request tool-call counts, and a cumulative
  `session_rollup` remainder that tops up to the exact cumulative total
  without double-counting; sessions without usage emit a zero-token
  `session_rollup` with model/tool-call metadata. Model provider/model comes
  from the thread metadata with provider inference fallback (`zed` default).
  Subagent child threads carry `SubAgentId` and `ParentSessionId` from row
  `parent_id` or `subagent_context.parent_thread_id` and their prompts are
  never scanned. Malformed JSON/messages/usage/timestamps, unsupported
  versions, corrupt/oversized blobs, and query/row errors emit content-free
  diagnostics. Zed's built-in agent exposes no PreToolUse/UserPromptSubmit
  hook API (feature discussions remain open), and external agents over ACP are
  owned by their own hook adapters; no local hook adapter is claimed.
- Trae CLI (traex / traecli 2.0) reads Codex-family rollout JSONL under
  `${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions/YYYY/MM/DD` plus
  `archived_sessions/` (`TRAECLI_HOME` overrides the `cli` directory;
  `TRAE_HOME` relocates the Trae home). Session metadata carries id,
  model_provider, git branch, subagent `source.subagent.thread_spawn`
  parent links (`SubAgentId`), and `forked_from_id` fork lineage; filenames
  fall back to the stable thread UUID before any resumed segment suffix
  (`_<turn-id>`). Prompt-secret scanning is limited to genuine human prompt
  evidence: `event_msg` `user_message`, `event_msg` `item_completed`
  `UserMessage`, `history_mutation` `display_completions` `UserMessage`, and
  raw `history_mutation` user messages carrying runtime `user.text` turn
  provenance. `response_item` role=`user` runtime injections, raw
  `history_mutation` user messages without provenance, system/developer/
  assistant content, `agent_message` narration, `task_complete` text, and
  tool output are never prompt-scanned or emitted. Legacy no-turn-id and
  `item_completed` prompt mirrors are deduplicated (same text + turn id, or
  same text within five seconds when one side lacks an id), while identical
  wording in a later turn stays separate. Append-only `history_mutation`
  `function_call`/`custom_tool_call` items and `response_item` function/custom
  calls become classified actions with call IDs (`exec`/`exec_command`/`shell`
  map to bash, and shell `-lc` argv arrays keep the script); `replace`
  operations are skipped, calls/results seen in both sources are emitted once
  by `call_id`, outputs flatten text blocks, and exit codes come from trailing
  `Command exited with code N` / `Process exited with code N` / `Exit code: N`
  text plus `event_msg item_completed` `CommandExecution`/`FileChange`/
  `McpToolCall` `exit_code` or status fallback; call-to-result durations are
  derived when timestamps differ. Turns come from `event_msg token_count` and
  Trae `token_usage_record` events with `response_id` dedupe and cached input
  split out of input; sessions without usage emit a zero-token
  `session_rollup` with model/tool-call metadata. Live copies win over
  archived duplicates, symlinked rollouts are refused, malformed JSONL emits
  content-free diagnostics, and the Trae CLI 1.x CoCo store and Trae IDE
  SQLCipher database are not decoded.
  Forensic-depth hardening adds bounded depth-limited walking with `unsafe-trae-artifact` symlink/non-regular refusal for roots/dirs/session files, transcript size and event/session/action/turn limits with content-free diagnostics; adds subagent and hidden/visibility/synthetic/auto/rejected/hook/sender/reminder/XML/runtime-injected prompt gating; removes raw JSON/content/old-new/patch/prompt/message input fallbacks for safe scalar-only extraction (shell `-lc`/argv reduction, paths, patterns/queries/URLs, descriptions, AskUser, spawn-agent `agent_type`, patch headers, nested MCP scalars); adds TurnID/subagent lineage, two-pass call/result pairing with duplicate/orphan suppression; structured/text outcome exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional bounds/mtime fallback.
- CodeWhale reads one pretty JSON document per session under
  `${CODEWHALE_HOME:-~/.codewhale}/sessions/<id>.json`, with a read-only
  legacy fallback at `~/.deepseek/sessions/<id>.json` only while
  `CODEWHALE_HOME` is unset (an explicit home is an isolation boundary).
  Parses `{schema_version, metadata, messages}`: metadata id,
  workspace/created_at/updated_at bounds, model_provider/model,
  parent_session_id fork lineage, and Anthropic-style content blocks.
  Prompt-secret scanning is limited to human user text blocks; harness-injected
  `<turn_meta>`, `<codewhale:runtime_event>`, and `<system-reminder>` user
  blocks, system/developer/latest_reminder roles, assistant text, thinking, and
  tool results are never scanned or emitted. `tool_use` blocks become
  classified call actions with call IDs; `tool_result` blocks pair by
  `tool_use_id` and extract shell exit codes from the trailing
  `Command exited with code N` line. `messages` carries no per-message
  timestamps; when the newer `journal` active branch aligns one-to-one with
  `messages`, entry `created_at` stamps are used, otherwise messages fall back
  to session start plus one millisecond per record. Turns emit a zero-token
  `session_rollup` with model and tool-call metadata because only an aggregate
  `total_tokens` counter is persisted. Symlinked transcripts are refused and
  bookkeeping JSON (`offline_queue.json`, `session_boot_owners.json`, hidden
  files) and subdirectories are skipped; malformed JSON/metadata/messages
  produce content-free diagnostics.
  Forensic-depth hardening refuses configured/default symlinked non-regular roots and session artifacts (`unsafe-codewhale-artifact`) with transcript/limit diagnostics, tightens prompt gating (hidden/visibility/synthetic/agent/hook/sender/compaction flags, embedded reminder/XML stripping, raw JSON/subagent-session exclusion), replaces raw JSON inputs with safe scalar-only extraction (shell `-lc` reduction, safe patch header paths, paths/queries/descriptions/questions/MCP scalars; never contents/old-new/prompts/outputs), adds provenance/TurnID/SourceRef, deduped call/result pairing with subagent lineage, structured/text outcome exits/durations/denials with `Decision: deny` and no invented exits, and fractional timestamp bounds.
- Qoder CLI reads Claude-Code-shaped per-project session JSONL under
  `${QODER_CONFIG_DIR:-~/.qoder}/projects/<encoded-project>/<session-uuid>.jsonl`:
  user/assistant records with `message.content` text and `tool_use`/
  `tool_result` blocks, streaming assistant chunks deduplicated by `requestId`
  (fullest tool-call chunk wins), per-turn `usage` tokens
  (input/output/cache read/cache write; Anthropic/Bedrock provider inference),
  git branch/bounds, tool_use actions with call IDs, paired tool_result
  actions by `tool_use_id` with derived durations and text-derived
  `Exit Code:` values, and content-free malformed JSONL/header diagnostics;
  symlinks are skipped. Prompt-secret scanning is limited to visible human
  user text blocks (`isSidechain`/subagent turns, meta/compaction/summary/
  teammate records, injected reminder/command prefixes, reasoning, assistant
  text, and tool output excluded). The Qoder IDE `state.vscdb` store is not
  decoded.
  Forensic-depth hardening adds bounded recursive discovery (file/depth/size/session/message/turn/action/call limits), `unsafe-qoder-artifact` symlink/non-regular refusal and content-free diagnostics; hardens prompt gating on record/message/block flags, reminders, raw JSON, sidechain/meta/compaction/teammate/hook/sender/automation/inter-agent records; removes raw JSON input fallbacks for safe scalar-only extraction (shell `-lc`/argv reduction, paths/patterns/URLs/descriptions/AskUser/patch headers/nested MCP scalars; no contents/old-new/prompts/outputs); adds provenance/TurnID, deduped native/synthesized call-result handling with first-result-wins duplicate suppression, orphan skipping and parent/subagent lineage; structured/text exits/durations/denials with `Decision: deny`, foreground bash 0, errors/denials 1, no invented exits; fixes no-usage assistant turn IDs/zero counters for schema v2; and preserves fractional timestamp bounds/mtime fallback.
- CodeBuddy Code reads OpenAI Responses-style JSONL transcripts under
  `${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/<mangled-cwd>/<session-id>.jsonl`
  plus subagent files at
  `<mangled-cwd>/<session-id>/subagents/agent-*.jsonl` (parent lineage and
  `SubAgentId` from the directory layout). Parses `message` user/assistant
  records (`input_text`/`output_text` content), `function_call`
  (`callId`/`name`/`arguments`) into classified actions with call IDs,
  `function_call_result` paired by `callId` with structured or `Exit Code:`
  text-derived shell exit codes and optional `durationMs`, and a zero-token
  `session_rollup` turn with model/tool-call metadata. Prompt-secret scanning
  is limited to real human user message text: `providerData.skipRun`/compact
  agent, `isMeta`/`isCompactInternal`/`isCompacted`/`isSummary`/`compactType`/
  `teammateMessage`/`isSidechain` records, command/reminder/teammate/task
  notification prefixes, reasoning, summary, assistant text, and tool output
  are excluded. Malformed JSONL yields content-free diagnostics; symlinks are
  skipped; the legacy JSONL store is parsed (IDE 4.x separate history store is
  not decoded).
  Forensic-depth hardening adds 32 MiB transcript caps, bounded discovery/action/message limits and `unsafe-codebuddy-artifact` symlink/non-regular refusal with content-free diagnostics; stricter root/visible-human prompt gating with hidden/visibility/synthetic/sender/compaction flags and embedded reminder/XML/raw-JSON exclusion; safe scalar-only inputs (shell `-lc` reduction, paths, patterns/URLs, descriptions, AskUser, patch headers, nested MCP scalars; never contents/old-new/prompts/outputs); deduped call/result IDs with pending/orphan handling and SubAgentID lineage; artifact provenance/TurnID/SourceRef; structured/text exits/durations/denials, foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional timestamps/mtime bounds.
- Mistral Vibe reads session directories under `~/.vibe/logs/session`
  (`VIBE_HOME`, `VIBE_SESSION_LOGGING__SAVE_DIR`, or an absolute
  `session_logging.save_dir` in `config.toml` override) containing `meta.json`
  and `messages.jsonl`: session id, parent/`child_sessions` subagent lineage,
  git branch, start/end bounds, system/user/assistant/tool LLMMessage rows
  (content strings or text-part lists), assistant `tool_calls` JSON into
  classified call/result actions with call IDs, `tool_result.duration` seconds
  converted to milliseconds and structured `exit_code`/`returncode`, MCP tool
  name normalization, and a `session_rollup` usage turn from `meta.json`
  `token_usage` (`cached_input_tokens` split out of `input_tokens`) or legacy
  `stats`. Prompt-secret scanning is limited to visible human user prompts;
  injected/reminder messages, `manual_shell` context, system prompts, subagent
  prompts, reasoning, assistant text, and tool output are excluded. Transcript
  rows carry no per-message timestamps or token counters. The legacy JSONL
  store is parsed; the newer append-only unified layout is not decoded.
  Malformed JSON/JSONL/metadata produces content-free diagnostics; symlinks are
  skipped.
  Forensic-depth hardening refuses symlinked/non-regular roots (including config save_dir), dirs, meta and messages with `unsafe-vibe-artifact`, size/session/message/action limits and content-free diagnostics; hardens prompt gating for hidden/visibility/synthetic/auto/injected/subagent/agent/hook/sender/automation/compaction/manual-shell flags with embedded reminder/XML/raw-JSON exclusion; removes raw JSON input fallback for safe scalar-only extraction (shell `-lc` reduction, paths, pattern/query/URL/description/question/patch-header/nested-MCP keys; rejects content/old-new/prompts/summaries/outputs); adds provenance/TurnID, deduped call/result handling with orphan suppression, child SubAgentID/ParentSessionID linkage; structured outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit/delta durations; and fractional timestamp bounds.
- ZCode reads its session SQLite store (`~/.zcode/cli/db/db.sqlite`;
  `ZCODE_SESSION_DB_PATH`/`ZCODE_SESSION_DB` override, or an absolute
  `storage.sessionDbPath` in `~/.zcode/cli/config.json`) through
  `sensor/sqlitesafe` bounded WAL-safe
  snapshots with dynamic `session`/`message`/`part`/`tool_usage`/
  `turn_usage`/`model_usage` columns. Parses session lineage/child task
  types, message roles and synthetic/visibility/semantics flags, visible
  human user text prompts for prompt-secret scanning (synthetic, hidden,
  reminder, subagent, reasoning, assistant text, and tool output excluded),
  assistant tool parts into classified call/result actions with call IDs,
  state/usage durations, exit codes, and allow/deny/ask approval decisions,
  and usage turns from `model_usage` (fallback `turn_usage` or assistant
  message tokens) mapping input/output/cache write/cache read counters.
  Malformed rows/JSON/usage data produce content-free diagnostics; soft-deleted
  sessions (`time_deleted`) are skipped.
  Forensic-depth hardening adds `unsafe-zcode-artifact` symlink/non-regular refusal for DB/sidecars/config/configured DB, config/session/message/part/tool-usage/usage/action/turn limits with content-free diagnostics and bounded WAL-safe snapshots; hardens root human-visible prompt gating (hidden/visibility/synthetic/auto/ignored/hook/sender/agent-runtime/subagent flags, embedded reminder/XML/raw-JSON exclusion); adds artifact provenance/SourceRef, message TurnID propagation, child SubAgentID actions, deduped call/result parts and unmatched-result skipping; removes raw JSON input fallback for safe scalar-only extraction (command/argv reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars); expands structured/text outcome exits/durations/status/denials/timeouts/background with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and preserves fractional timestamp bounds/mtime fallback.
- Hermes Agent reads Hermes homes (`~/.hermes`, `%LOCALAPPDATA%/hermes`,
  `HERMES_HOME`; `HERMES_DATA_DIR_SUFFIX` candidates and `profiles/*/`)
  through the `hermes.home` path bundle. `state.db` SQLite is read through
  `sensor/sqlitesafe` bounded WAL-safe snapshots with dynamic
  `sessions`/`messages`/`session_model_usage` columns: session lineage,
  branch, model/provider, and message rows ordered by timestamp/id; OpenAI
  chat-completion content (`\x00json:` text-part prefix decoded, images
  stripped); assistant `tool_calls` JSON (call ID/id pairing with `|` prefix)
  into classified actions; tool result rows paired by call ID with derived
  durations plus terminal JSON `exit_code` and allow/deny/ask decisions from
  approval/status fields; and `session_model_usage` per-model token aggregates
  as usage turns (Hermes stores canonical uncached input, cache read/write,
  and output which already includes reasoning). Legacy
  `sessions/*.json` snapshots and `sessions/<id>.jsonl` diverts are parsed as
  fallbacks when `state.db` did not yield that session ID; state snapshots
  and backups are not read. Prompt-secret scanning is limited to human user
  rows in scan-eligible sessions (`cron`/`subagent` sources, model-switch and
  other `display_kind` markers, synthetic/cron/system reminders, system
  prompts, reasoning, assistant text, and tool output are excluded). Missing
  timestamps fall back to session bounds or file mtime; malformed
  JSON/JSONL/tool-call/SQLite data produces content-free diagnostics.
  Forensic-depth hardening adds symlink/non-regular home/profile/sessions/state-DB/legacy/divert refusal (`unsafe-hermes-artifact`), bounded row/session/file/message/usage limits, WAL-safe snapshots and content-free diagnostics; extends state-DB/legacy/divert prompt gating for visibility/hidden/synthetic/auto/sender/hook/source/display-kind/cron/subagent/raw-JSON and reminder wrappers; replaces raw inputs with safe scalar-only extraction (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; never contents/old-new/prompts/outputs); adds provenance/TurnID/SourceRef and `SubAgentID`; pending/deduped call-result pairing with orphan suppression; structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional timestamps with mtime fallback.
- Windsurf reads JSONL transcripts under `~/.windsurf/transcripts`
  (`~/.codeium/windsurf/transcripts` fallback) written by the
  `post_cascade_response_with_transcript` Cascade hook through the
  `windsurf.transcripts` path bundle with bounded transcript size/session/
  action limits and symlinked/non-regular root/transcript refusal
  (`unsafe-windsurf-artifact`). Each typed JSONL step is parsed, including
  payload keys that differ from the type (`grep_search_v2` carries a
  `grep_search` payload; `run_command` may carry a `command_execution`
  payload) and observed Cascade step types: `user_input`,
  `planner_response` (`tool_calls`/`toolCalls` arrays, including
  `argumentsJson`/`arguments` JSON strings and function-style entries),
  `code_action` path writes, `run_command`/`command_action`/
  `terminal_command`, `view_file`/`view_file_outline`/`view_content_chunk`,
  `list_directory`/`list_resources`, `grep_search`/`grep_search_v2`/`find`,
  `read_url_content`/`search_web`, `mcp_tool`/`mcp_tool_use` (composing
  `mcp__server__tool` names from `mcp_server_name`/`server_name` and nested
  `tool_call`/`mcp_tool_name` fields), `command_status`, `write_to_file`/
  `file_change`/edit/delete and `ask_question` steps, plus generic
  command/file/search/web/MCP/tool call variants. Prompt-secret scanning is
  limited to genuine visible human `user_input` prompts in root sessions:
  `rules_applied`, visibility tags, `hiddenFromUserViews`/`hidden`/
  `isUserVisible:false`, synthetic/auto flags, inter-agent `sender`
  messages, hook records, non-human `userMessageSource` automation/wiki/
  readiness and `source` automation/system values, tool results, injected
  `<system-reminder>`/XML blocks (stripped anywhere in prompt text), planner
  responses, code/file contents, command output, search results/summaries,
  and other step payloads are never scanned or emitted. Planner tool calls
  and step actions become classified actions with native or synthesized
  deduped call IDs, artifact provenance, step `TurnID`, and safe scalar
  inputs only (commands/argv with shell `-lc` reduction, file/directory/
  search/resource paths and URIs, grep/glob patterns, list/query strings,
  WebSearch/FetchUrl queries/URLs without prompts, task descriptions/agent
  types, AskUser questions, `ApplyPatch`/patch header path, safe MCP scalars
  including nested `arguments`/`mcp_tool_arguments`/`tool_call` bodies; never
  file contents, `code_content`/`new_content`/`original_content`, edit
  `old_string`/`new_string`, prompts, summaries, request bodies, or
  outputs). Step and paired `tool_result`/`command_status` actions carry
  structured outcomes from `exit_code`/`exitCode`/`exit_status`/
  `returncode`, `duration_ms`/`duration_seconds`/`latency_ms`, `status`/
  `outcome`/`state`, `user_rejected`/`denied` flags, and
  `acknowledgement_type`, plus bash exit-code text/JSON fallback; foreground
  bash completion is 0, errors/denials 1, cancelled/timeout/background
  acknowledgements and in-progress steps do not invent exits, denials emit
  `Decision: deny`, explicit durations win over call-to-result timestamp
  deltas, `run_command` `command_id` values pair with `command_status`
  results, and orphan/duplicate results are skipped with output/metadata
  bodies never emitted. Fractional-second timestamps bound sessions and
  actions with file-mtime fallback; the transcript carries no verified token
  counters, so each session emits a rollup turn with model/provider metadata
  and tool-call count. Malformed JSONL, untyped files, malformed tool
  calls/results, and parse limits produce content-free diagnostics.
  Encrypted `~/.codeium/windsurf/cascade/*.pb` trajectories and `state.vscdb`
  are intentionally not decoded.
- Muse Code reads `~/.local/share/muse/sessions` (or `XDG_DATA_HOME` /
  `MUSE_SESSIONS_DIR`) five-level date tree
  `YYYY/MM/DD/<session-id>/session.jsonl` plus nested
  `subagent/<child-id>/session.jsonl` logs through the `muse.sessions` path
  bundle, ignoring retained permission frames, retained markers, approval
  review/tool-output/derived stores, and non-envelope files. Envelopes parse
  microsecond `recorded_at` bounds, `runtime.session.metadata` and
  `run.model.configured` model/provider state,
  `session.workspace_branch.observed` branch metadata, top-level run
  `started` prompts and `user_steer` inbox prompts for prompt-secret scanning
  (`synthetic`/scheduled inbox items and subagent prompts excluded),
  `model_completed` and approval `automated_review_completed` token usage
  (validating cache aliases/subset bounds and splitting cached read/write
  subsets out of Muse's full prompt input while keeping reasoning inside
  output), assistant tool calls (JSON-string or object args) into classified
  actions with call IDs, tool result batches and legacy single results with
  exit codes, `tool_batch.effect.*` start times for derived durations, and
  nested subagent parent/`SubAgentId` lineage from the directory tree. System
  prompts, reasoning, assistant text, and tool output are never scanned or
  emitted; malformed JSONL, tool calls/results, usage tokens, and missing
  envelope headers produce content-free diagnostics.
  Forensic-depth hardening adds `unsafe-musecode-artifact` symlink/non-regular refusal across root/year/month/day/session/subagent/log paths, unreadable/log-size/line/session/action/turn/subagent-depth limits and content-free diagnostics; hardens visible-root prompt gating (visibility/hidden/synthetic/auto/sender/hook/source flags, raw-JSON and reminder-wrapper stripping, subagent exclusion); safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries/URLs, descriptions, AskUser, patch headers, nested MCP scalars; no raw JSON/content fallbacks); pending/deduped/orphan call-result pairing with provenance/TurnID/SourceRef/SubAgentID; structured/text outcome exits/durations/denials with foreground bash 0, denied/error 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and microsecond fractional timestamp bounds.
- Grok Build reads `~/.grok` (or `GROK_HOME`) native session trees and
  unified agent-host stores. Native sessions under
  `sessions/<encoded-cwd>/<session-id>/` parse `summary.json` field-by-field
  (`info`, timestamps, model, git branch/remotes, parent lineage), the compact
  `chat_history.jsonl` transcript projection (rather than the much larger
  `updates.jsonl` ACP journal), `usage.json` per-turn token counters
  (`inputTokens`/`outputTokens`/`cachedReadTokens`/`cacheCreationTokens`,
  splitting cached reads and writes out of Grok's full prompt-token figure,
  reasoning tokens kept inside output), and parent-owned
  `subagents/<child-id>/meta.json` links as child sessions with
  parent/`SubAgentId` lineage. Transcript records cover system/reasoning
  metadata (never scanned or emitted), genuine user prompts (numeric
  `prompt_index` with no synthetic reason, or legacy `<user_query>` wrappers;
  `synthetic_reason` injections and subagent prompts are excluded),
  assistant `tool_calls` (JSON-string or object arguments) with classified
  actions and call IDs, correlated `tool_result` records as result actions,
  and server-side `backend_tool_call` records; transcript timestamps share
  the session bounds because the format carries no per-record time. Unified
  Grok Build 2.x sessions under `agent-host/sessions/<uuid>/` read
  `meta.json` and `session.sqlite` through `sensor/sqlitesafe` bounded
  WAL-safe snapshots (`ItemTable` manifest/listing/turnModel and
  `cursorDiskKV` JSON message blobs ordered by a bounded minimal protobuf
  root), skipping system/developer and injected
  `providerOptions.cursor.userInfoRenderedWorkspaceFolders` messages,
  mapping user/assistant text and tool-call/tool-result blocks to actions,
  and taking precedence over duplicate native session IDs. Malformed JSONL,
  summary/usage/subagent metadata, protobuf roots, message blobs, and
  oversize limits produce content-free diagnostics.
  Forensic-depth hardening adds symlink/non-regular refusal (`unsafe-grok-artifact`) and size/record/action/usage/session limits across native JSONL and unified SQLite stores with content-free diagnostics; hardens prompt gating for hidden/visibility/synthetic/auto/hook/sender/subagent/raw-JSON and reminder/XML wrappers; safe scalar-only inputs (shell `-lc` reduction, paths/search patterns/descriptions/tasks/AskUser/patch headers/nested MCP scalars; never contents/old-new/prompts/outputs); pending/duplicate/orphan result handling with backend/generated call IDs, artifact provenance/TurnID/SourceRef and `SubAgentID` lineage; structured/text exits/durations/denials with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits, explicit-over-delta durations; and fractional `RFC3339Nano` bounds/mtime fallback.
- Auggie (Augment Code CLI) reads current 1.x Pi-format session tree JSONL
  files under `~/.augment/sessions-v2` (or `AUGGIE_CODING_AGENT_DIR` /
  `AUGMENT_HOME`) by reusing the Pi session parser with the `auggie` slug
  (headers, `parentSession`, model changes, user/assistant/toolResult/
  bashExecution messages, usage turns, tool-call actions, user-text prompt
  scanning), and legacy 0.x conversation JSON files under
  `~/.augment/sessions/<id>.json`: session metadata/lineage, `chatHistory`
  exchanges, `response_nodes` `tool_use`/`token_usage` and `request_nodes`
  `tool_result_node` pairing, old tool-name classification
  (`launch-process`/`view`/`str-replace-editor`/`save-file`/
  `codebase-retrieval`), per-exchange usage turns with cache tokens, derived
  result durations, and content-free malformed JSON/JSONL diagnostics.
  Prompt-secret scanning covers 1.x user text and legacy `request_message`
  only; assistant/thinking text, tool results, and shell output are excluded.
  Forensic-depth hardening adds adapter-level bounded walking/size/session guards and `unsafe-auggie-artifact` symlink/non-regular refusal across both session roots (supporting `.jsonl.zst`/`.jsonl.zstd`), hardens the legacy JSON parser with root/visible-human prompt gating (hidden/visibility/synthetic/hook flags, reminder/XML stripping, raw JSON/non-text exclusion), safe scalar-only inputs (shell `-lc` reduction, paths, patterns/queries, descriptions, patch header paths, MCP scalars; never contents/old-new/prompts/outputs), deduped call/result IDs with pending/orphan-duplicate handling, artifact provenance/TurnID/SourceRef, structured/text exit/duration/denial outcomes with `Decision: deny`, optional `SubAgentId` lineage, and fractional timestamps with mtime fallback.
- Factory Droid reads `~/.factory/sessions` (or `FACTORY_HOME` /
  `FACTORY_HOME_OVERRIDE`) per-project `<projectKey>/<sessionId>.jsonl`
  transcripts, legacy flat `sessions/<id>.jsonl` / `sessions/btw/` files, and
  sibling `<sessionId>.settings.json` usage sidecars with bounded recursive
  discovery and symlink/non-regular root/transcript/settings refusal.
  Transcripts parse `session_start` headers with future-version refusal
  (`parent` fork and `callingSessionId` subagent lineage/identification),
  `message` records with `text`/`thinking`/`tool_use`/`tool_result` blocks,
  bookkeeping records (`compaction_state`/`todo_state`/`agent_turn_outcome`),
  and Droid tool classification (`Execute`/`Script`, `Create`, `Read`, `Edit`,
  `MultiEdit`, `ApplyPatch`, `LS`, `Glob`, `Grep`, `WebSearch`, `FetchUrl`,
  `Task`, `AskUser`, `Skill`, `mcp__*`, etc.). Prompt-secret scanning is
  limited to genuine human user prompts in root sessions: any visibility tag
  (`user_only`/`llm_only`/`both`), `hiddenFromUserViews`/`isUserVisible:false`,
  hook records, inter-agent `sender` messages, non-human
  `userMessageSource` automation/wiki/readiness sources, tool results,
  subagent task prompts, leading injected `<system-reminder>`/XML reminder
  blocks (stripped before scanning remaining human text), assistant reasoning/
  text, tool arguments/results, metadata, and shell/tool output are never
  scanned or emitted. `tool_use` blocks become classified actions with native
  or synthesized deduped call IDs, artifact provenance, message `TurnID`,
  child-action `SubAgentId`, and safe scalar inputs only (Execute/Script
  commands with shell `-lc` reduction, file paths, grep patterns/globs, LS and
  sourcegraph queries, WebSearch/FetchUrl URLs/queries, Task descriptions/
  agent types without prompts, Skill names, AskUser questionnaires,
  `ApplyPatch` header path, safe MCP scalars including nested arguments; never
  file contents, Create content, Edit `old_str`/`new_str`, prompts, metadata
  bodies, or outputs). `tool_result` blocks pair by `tool_use_id` using
  structured `exitCode`/`exit_code`/duration/timing/status/`toolUseResult`
  metadata, bash exit-code text fallback, foreground success 0, errors/
  denials 1, cancelled/timeout/background acknowledgements without invented
  exits, explicit durations over call-to-result timestamp deltas, and
  `Decision: deny` on denials; output/metadata bodies are never emitted and
  orphan/duplicate results are skipped. Settings sidecars supply cumulative
  `tokenUsage` rollups (input/output/cache read/cache write) with
  inclusive/child-inclusive maps guarded against double counting plus
  model/provider inference over transcript models. Malformed JSONL/headers/
  entries/tool calls/results/settings, unsupported versions, symlink refusals,
  and parse limits emit content-free diagnostics.
- OpenClaw discovers state under `~/.openclaw` (or `OPENCLAW_STATE_DIR` /
  `OPENCLAW_HOME`, with legacy `~/.clawdbot`), reading per-agent
  `agents/<agentId>/agent/openclaw-agent.sqlite` (`session_windows` metadata
  and `transcript_events`, including bounded zstd payloads) plus legacy and
  archived JSONL transcripts under `agents/<agentId>/sessions/` (active
  `.jsonl` and `.deleted`/`.reset`/`.bak` archives, optionally `.zst`) and the
  older flat `sessions/` layout. Session headers, `parentSession` and
  `parent_session_key`/`spawned_by` lineage, `model_change`, usage turns,
  `toolCall`, correlated `toolResult` (duration/exit code/status from
  `details`), and `bashExecution` actions are emitted with content-free
  diagnostics. Prompt-secret scanning is limited to visible human user prompt
  text; synthetic/internal/inter-session messages, runtime context, custom
  messages, summaries, reasoning, tool results, and shell output are excluded.
  SQLite sessions are scanned before JSONL files and duplicate session ids are
  skipped.
  Forensic-depth hardening adds `unsafe-openclaw-artifact` symlink/non-regular refusal across state/agents/stores/DB/sidecars/sessions/transcripts, bounded event/transcript sizes and session/event/action/turn/file/agent limits with consolidated content-free diagnostics; root-session visible-human prompt gating excludes hidden/visibility/synthetic/auto/hook/sender/inter-session/non-human flags, internal context markers and embedded XML reminders; adds artifact provenance/TurnID/SourceRef, native/synthesized deduped IDs with pending/duplicate/orphan result handling and child SubAgentID lineage; safe scalar-only inputs (shell `-lc`/argv reduction, paths/queries/descriptions/MCP scalars; no raw input/JSON fallbacks); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations; and fractional SQL/file timestamp bounds.
- Crush discovers per-project `crush.db` stores from the global
  `projects.json` registry (`~/.local/share/crush/projects.json`,
  `$XDG_DATA_HOME/crush`, `$CRUSH_GLOBAL_DATA`, or
  `%LOCALAPPDATA%\crush` on Windows; object or direct-array registry forms),
  resolves each entry's `path` and `data_dir` (default `<project>/.crush`,
  relative data dirs joined to the project), dedupes shared data directories
  and duplicate session ids, and reads `sessions`/`messages` through bounded
  WAL-safe `sqlitesafe` snapshots with dynamic columns/value units for schema
  drift, bounded session/message/action limits with parse-limit diagnostics,
  and symlinked/non-regular registry, data-directory, and store refusal.
  Sessions combine session and message timestamps (min/max bounds, since
  filtering on final bounds), emit aggregate usage rollups with last-assistant
  model/provider inference, and map `parent_session_id` to
  `ParentSessionId`/`SubAgentId` lineage (child actions carry `SubAgentId` and
  child prompts are not scanned). Message parts are `text`, `reasoning`,
  `image_url`, `binary`, `tool_call`, `tool_result`, `finish`, `shell_command`,
  and `sub_agent_report`. Prompt-secret scanning is limited to visible user
  text parts from ordinary root-session user messages: hidden text, summaries,
  user messages carrying shell_command/sub_agent_report parts, system/tool/
  developer content, reasoning, images/binary payloads, finish text, child
  prompts, tool arguments/results, metadata, and shell output are never
  scanned or emitted. `tool_call` parts become classified actions with
  native/synthesized call IDs (duplicate IDs deduped), artifact provenance,
  message `TurnID`, and safe scalar inputs only (bash commands including
  shell `-lc` reduction, file paths, grep/glob patterns, ls/sourcegraph
  queries, fetch/download/agentic_fetch URLs without prompts, agent
  descriptions without prompts, question text, safe MCP scalars including
  `mcp_*` tools and nested arguments, `apply_patch` header path; never file
  contents, edit old/new strings or multiedits, prompts, metadata bodies, or
  outputs), paired with `tool_result` parts by `tool_call_id` using
  `outcome` denied/cancelled/interrupted, `is_error`, metadata
  exit_code/duration/start/end/background flags, bash exit-code text fallback,
  foreground success 0, errors/denials 1, cancelled/timeout/background
  acknowledgements without invented exits, explicit durations over
  call-to-result timestamp deltas, `Decision: deny` on denials, and never
  emitting output or metadata bodies; orphan and duplicate results are
  skipped. `shell_command` records emit paired bash call/result actions
  preserving explicit `exit_code` (missing stays unknown without invented
  exit) and never emitting output. Malformed rows/parts/tool calls/results,
  registry JSON, SQLite/query failures, and symlink refusals emit content-free
  diagnostics.
- Pi reads per-session JSONL transcripts from `~/.pi/agent/sessions/` (or
  `PI_CODING_AGENT_DIR` / `PI_CODING_AGENT_SESSION_DIR` overrides): active-branch
  entry trees, session headers, `model_change`, `message` user/assistant/
  toolResult/bashExecution records, usage/compaction turns, paired tool-call/
  result actions with safe inputs and outcomes/durations, parent session
  lineage, and prompt-secret scanning bounded to human user text (tool results,
  injected context, and assistant/thinking content are excluded). The shared
  parser is also reused by omp and Auggie 1.x.
- Kimi Code CLI reads state under `~/.kimi-code` (or `KIMI_CODE_HOME`):
  `sessions/<workspaceId>/<sessionId>/state.json` (or legacy
  `session-meta/state.json`) plus per-agent `agents/<agentId>/wire.jsonl`
  journals (and legacy root `wire.jsonl`/`subagents/` layout plus
  `imported_sessions/`). It parses `turn.prompt`/`turn.steer`,
  `context.append_message` (user prompts and assistant toolCalls, including
  v1.0 nested `function` toolCalls), and `context.append_loop_event`
  (`step.begin`, `content.part`, `tool.call`, `tool.result`, `step.end`)
  with `step.end` usage turns (falling back to `usage.record`) and
  provider/model/cache-token mapping, `forkedFrom`/`custom.parent_session_id`
  lineage, and subagent actions tagged with `SubAgentId`. Prompt-secret
  scanning is limited to human-origin prompts from the main agent; injected/
  system/context messages, subagent prompts, reasoning, tool results, and
  shell output are excluded. Malformed JSONL/state files produce content-free
  diagnostics.
  Forensic-depth hardening adds `unsafe-kimi-code-artifact` symlink/non-regular refusal across state/workspace/session/agent/subagent/wire artifacts, bounded state/wire sizes and workspace/agent/session/action/turn limits with content-free diagnostics; main-agent visible-human prompt gating excludes hidden/visibility/synthetic/auto/hook/sender/injected origins and embedded reminder/XML/raw JSON; deduped `kimi:call:<agent>:<n>`/native call IDs with `parentUuid` result pairing and orphan/duplicate suppression; artifact provenance/TurnID/SourceRef; safe scalar-only inputs (shell `-lc` reduction, paths/URIs, patterns/queries, descriptions, AskUser, patch headers, MCP scalars; never raw JSON/contents/prompts/outputs); structured/text outcomes with foreground bash 0, errors/denials 1, `Decision: deny`, no invented exits for cancelled/timeout/background/in-progress/acknowledgements, explicit-over-delta durations; and fractional timestamps/wire-mtime bounds.
- `.zst` compressed artifacts are supported where the source format is text:
  `.jsonl.zst` / `.json.zst` files are discovered by `WalkJSONL`, decompressed
  with explicit compressed and decompressed size bounds (32 MiB for JSONL,
  per-file JSON limits), and skipped with content-free parser diagnostics when
  corrupt or oversized. Task-store `ui_messages.json.zst` and compressed JSON
  session stores are handled by the adapters as well.
- The Cline/Roo/Kilo/Zoo family uses one shared task-store parser with
  distinct slugs and path bundles (`cline`, `roo`, `cline-standalone`,
  `kilo`). Each `tasks/<id>/` directory is discovered with bounded,
  symlink/non-regular-refusing reads of `api_conversation_history.json`
  (legacy `claude_messages.json`), `ui_messages.json`, and
  `history_item.json`, including `.zst`/`.zstd` compressed variants.
  API history parses Anthropic-style content blocks: user text blocks with
  complete `<environment_details>` blocks stripped and `<user_message>`
  wrappers unwrapped; assistant `tool_use` calls with object or JSON-string
  inputs; and user `tool_result` blocks paired by `tool_use_id`. Messages
  marked `isSummary` or `isTruncationMarker`, top-level `type:"reasoning"`
  messages, images, thinking/reasoning blocks, and assistant text are
  excluded from prompt scanning and emitted actions.
  Prompt-secret scanning is limited to genuine human user text in root tasks
  (no `parentTaskId` and no child `rootTaskId`): API user text blocks,
  `<user_message>` blocks inside a `tool_result` only when paired with an
  `ask_followup_question` or `execute_command` call, approval feedback JSON
  (`{"status":"approved"|"denied","feedback":...}`), root
  `history_item.task`, UI `say user_feedback` messages, and the UI's first
  `say text` task prompt only when no API history exists. Ask-followup
  questions, environment details, images, summaries/truncation markers,
  top-level reasoning/thinking/assistant text, tool results/outputs, and
  subagent prompts are never scanned or emitted as prompt text.
  Tool uses become classified actions with native call IDs for Roo/Cline
  tools (`execute_command` to bash, `read_file` to read, `write_to_file` to
  write, `apply_diff`/`edit`/`edit_file`/`search_replace`/
  `search_and_replace`/`apply_patch` to edit, `search_files`/
  `codebase_search` to search, `list_files` to glob/search, `new_task` to
  agent, MCP identities including native `mcp_*` names) with safe scalar
  inputs only: command, read paths including legacy `files`, tool file
  paths, `apply_patch` header path only, search regex/query, list path, MCP
  server/tool or resource URI without arguments, question, `new_task` mode
  only, mode slug, command-output artifact id, slash command, skill name,
  image path, todo list, and completion result. File contents, edit hunks,
  patches, tool output, MCP arguments, and subagent prompts are never
  emitted. Results pair by call ID; call-to-result `durationMs` is derived
  only from explicit message timestamps when positive and bounded. Roo
  bash results preserve explicit `Exit code: N` text fallback, foreground
  success exit 0, errored/denied results exit 1, and running/timeout/
  signal/undefined acknowledgements without invented exit codes.
  When API history has no tool actions, UI `ask`/`say command`,
  `ask`/`say tool` JSON `ClineSayTool` messages (readFile/batchFiles,
  write/edit/diff, searchFiles, listFiles, codebaseSearch, newTask,
  updateTodoList, useMcpTool/accessMcpResource), and
  `ask use_mcp_server` provide call-only fallback actions with synthesized
  stable call IDs.
  UI `api_req_started`/`api_req_finished` text JSON and legacy direct token
  fields produce usage turns with fresh input
  `max(0, tokensIn - cacheWrites - cacheReads)`, cached read/write counters,
  and `apiProtocol` as provider when present; sessions without usage emit a
  zero-token `session_rollup` with the tool-call count (and last
  `apiProtocol` provider when present). `history_item.json` `parentTaskId`/
  `rootTaskId` lineage supplies `ParentSessionId`/`SubAgentId` (and tags
  child actions with `SubAgentId`); child task prompts are never scanned.
  Malformed JSON/messages/usage/history items, compressed/read failures,
  symlink/non-regular refusals, and task/session/message/action/turn limits
  emit content-free diagnostics. The Kilo surface also has a live
  `tool.execute.before` hook adapter documented in `docs/HOOKS.md`; Roo has
  no live hook adapter and remains forensic-only with live capture
  unsupported: current Roo Code exposes no user-configurable lifecycle hook
  file (Claude-compatible hook work is exploratory/unmerged), so no live hook
  adapter is claimed.
- Claude Code reads per-project transcripts from
  `${CLAUDE_CONFIG_DIR:-~/.claude}/projects/<project>/<session>.jsonl`
  (including `.jsonl.zst`/`.jsonl.zstd`; `.orphaned-*`/`.superseded-*`
  set-aside transcripts skipped) and recursively discovers
  `<project>/<session>/subagents/**/agent-<agentId>.jsonl` (including
  `workflows/<workflow>/` nesting, skipping `tool-results/`, `mcp-tasks/`,
  and metadata/journal files) with bounded traversal, symlink/non-regular
  refusal, and content-free diagnostics. User/assistant lines parse
  Anthropic usage with fresh `input_tokens` preserved alongside
  `cache_read_input_tokens` and `cache_creation_input_tokens`; streaming
  re-emissions are deduplicated by `requestId`/`uuid` with unique native
  call-ID union and fullest-chunk replacement for ID-less calls, and
  Bedrock `msg_bdrk_*` responses keep the `anthropic-bedrock` provider.
  Prompt-secret scanning is limited to visible human user text in root
  sessions (string or `text` blocks, with complete
  `<system-reminder>`/local-command blocks stripped and task-notification/
  system prefixes excluded); `tool_result` blocks, `toolUseResult`,
  `sourceToolAssistantUUID`/`sourceToolUseID`, `isMeta`,
  `isCompactSummary`/`isVisibleInTranscriptOnly`, task notifications,
  non-human origins, non `typed`/`queued` `promptSource`, sidechain lines,
  subagent prompts, images, assistant text/thinking, tool arguments, and
  tool outputs are never prompt-scanned or emitted. Tool calls become
  classified actions with native call IDs and safe scalar inputs only
  (`Bash` command; `Read`/`Write`/`Edit`/`MultiEdit`/`NotebookEdit` paths;
  `Glob`/`Grep` patterns; `WebFetch` URL; `WebSearch` query;
  `Task`/`Agent` description or subagent type without prompt;
  `AskUserQuestion` question; `Skill` name; MCP safe scalars; never file
  contents, edit hunks, patches, subagent prompts, or output). Results pair
  by `tool_use_id` with structured `toolUseResult`
  `exit_code`/`exitCode`/`interrupted`/`durationMs`/`totalDurationMs`/
  status fields and in-memory exit-code text fallback; explicit durations
  win over call-to-result timestamp deltas, Bash foreground success emits
  0, errored/denied/rejected results emit 1, and interrupted/timeout/
  background acknowledgements invent no exit code; results never emit
  output. Subagent files become child sessions with `ParentSessionId`/
  `SubAgentId` lineage (child actions carry `SubAgentId`) and their prompts
  are never scanned; sidechain lines in the main transcript are excluded.
  Sessions without usage turns emit a zero-token `session_rollup` with the
  tool-call count. Malformed JSONL, compressed/read failures, symlink
  refusals, and parse limits emit content-free diagnostics.
- Claude Desktop and Cowork share the `claude-desktop` adapter. It discovers
  Code-tab and Cowork manifests recursively under `claude-code-sessions` and
  `local-agent-mode-sessions` (`<account>/<org>/local_<uuid>.json`, plus
  bounded `.zst`/`.zstd` variants) with symlink/non-regular refusal and
  content-free diagnostics. Manifests with Cowork fields (`vmProcessName`,
  `processName`, `initialMessage`, `systemPrompt`, `hostLoopMode`, or
  `/sessions/` cwd) resolve the sibling working directory named
  `local_<uuid>` or the UUID's first eight characters, then look for
  `.claude/projects/<encoded-cwd>/<cliSessionId>.jsonl`, sibling
  `<cliSessionId>/subagents/agent-*.jsonl`, and `audit.jsonl`. Code-tab
  manifests emit zero-token metadata shells (model, branch, timestamps) and
  remain un-scanned for prompts because their conversation transcripts are
  already read from Claude Code's own store by the `claude-code` adapter.
  Cowork transcripts use Claude Code-compatible JSONL: user text and
  `tool_result` blocks, assistant text/thinking/`tool_use` blocks with
  Anthropic usage fields, and `toolUseResult` envelopes (Bash
  `code`/`interrupted`/`durationMs`/stdout/stderr; Agent
  `agentId`/`totalDurationMs`). Streaming assistant chunks are deduplicated
  by message id/request id with fullest-call semantics; tool uses become
  classified actions with native IDs and safe scalar inputs only (commands,
  file paths, search patterns, URLs/queries, Task description/subagent type,
  AskUserQuestion question, and MCP safe scalars; file contents, edit hunks,
  MCP arguments, subagent prompts, and tool output are never emitted).
  `tool_result` blocks pair by `tool_use_id` with structured exit
  codes/durations or derived call-to-result durations; Bash outcomes use
  structured `code` and exit-code text fallback, foreground success 0,
  errored/denied results 1, and background/timeout/signal/interrupted
  acknowledgements without invented exit codes. When no usable transcript
  exists, `audit.jsonl` (Agent SDK-shaped lines with `_audit_timestamp`) is a
  fallback conversation source; synthetic/replay lines are excluded and
  `result.usage` is only an aggregate `session_rollup` fallback when no
  per-message usage turns exist, never added to transcript turns. Audit files
  are read as recorded; their HMAC chain is not verified. Sidechain lines in
  the main transcript are excluded; separate subagent files become child
  sessions with `ParentSessionId`/`SubAgentId` (and action `SubAgentId`) and
  their prompts are never scanned. Prompt-secret scanning is limited to
  genuine human user text in root Cowork sessions: main transcript user text
  blocks (complete `<system-reminder>`/`local-command` blocks stripped;
  command/interrupted/task-notification/synthetic prefixes excluded) and the
  manifest `initialMessage`. Images, assistant text/thinking, tool arguments
  and outputs, system/init/progress/file-history lines, audit result text,
  sidechain/subagent prompts, and raw JSONL payloads are never prompt-scanned
  or emitted. Manifest-only Cowork sessions and Code-tab metadata emit
  zero-token `session_rollup` shells. Live capture and pre-action gating for
  Claude Desktop and Cowork use the shared `claude` hook adapter: user-scope
  `~/.claude/settings.json` hooks apply to Claude Code and the Desktop Code
  tab, while managed `managed-settings.d/aperture.json` hooks (Claude Code
  managed settings, read by Claude Desktop and local Cowork sessions) cover
  Desktop tasks/chats/local Code and local Cowork. Documented limits: the
  first prompt's title-generation request bypasses hooks; full-VM-sandbox and
  remote Cowork sessions do not read device managed settings; GUI bash tool
  names use `mcp__workspace__bash`; and `UserPromptSubmit` secret blocking
  fails open on endpoint outage by design while `PreToolUse` sets
  `onFailure: block`.
- LM Studio reads local conversations under `~/.lmstudio/conversations` and
  the older `~/.cache/lm-studio/conversations` recursively with bounded
  depth/file limits, `.json`/`.json.zst`/`.json.zstd` variants, symlink/
  non-regular refusal, and content-free diagnostics. Current documents use
  `messages[].versions[currentlySelected]` (with legacy flat `{role,
  content}` fallback); only the selected version is audited. Prompt-secret
  scanning is limited to genuine human user text blocks in the selected
  version (user `text` blocks or string content): file/image references,
  `preprocessed` context copies, `systemPrompt`, chat titles, thinking steps,
  assistant text, inline structural/channel markers, and tool blocks/outputs
  are never prompt-scanned or emitted. Assistant `multiStep` steps carry
  `genInfo.stats` (`promptTokensCount`/`predictedTokensCount`) and model
  identifiers that become per-assistant usage turns with model slug and
  per-turn tool-call counts; LM Studio persists no per-message timestamps, so
  turns/actions use top-level `createdAt`/`userLastMessagedAt`/
  `assistantLastMessagedAt` bounds with file mtime fallback and no invented
  durations. Sessions without usage emit a zero-token `session_rollup` with
  the total tool-call count. Defensive plugin/tool content blocks
  (`toolCall`/`toolResult`/`toolStatus` or `toolName` + params shapes) become
  classified actions with native/synthesized call IDs and safe scalar inputs
  only (commands, paths, URLs, queries/patterns/names; file contents, prompts,
  and tool outputs excluded); results pair by call ID with structured exit
  codes/durations or Bash text exit-code fallback, foreground success 0,
  errors 1, and canceled/timeout/interrupted acknowledgements without
  invented exit codes. Malformed JSON/messages/usage/records, compressed/read
  failures, symlink refusals, and parse limits emit content-free diagnostics.
  LM Studio remains forensic-only with live capture unsupported and no hook
  adapter claimed: its plugin API exposes prompt preprocessors, tools
  providers, and generators, not lifecycle hooks that intercept built-in or
  MCP tool calls, and prompt preprocessors only rewrite input rather than
  enforcing tool gating. Windows and legacy cache paths are unverified.
- Warp reads desktop agent SQLite stores from the macOS app-group container
  (`~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application
  Support/dev.warp.Warp-*/warp.sqlite`), platform Preview/Dev/Local/Oss and
  Linux state/Windows data roots, plus legacy paths, using bounded WAL-safe
  `sqlitesafe` snapshots with dynamic column discovery and symlink/non-regular
  refusal. Sessions are assembled from `agent_conversations`
  (`conversation_data`, `summary`, `last_modified_at`), `ai_queries`
  (`conversation_id`, `exchange_id`, `start_ts`, `input`, `model_id`), and
  `blocks` linked via `ai_metadata.conversation_id` or
  `agent_view_visibility` `origin_conversation_id`. Parses
  `parent_conversation_id` lineage (`ParentSessionId`/`SubAgentId` and child
  action `SubAgentId`), legacy `conversation_data.messages` arrays,
  `summary.initial_query`, and `Query.text` values inside the `ai_queries`
  `input` JSON array. Prompt-secret scanning is limited to genuine human
  prompt text in root sessions (`Query.text` and `summary.initial_query`);
  `Query.context`/referenced attachments, `server_conversation_token`,
  titles, terminal command output, epilogue metadata, and child conversation
  prompts are never prompt-scanned or emitted. Warp persists only
  per-conversation/model total token aggregates (`token_usage`/credits/
  context/tool metadata) without input/output/cache buckets, so those totals
  are not split or invented into turn counters. Linked `blocks` become bash
  call/result actions with ANSI-stripped commands, safe redacted inputs,
  exit codes (background commands without invented exit codes), and derived
  start-to-completed durations; terminal-context blocks and the unlinked
  `commands` table are not attributed to agent sessions. Timestamps are
  parsed as UTC from Warp's naive SQLite format; sessions emit query turns
  (provider `warp`, model slug, zero token buckets) or a zero-token
  `session_rollup` with linked tool-call count. Malformed conversation/query/
  block JSON, symlink refusals, missing schema, and parse limits emit
  content-free diagnostics. Warp remains forensic-only with live capture
  unsupported and no hook adapter claimed: Warp agent hooks run only for
  server/factory runs using the Warp Agent harness and are configured solely
  through factory definition files; Warp never scans home/repo hook files and
  interactive GUI/TUI sessions do not run hooks. Windows/Linux GUI paths are
  unverified.
- ChatGPT desktop reads the current bundled-app conversation catalog from
  `~/.codex/sqlite/codex-dev.db` (`local_thread_catalog` rows with
  `source_kind='chatgpt'`) through bounded WAL-safe `sqlitesafe` snapshots
  with dynamic columns. Those rows are sign-in snapshots of chatgpt.com
  conversations (conversation id plus server created/updated epochs, no local
  transcript), emitted as zero-token shell sessions; titles, host/account
  ids, cwd, and conversation origin are never emitted. Legacy native/desktop
  caches under `~/Library/Application Support/com.openai.chat`,
  `OpenAI/Atlas`, XDG config, and Windows `%APPDATA%/OpenAI/ChatGPT` plus
  the previous MSIX package path are scanned via `conversations-*` directories
  with bounded, symlink/non-regular-refusing reads. Plaintext v1 JSON
  supports tree `mapping` (active branch walked from `current_node` via parent
  pointers; edited branches excluded) and flat `messages` arrays. Visible
  assistant messages become zero-token turns with model slug metadata
  (ChatGPT desktop persists no local token usage); assistant tool-call
  messages (recipient `python`/`browser`/`dalle` normalized) become classified
  actions with safe empty inputs (never code, arguments, or prompts) paired
  with `role=tool` `execution_output` results by call ID with derived
  call-to-result durations and no invented exit codes. Prompt-secret scanning
  is limited to visible human user text on the active branch (`role=user`,
  recipient `all`/empty, `content_type` `text`/`multimodal_text`,
  non-hidden, string text parts only): system primers, hidden/synthetic user
  messages, image/attachment parts, titles, assistant text/thoughts, tool
  code/output, and raw JSON payloads are never prompt-scanned or emitted.
  Encrypted v2/v3 `conversations-v2-*`/`conversations-v3-*` `.data` blobs and
  other opaque files become presence+mtime inventory shells without
  decryption or reading. Malformed JSON/messages/catalog rows, missing catalog
  schema, symlink refusals, and parse limits emit content-free diagnostics.
  ChatGPT desktop remains forensic-only with live capture unsupported and no
  hook adapter claimed for this legacy chat/catalog surface: no local
  lifecycle hook file is read for these conversation caches; OpenAI plugin
  lifecycle hooks run in the Codex runtime covered by the codex surface/shared
  codex hook adapter, and cloud-coordinated ChatGPT tasks do not support
  command/plugin hooks. Windows/Linux GUI paths are unverified.
- Aider reads the opt-in analytics JSONL at
  `${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl}` with symlink/non-regular
  refusal and content-free diagnostics. Events are grouped by Aider's process
  lifecycle (`launched`, `cli session`/`gui session`, `message_send`,
  `exit`) into sessions with launch/exit bounds, dropping empty launches and
  preserving per-turn model changes; logs without lifecycle markers retain
  the legacy hourly per-model bucket fallback. `message_send` events emit
  zero-cache usage turns with `main_model` provider/slug inference and
  `prompt_tokens`/`completion_tokens` counters; `total_tokens`-only records
  are never split into invented counters and `cost`/`total_cost` metadata is
  ignored. `command_run` shell events become call-only Bash `command.exec`
  actions with empty input because Aider does not record command text, with
  no invented exit codes or durations. The analytics log intentionally
  contains no prompt text, file contents, or shell arguments, so
  prompt-secret scanning does not apply; chat/input history defaults are
  project-local and LLM history is raw opt-in dumps, neither of which is
  parsed. Malformed JSONL lines/events, symlink refusals, read errors, and
  parse limits emit content-free diagnostics. Aider remains forensic-only
  with live capture unsupported and no hook adapter claimed: official Aider
  (v0.86.x) has no generalized lifecycle hook framework (only lint/test
  commands and git commit verification), and third-party forks do not
  establish upstream hooks. Windows paths are unverified.
- Cursor IDE reads `state.vscdb` `cursorDiskKV` `composerData:<uuid>` spines
  and `bubbleId:<composer>:<bubble>` message bodies through bounded WAL-safe
  `sqlitesafe` snapshots, keyed range scans, SQL value-length limits, and
  symlink/non-regular refusal. `fullConversationHeadersOnly` is authoritative
  for message order; legacy inline `conversation` arrays/maps remain supported
  as fallback. `subagentInfo.parentComposerId` supplies
  `ParentSessionId`/`SubAgentId` lineage (child actions carry `SubAgentId`),
  and `gitWorktree.branchName`/`createdOnBranch` supplies `GitBranch`; titles,
  summaries, workspace URIs, and raw rows are never emitted. Prompt-secret
  scanning is limited to genuine human user bubble `text` in root sessions;
  attachments/context, `richText`, images, hidden/tool/thinking bubbles,
  subagent prompts, assistant text/reasoning, and raw JSON payloads are never
  scanned or emitted as prompts. Assistant response bubbles emit zero-cache
  turns with per-bubble/composer model provider/slug inference and
  `tokenCount` input/output counters (sparse zeros remain zero; no cache
  counters invented); thinking-only and tool-only bubbles emit actions rather
  than model turns, and sessions without turns emit a zero-token
  `session_rollup` with tool-call count. `toolFormerData` calls become
  classified actions with native call IDs and safe scalar inputs only
  (commands, paths, queries/patterns/URLs/names; file contents, edit
  hunks/diffs, patches, prompts, and tool output excluded), paired
  call/result actions by call ID with structured `exitCode`/`exitCodeV2`,
  bash foreground completed 0 / errors+rejections 1 / exit-code text
  fallback, no invented exit codes for cancelled/timeout/background
  acknowledgements, and durations derived only from explicit `timingInfo`
  bounds. Missing `cursorDiskKV` schema, unreadable stores, malformed
  composer/bubble rows, oversize limits, and parse limits emit content-free
  diagnostics. Cursor IDE retains its live/pre-action hooks; Windows
  globalStorage paths are unverified.
- Cursor CLI/background-agent reads SQLite chat stores at
  `chats/<workspace-md5>/<chat-id>/store.db` and
  `acp-sessions/<session-id>/store.db` (optional `meta.json` sidecar) through
  bounded WAL-safe `sqlitesafe` snapshots. The config root honors an absolute
  `CURSOR_CONFIG_DIR`, then Unix `$XDG_CONFIG_HOME/cursor` when present, then
  `~/.cursor` (Windows stays on `~/.cursor`). `meta` key `0` is hex JSON
  (`agentId`, `latestRootBlobId`, `createdAt`, `lastUsedModel`,
  `subagentInfo`), and `blobs(id, data)` is a content-addressed DAG walked
  from `latestRootBlobId`: field 1 JSON prompt-message ids, field 13/11
  compaction summary archives, and field 8 legacy protobuf turns/user/step
  blobs; dead/stale roots and unreferenced blobs are never scanned, with a
  bounded legacy flat-JSON-store fallback when no root id is recorded.
  Prompt-secret scanning is limited to visible human root-session text:
  `<user_query>` blocks or non-context legacy user text after stripping
  `<user_info>`/`<rules>`/`<git_status>`/`<attached_files>`/`<system_reminder>`
  style context wrappers; summaries, `requestContextCompleteness` context
  messages, simulated user messages, system/assistant text, reasoning, tool
  arguments/results, subagent metadata child stores (`ParentSessionId`/
  `SubAgentId`, child actions carry `SubAgentId`), and raw blob JSON are never
  prompt-scanned or emitted. Assistant prompt messages emit zero-token turns
  with part/message/meta model provider/slug inference and per-message
  tool-call counts; tool-call parts (`Shell`, `Read`, `Write`, `StrReplace`,
  `Delete`, `Grep`, `Glob`, `LS`, `SemanticSearch`, `ReadLints`, `WebFetch`,
  `WebSearch`, `Task`, `AskQuestion`, MCP names) become classified actions
  with native call IDs and safe scalar inputs only (commands, paths,
  patterns/queries/URLs/descriptions, safe MCP scalars; never file contents,
  replacement strings, prompts, or outputs), paired with `role=tool`
  `tool-result` messages by `toolCallId` using structured `highLevel` outputs,
  exit-code text fallback, shell success 0 / errors+denials 1 /
  cancelled/timeout/background acknowledgements without invented exits,
  explicit durations, and `experimental_content` fallback text. Prompt
  timestamps (`<timestamp>Weekday, Mon D, YYYY, H:MM AM/PM (UTC±H[:MM])`) set
  turn/action/session bounds when valid. Symlink/non-regular config roots,
  workspace/chat dirs, stores, and sidecars are refused; missing schema,
  malformed meta/sidecar/root/blob blobs, missing root/blob references, open
  failures, and parse limits emit content-free diagnostics. Cursor CLI
  retains the shared Cursor hook adapter and Windows paths remain unverified.
- Amp reads local thread JSON documents under
  `${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads}` (Windows
  localappdata/appdata roots) with bounded `.json`/`.json.zst`/`.json.zstd`
  variants, symlink/non-regular refusal, and content-free diagnostics. It
  parses Anthropic-style content blocks across legacy/current schema eras:
  user text blocks or legacy string content for prompt-secret scanning only
  in non-tool-result user messages; `tool_use` blocks into classified actions
  with native call IDs and safe scalar inputs only (commands, workdirs, paths,
  patterns/queries/URLs/names; file contents, edit hunks, prompts, and tool
  output excluded); following `tool_result` blocks paired by `toolUseID` with
  structured `exitCode`/`exitCodeV2`, bash foreground completed 0 /
  error+rejected 1 / exit-code text fallback, no invented exit codes for
  cancelled/timeout/background acknowledgements, and durations derived only
  when call/result messages both carry explicit timestamps. Thinking/
  redacted-thinking/image/assistant text blocks, titles, env/raw JSON, and
  tool payloads are never prompt-scanned or emitted as prompts. Assistant
  usage preserves stored input/output/cache read/cache write counters with
  model/provider inference and per-turn tool-call counts; `usageLedger.events`
  is only an aggregate fallback when assistant messages carry no usage (never
  double-counted), and sessions without usage emit a zero-token
  `session_rollup` with tool-call count. `env.initial` repository `ref`
  supplies `GitBranch`; `relationships` handoff/fork child roles supply
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`) and child
  prompts are never scanned. Malformed JSON/messages, compressed/read
  failures, symlink refusals, and parse limits emit content-free diagnostics.
  Amp retains its live/pre-action plugin; Windows paths are unverified.
- Copilot CLI reads GitHub Copilot CLI session event logs under
  `${COPILOT_HOME:-~/.copilot}/session-state` (`<session-id>/events.jsonl`
  plus rotated `events.*.jsonl`/`.json.zst` parts and legacy flat
  `<session-id>.jsonl` logs) with symlink/non-regular refusal and content-free
  diagnostics. Parses `session.start` format version (future versions
  refused), `startTime`/context branch/repository,
  `session.resume`/`session.model_change`/`assistant.turn_start` model
  updates, `assistant.message` `toolRequests` deduplicated against
  `tool.execution_start`/`tool.user_requested`, and
  `tool.execution_complete` pairing by `toolCallId`. Tool actions preserve
  native tool names/IDs with safe scalar inputs only (commands, workdirs,
  paths, URLs/queries/patterns/names; file contents, patches/diffs, prompts,
  and tool output excluded), structured `shellExecution`/`shell_exit`/
  `terminal` exit codes and in-memory exit-code text fallback, shell
  foreground success 0, errors/denied/rejected 1, no invented exit codes for
  cancelled/background/timeout acknowledgements, and durations from explicit
  start/complete timestamps. Prompt-secret scanning is limited to genuine
  human root `user.message` content (source absent/user, not autopilot
  continuation; runtime-notice prefixes excluded); `transformedContent`,
  attachments, skill/agent/command/schedule/autopilot sources, assistant
  text/reasoning, system messages, tool arguments, and tool outputs are never
  prompt-scanned or emitted. `session.usage_record` per-call usage is deduped
  by accounting source+usage id/apiCallId/event id and emits turns with fresh
  input = `inputTokens - cacheRead - cacheWrite` (clamped) while preserving
  cache read/write and never double-adding `reasoningTokens`; fallback order
  is the last cumulative `session.shutdown` `modelMetrics` snapshot (never
  double-counted), `assistant.message.outputTokens` fallback turns, then a
  zero-token `session_rollup` with tool-call count. Rotated-log replay
  checkpoints, ephemeral records, and duplicate event IDs are skipped;
  subagent-tagged records become child sessions with
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`) and child
  prompts are never scanned. Malformed JSONL/events, unsupported versions,
  read failures, symlink refusals, and parse limits emit content-free
  diagnostics. Copilot CLI retains its live/pre-action hooks; Windows session
  files remain unprobed on a real host.
- Qwen Code reads ChatRecord JSONL under
  `${QWEN_HOME:-~/.qwen}/projects/<sanitized-cwd>/chats` (including
  `archive/` and `subagents/<parentSessionId>/agent-<agentId>.jsonl`) plus
  legacy `tmp/*/chats` roots, excluding `*.ledger.jsonl` sidecars, refusing
  symlinked/non-regular artifacts, and emitting content-free diagnostics. It
  parses record `uuid`/`parentUuid`/`sessionId`/`timestamp`/`type`/`subtype`/
  `gitBranch`/`message`/`usageMetadata`/`model`/`toolCallResult`, tolerating
  unknown future subtypes and ignoring system telemetry/compression/snapshot
  records. Prompt-secret scanning is limited to visible non-thought text
  parts of root `user` records; thought/inlineData/fileData parts,
  `tool_result` functionResponse records, assistant text, tool arguments,
  tool outputs, system records, and subagent prompts are never scanned or
  emitted. Assistant `usageMetadata` emits turns preserving Gemini/Qwen
  semantics (fresh input = `promptTokenCount - cachedContentTokenCount`
  clamped; output = `candidatesTokenCount + thoughtsTokenCount`; cache read
  preserved; no invented cache writes) with model/provider inference and
  per-record `functionCall` counts. `functionCall` parts become classified
  actions with native call IDs and safe scalar inputs only (commands, paths,
  URLs, queries/patterns/names; file contents, edit hunks, patches, prompts,
  and output excluded), paired with `tool_result` `functionResponse` parts by
  `toolCallResult.callId`, functionResponse id, or tool-name/order fallback,
  parsing structured exit codes and shell/prefix exit-code text fallback in
  memory, foreground success 0, error/failed/denied results 1, no invented
  exit codes for cancelled/background/timeout acknowledgements, preserving
  explicit `durationMs`, and deriving durations only from explicit call/result
  record timestamps. Subagent transcript files become child sessions with
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`) and child
  prompts are never scanned. Sessions without usage emit a zero-token
  `session_rollup` with tool-call count. Malformed JSONL/records, read
  failures, symlink refusals, and parse limits emit content-free diagnostics.
  Qwen Code retains its live hooks and managed staging.
- OpenHands reads event-sourced conversation directories under
  `~/.openhands/conversations/<id>/events/*.json(.zst)` in filename sequence
  order, with bounded event reads, naive-UTC/RFC3339 timestamp
  normalization, symlink/non-regular refusal, and content-free diagnostics.
  `MessageEvent` prompt text is scanned only for genuine human
  `source=user` content; agent/environment/synthetic framework messages,
  images/attachments, system prompts, condensation summaries,
  thoughts/reasoning, and raw JSON are never prompt-scanned or emitted.
  `ActionEvent` tool calls become classified actions with native call IDs
  and safe scalar inputs only (`TerminalAction` commands -> bash,
  `FileEditorAction` read/write/edit path without `file_text`/`old_str`/
  `new_str`, `MCPToolAction` safe server/tool names, `DelegateAction` ->
  agent; `ThinkAction`/`FinishAction`/`TaskTrackerAction` skipped).
  `ObservationEvent`/`UserRejectObservation`/`AgentErrorEvent` pair by
  `tool_call_id`/`action_id`/`tool_name` with structured
  observation/metadata/extras exit codes, in-memory exit-code text fallback,
  foreground shell success 0, errors/denials/rejections 1,
  timeout/cancelled acknowledgements without invented exit codes, and
  durations derived only from explicit action/observation timestamps;
  observation outputs are never emitted. `ConversationStateUpdateEvent`
  `usage_to_metrics.<component>` `token_usages` (or latest event
  `llm_metrics` snapshot, else `accumulated_token_usage` rollup) become turns
  preserving prompt/completion/cache read/cache write counters with fresh
  input = `prompt_tokens - cache_read_tokens - cache_write_tokens` clamped
  and `reasoning_tokens` never double-added; sessions without metrics emit a
  zero-token `session_rollup` with tool-call count. OpenHands retains its
  live/pre-action hooks.
- Kiro IDE reads `workspace-sessions/<base64-workspace>/` session JSON
  documents and sibling `sessions.json` indexes (`dateCreated` epoch-ms
  string/`workspaceDirectory`) plus execution documents under sibling
  `kiro.kiroagent/<profile>/<dir>/<execution-hash>`
  (`executionId`/`chatSessionId`/`startTime`/`endTime`/`status`/`actions`),
  with bounded traversal, Linux `.kiro-server` remote path candidate,
  symlink/non-regular refusal, and content-free diagnostics. It parses
  `selectedModel` with provider inference into zero-token assistant history
  turns (`executionId` links supply per-turn timestamps and tool-call
  counts; Kiro IDE persists no token counters locally and execution
  `usageSummary` credits are never converted into tokens); sessions without
  assistant entries emit a zero-token `session_rollup`. Prompt-secret
  scanning is limited to visible non-image text blocks or legacy string
  content of user history entries; `editorState`/`contextItems`,
  `promptLogs` completions, assistant content, execution input prompt
  replays, tool arguments' file contents/edit hunks, tool outputs, subagent
  reports, and raw JSON are never prompt-scanned or emitted. Execution
  actions become classified actions with native action IDs and safe scalar
  inputs only (`runCommand` command, `readFiles`/`readCode` path(s),
  `create`/`replace` path, `invokeSubAgent` description/name without prompt;
  `say`/`model`/`subagent_response` skipped), with call-only actions for
  `PendingAction`/`Accepted`/`Running` states and paired call/results for
  terminal states with structured output `exitCode`/`exit_code` or in-memory
  exit-code text fallback, shell foreground success 0,
  failed/error/denied/rejected 1, cancelled/background/timeout
  acknowledgements without invented exit codes, and durations from explicit
  `emittedAt`/`endTime` timestamps. Sub-agent actions tagged with
  `subExecutionId` become child sessions with `ParentSessionId`/`SubAgentId`
  lineage (child action `SubAgentId`). Malformed session/execution JSON,
  compressed/read failures, symlink refusals, and parse limits emit
  content-free diagnostics. Kiro retains its live/pre-action hooks; Windows
  GUI paths are unverified.
