# Endpoint coverage

<!-- Generated from sensor/capabilities/registry.go by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->

This matrix is the single source of truth for Aperture endpoint coverage. The sensor CLI,
checkin telemetry, server/dashboard coverage matrix, and this document are generated from
the same registry. Unverified, deferred, unsupported, and trust-gated capabilities are
labeled explicitly rather than inferred from product names.

**Summary:** 38 surfaces · 32 parser-backed forensic · 28 live-capable · 28 pre-action (trust-gated) · 8 managed · 5 verified / 33 unverified.

## Surface matrix

| Agent | Parser-backed (forensic) | Live capture | Pre-action / enforcement | Managed | OS verification (darwin / linux / windows) | Overall | Labels |
|---|---|---|---|---|---|---|---|
| `claude-code` | yes | yes | yes (trust-gated) | yes | verified / verified / unverified | verified | parser-backed, live, enforceable, trust-gated, managed, windows-unverified |
| `claude-desktop` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `claude-cowork` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `codex` | yes | yes | yes (trust-gated) | yes | verified / verified / partial | verified | parser-backed, live, enforceable, trust-gated, managed, windows-partial |
| `cursor` | yes | yes | yes (trust-gated) | yes | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, managed, unverified, windows-unverified |
| `cursor-cli` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `opencode` | yes | yes | yes (trust-gated) | no | verified / verified / partial | verified | parser-backed, live, enforceable, trust-gated, windows-partial |
| `gemini-cli` | yes | yes | yes (trust-gated) | yes | verified / verified / partial | verified | parser-backed, live, enforceable, trust-gated, managed, windows-partial |
| `copilot-cli` | yes | yes | yes (trust-gated) | yes | verified / verified / partial | verified | parser-backed, live, enforceable, trust-gated, managed, windows-partial |
| `vscode` | yes | yes | yes (trust-gated) | yes | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, managed, unverified, windows-unverified |
| `cline` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `roo` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `cline-standalone` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `kilo` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `goose` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `zed` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `qwen-code` | yes | yes | yes (trust-gated) | yes | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, managed, unverified, windows-unverified |
| `kiro` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `openhands` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `continue` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `amp` | yes | yes | yes (trust-gated) | no | verified / verified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `lmstudio` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `aider` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `warp` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `chatgpt-desktop` | yes | no | no (none) | no | verified / verified / unverified | unverified | parser-backed, unsupported, unverified, windows-unverified |
| `windsurf` | no | yes | yes (trust-gated) | yes | verified / verified / unverified | unverified | live, enforceable, trust-gated, managed, unsupported, unverified, windows-unverified |
| `kimi-code` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `pi` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `openclaw` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `factory-droid` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `crush` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `auggie` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `devin-cli` | no | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | live, enforceable, trust-gated, unsupported, unverified, windows-unverified |
| `junie` | yes | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | parser-backed, live, enforceable, trust-gated, unverified, windows-unverified |
| `grok-build` | no | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | live, enforceable, trust-gated, unsupported, unverified, windows-unverified |
| `antigravity` | no | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | live, enforceable, trust-gated, unsupported, unverified, windows-unverified |
| `muse-code` | no | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | live, enforceable, trust-gated, unsupported, unverified, windows-unverified |
| `hermes` | no | yes | yes (trust-gated) | no | unverified / unverified / unverified | unverified | live, enforceable, trust-gated, unsupported, unverified, windows-unverified |

## Status vocabulary

- Labels distinguish parser-backed forensic sources, live hook/OTLP capture, pre-action enforcement (enforceable but trust-gated), deferred planned capabilities, unsupported modes, and unverified hosts/paths.
- Pre-action enforcement is opt-in and trust-gated: explicit local hook install (or MDM staging), a 0600 local token file, loopback decision endpoint, and ML-DSA-65 signed policy. No raw bearer values are written into agent configs.
- OS verification is per-platform: verified means exercised on that OS, partial means directory/location observed but file-level behavior unprobed, unverified means not yet observed on a real host. Windows GUI paths remain unverified; WSL uses Linux path expansion and is not separately verified.
- SQLite-backed stores are read through bounded online-backup snapshots (or bounded read-only access for large stores) so live WAL stores read consistently without mutating app data. .zst compressed JSON/JSONL/task artifacts are decompressed with explicit compressed and decompressed size bounds.

## Trust gates for pre-action enforcement

- explicit local hook install or MDM staging
- 0600 local token file (no bearer token in agent config)
- loopback decision endpoint
- ML-DSA-65 signed policy bundle
- MDM staging only (no automatic deployment)

## Per-surface limits and notes

- **`claude-code`** — Windows CLI paths are documented but not yet probed on a real host.
- **`claude-desktop`** — unsupported: live; Windows GUI paths unverified; Code-tab sessions point at CLI transcripts to avoid double counting.
- **`claude-cowork`** — unsupported: live; Windows GUI/VM store paths unverified.
- **`codex`** — Windows home dotdir verified; session/config files require an authenticated run. User hooks require host trust review; managed system hooks.json is trusted by policy and uses onFailure:block.
- **`cursor`** — Windows IDE globalStorage path unverified; SQLite/WAL reads use bounded online-backup snapshots.
- **`cursor-cli`** — unsupported: live; SQLite chat store; shares the Cursor hook adapter only for the IDE target.
- **`opencode`** — Windows XDG-style directories verified; SQLite session files not probed.
- **`gemini-cli`** — Windows home dotdir verified. Host hook crash/timeout is upstream fail-open; generated hook exits 2 on errors.
- **`copilot-cli`** — Windows home + runtime cache dirs verified; session files not probed.
- **`vscode`** — Copilot Chat shares the Copilot hook adapter; editor globalStorage Windows paths unverified.
- **`cline`** — Reads task-store JSON; live PreToolUse + UserPromptSubmit hooks via extensionless executable files in ~/Documents/Cline/Hooks/ (enable Hooks in Cline settings; workspace .clinerules/hooks/ hooks run alongside); host documents Cline hooks as Unix/macOS only, Windows unsupported; PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design.
- **`roo`** — unsupported: live
- **`cline-standalone`** — Standalone Cline CLI tasks and live PreToolUse + UserPromptSubmit hooks; global hook scripts at ~/.cline/hooks return cancel/errorMessage JSON.
- **`kilo`** — Shares the Cline/Roo task-store parser; live tool.execute.before plugin at ~/.config/kilo/plugin/aperture-policy.ts (auto-loaded by Kilo CLI and VS Code extension via Bun) fails closed on deny/hold/unreachable. Host chat.message cannot reliably block prompts, so prompt-secret prevention is not claimed. Windows paths unverified.
- **`goose`** — Reads SQLite sessions.db (authoritative) and legacy per-session JSONL; live PreToolUse hook plugin under ~/.agents/plugins/aperture-policy; host UserPromptSubmit is observation-only so prompt-secret blocking is unavailable. Windows desktop paths unverified.
- **`zed`** — unsupported: live; zstd-compressed SQLite thread JSON; Windows GUI paths unverified.
- **`qwen-code`** — Live hooks and managed staging delivered; host fixture verification still pending.
- **`kiro`** — Live PreToolUse + UserPromptSubmit hooks via ~/.kiro/hooks/aperture-policy.json; PreToolUse fails closed on errors and UserPromptSubmit prompt-secret prevention fails open on outage by design. Windows GUI paths unverified.
- **`openhands`** — Reads V1 conversation event JSON; live PreToolUse + UserPromptSubmit hooks via ~/.openhands/hooks.json (project .openhands/hooks.json takes precedence when present); PreToolUse fails closed on errors and UserPromptSubmit secret prevention fails open on outage by design. Windows paths unverified.
- **`continue`** — unsupported: live
- **`amp`** — Reads thread/log artifacts; live tool.call + agent.start hooks via ~/.config/amp/plugins/aperture-policy.ts (executed by Bun; reload configuration after install/removal; project .amp/plugins/ with the same filename takes precedence when present); tool.call rejects fail closed and agent.start prompt-secret blocking cancels the turn and fails open on outage by design. Windows paths unverified.
- **`lmstudio`** — unsupported: live
- **`aider`** — unsupported: live; Analytics log is opt-in in the source tool.
- **`warp`** — unsupported: live; Windows GUI paths unverified.
- **`chatgpt-desktop`** — unsupported: live; Windows GUI paths unverified; Linux build path unverified.
- **`windsurf`** — unsupported: forensic; Live Cascade hooks and managed staging available; no static forensic parser (live-only surface).
- **`kimi-code`** — Reads ~/.kimi-code (or KIMI_CODE_HOME) sessions/<workspaceId>/<sessionId>/ state.json metadata and per-agent agents/<agentId>/wire.jsonl journals (plus legacy root wire.jsonl/subagents layout and imported_sessions): turn.prompt/context.append_message user prompts, context.append_loop_event tool.call/tool.result/step.end events, usage.record fallback tokens, assistant toolCalls (including v1.0 nested function toolCalls), step usage turns with provider/model and cache tokens, forkedFrom/custom parent_session_id lineage, subagent actions marked with SubAgentID, and content-free diagnostics. Prompt-secret scanning is limited to human-origin prompts from the main agent (injected/system/custom/subagent prompts, reasoning, tool results, and shell output excluded). Live PreToolUse + UserPromptSubmit hooks via ~/.kimi-code/config.toml; host hook timeouts/crashes fail open by design (generated PreToolUse exits 2 on deny/hold/unreachable errors; prompt-secret hook fails open on outage). Windows paths unverified.
- **`pi`** — Reads per-session JSONL transcripts under ~/.pi/agent/sessions (session headers, model_change, message text/toolCall/usage, toolResult usage, bashExecution, parentSession lineage); global extension under ~/.pi/agent/extensions gates tool_call and input prompts; tool handler failures fail closed while prompt-secret checks fail open on outage by design. Windows paths unverified.
- **`openclaw`** — Reads per-agent SQLite transcript stores (~/.openclaw/agents/<agentId>/agent/openclaw-agent.sqlite via OPENCLAW_STATE_DIR/OPENCLAW_HOME or legacy ~/.clawdbot) through bounded WAL-safe snapshots with dynamic columns, including event_zstd payloads, plus legacy/archived JSONL transcripts under agents/<agentId>/sessions (active .jsonl and .deleted/.reset/.bak archives, optionally .zst) and the older flat sessions directory: session headers/lineage, model_change events, usage turns, toolCall/toolResult/bashExecution actions with tool-call ids, exit codes and durations, and content-free diagnostics. Prompt-secret scanning is limited to visible human user prompt text (synthetic/internal/inter-session/runtime-context/custom messages, summaries, reasoning, tool results, and shell output excluded). Native before_tool_call + before_agent_run plugin under ~/.openclaw/extensions/aperture-policy; prompt blocking requires conversation-access approval and fails open on outage by design. Enable/reload when an allowlist is configured. Windows paths unverified.
- **`factory-droid`** — Reads ~/.factory/sessions (FACTORY_HOME / FACTORY_HOME_OVERRIDE) per-project and legacy flat JSONL transcripts plus sibling <sessionId>.settings.json usage: session_start headers with parent/callingSessionId lineage, message records with text/thinking/tool_use/tool_result blocks, Execute/Script/Create/Read/Edit/LS tool classification, paired tool calls/results with call IDs and derived durations, cumulative tokenUsage rollups (input/output/cache read/cache write) with model/provider metadata, and content-free diagnostics for malformed JSONL/headers/settings. Prompt-secret scanning is limited to human user prompts (tool results, hidden user_only/llm_only messages, system reminders, and subagent task prompts excluded; assistant reasoning and tool output never emitted). Live PreToolUse + UserPromptSubmit hooks via ~/.factory/hooks.json; PreToolUse uses onFailure:block and UserPromptSubmit prompt-secret prevention fails open on outage by design. Windows paths unverified.
- **`crush`** — Reads per-project SQLite crush.db stores discovered through the global projects.json registry (XDG/CRUSH_GLOBAL_DATA data home, ~/.local/share/crush, %LOCALAPPDATA%/crush on Windows): session usage rollups, parent_session_id lineage, message parts text/reasoning/tool_call/tool_result/shell_command mapped to tool/shell actions with outcomes, exit codes, durations, and content-free diagnostics; schema drift handled by dynamic column discovery and live WAL stores via bounded snapshots. Prompt-secret scanning is limited to visible user prompt text (hidden/context/summary/subagent/tool/reasoning/shell output excluded). Live PreToolUse hooks via ~/.config/crush/crush.json flat hook entries with on_error:deny; generated command exits 2 on deny/hold/unreachable (fail closed). Crush has no synchronous prompt-submit hook, so prompt-secret prevention is not claimed. Windows paths unverified.
- **`auggie`** — Reads Auggie 1.x Pi-format session tree JSONL transcripts under ~/.augment/sessions-v2 (AUGGIE_CODING_AGENT_DIR / AUGMENT_HOME) reusing the Pi session parser with the auggie slug: headers, parentSession lineage, model changes, user/assistant/toolResult/bashExecution messages, usage turns, tool-call actions, and prompt-secret scanning limited to user text. Also reads Auggie 0.x legacy ~/.augment/sessions/<id>.json conversations: session metadata/lineage, chatHistory exchanges, response_nodes tool_use/token_usage and request_nodes tool_result_node pairing (launch-process/view/str-replace-editor/save-file/codebase-retrieval classification), per-exchange usage turns with cache tokens, derived result durations, and content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning covers legacy request_message and 1.x user text only; thinking, tool results, and shell output are excluded. Live PreToolUse hooks in user-level ~/.augment/settings.json (nested matcher groups; timeout in milliseconds; matcher .* also covers MCP tools; system/project settings can add more hooks); host hook timeout/crash is fail-open but the generated command exits 2 on deny/hold/unreachable. PromptSubmit runs in background and cannot block, so prompt-secret prevention is not claimed. Windows paths unverified.
- **`devin-cli`** — unsupported: forensic; Live PreToolUse hooks under hooks in ~/.config/devin/config.json (nested matcher groups; timeout in seconds; project .devin/hooks.v1.json and .claude hooks can add more hooks); host hook timeout/crash is fail-open but generated command prints decision:block JSON on deny/hold/unreachable. UserPromptSubmit blocking behavior is not documented, so prompt-secret prevention is not claimed. No static forensic parser yet; Windows paths unverified.
- **`junie`** — Reads ~/.junie/sessions (or JUNIE_HOME) events.jsonl transcripts and sessions/index.jsonl metadata: UserPromptEvent prompt-secret scanning (presentablePrompt preferred), SessionA2uxEvent nested agentEvent parsing including LlmResponseMetadataEvent modelUsage turns (provider/model/input/output/cache read/cache write, replay dedupe), coalesced block step events by stepId for TerminalBlockUpdatedEvent (command + exit code), ViewFilesBlockUpdatedEvent (per-file read actions), FileChangesBlockUpdatedEvent (write/edit actions), and ToolBlockUpdatedEvent (toolType classification), index metadata timestamps/parent lineage with session-ID timestamp fallback, and content-free malformed JSONL/index diagnostics. Prompt-secret scanning is limited to human prompts; assistant blocks, tool output, changed file contents, and result text are never scanned or emitted. Live PreToolUse + UserPromptSubmit hooks in ~/.junie/config.json (project-local hooks are ignored by Junie by default; extensions/explicit config files can add more). PreToolUse sets blockOnError:true + strictJsonOutput:true so host failures/invalid output fail closed; UserPromptSubmit scans prompts for credential shapes and fails open on endpoint outage by design. Windows paths unverified.
- **`grok-build`** — unsupported: forensic; Live PreToolUse + UserPromptSubmit hooks via dedicated ~/.grok/hooks/aperture-policy.json (personal hook files are always trusted; project .grok/hooks hooks require folder trust). PreToolUse sets failClosed:true per host docs and prints allow/deny JSON; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. No static forensic parser yet; Windows paths unverified.
- **`antigravity`** — unsupported: forensic; Live PreToolUse + PreInvocation hooks via named aperture-policy group in ~/.gemini/config/hooks.json (shared by Antigravity App/CLI/IDE; workspace .agents/hooks.json and plugin hooks can add more). PreToolUse prints allow/ask/deny JSON exit 0 and maps hold to ask; PreInvocation scans lastUserInput and terminates before the model call on credential-shaped prompts, failing open on outage by design. Host execution failures are fail-open; generated script prints deny JSON on reachable errors. No static forensic parser yet; Windows paths unverified.
- **`muse-code`** — unsupported: forensic; Live PreToolUse + UserPromptSubmit hooks under hooks in ~/.config/muse/settings.json (requires schema_version:1; project .muse/hooks.json and managed files can add more). PreToolUse prints decision:block JSON on deny/hold/unreachable; UserPromptSubmit scans prompts for credential shapes and fails open on outage by design. Host hook timeout/crash fails open; no static forensic parser yet; Windows paths unverified.
- **`hermes`** — unsupported: forensic; Live pre_tool_call + pre_llm_call shell hooks in ~/.hermes/config.yaml (preserves foreign YAML; first use may require Hermes per-hook consent unless hooks_auto_accept is set). pre_tool_call sets fail_closed:true and prints action:block JSON on deny/hold/errors; pre_llm_call scans extra.user_message for credential shapes and fails open on outage by design. No static forensic parser yet; Windows paths unverified.

## CLI and telemetry

- `aperture-sensor capabilities` / `capabilities --json` print this registry.
- `aperture-sensor agents` adds local install/hook state to the same rows.
- `aperture-sensor doctor` reports local source presence, the coverage summary, path bundles, installed-hook count, synced rule catalog, and remote/collector health; checkin telemetry reports per-integration sessions, last observed event time, parser diagnostics, and hook install state.
- `GET /api/v1/coverage/matrix` and the dashboard Coverage page merge this generated registry with per-machine checkin telemetry.
