# Live hooks

Aperture's opt-in live hooks ask the loopback enforcement endpoint for a
decision before an agent executes a tool call. Hooks are cooperative: the
host must honor the deny/ask response and a hostile process can bypass
in-process hooks.

<!-- BEGIN GENERATED HOOK FAILURE MODES -->
<!-- Generated from sensor/hooksinstall/failure_modes.go and adapter metadata by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->

## Hook failure-mode metadata

Host failure mode describes timeout/crash/loader behavior; script-level deny behavior is documented in each adapter's notes. Prompt hooks intentionally fail open on endpoint outage where a synchronous prompt-submission hook exists. An installed adapter emits advisories for fail-open/unknown host modes, missing prompt gates, and unverified/unsupported Windows execution.

| Adapter | Name | Host hook failure mode | Prompt hook failure mode | Windows hook execution |
|---|---|---|---|---|
| `amp` | Amp | fail-closed | fail-open-outage | unverified |
| `antigravity` | Antigravity | fail-open-crash | fail-open-outage | unverified |
| `auggie` | Auggie CLI | fail-open-timeout | unsupported | unverified |
| `claude` | Claude Code / Claude Desktop / Cowork | fail-closed | fail-open-outage | unverified |
| `cline` | Cline CLI | fail-closed | fail-open-outage | unverified |
| `cline-ide` | Cline IDE Extension | fail-closed | fail-open-outage | unsupported |
| `codebuddy` | CodeBuddy Code | fail-open-timeout | fail-open-outage | unverified |
| `codewhale` | CodeWhale | fail-closed | fail-open-outage | unverified |
| `codex` | Codex | fail-closed | fail-open-outage | unverified |
| `copilot` | Copilot CLI / VS Code Copilot | fail-closed | unsupported | unverified |
| `crush` | Crush | fail-closed | unsupported | unverified |
| `cursor` | Cursor / Cursor CLI | unknown | fail-open-outage | unverified |
| `devin` | Devin CLI | fail-open-timeout | unsupported | unverified |
| `droid` | Factory Droid | fail-closed | fail-open-outage | unverified |
| `dsh` | DeepSeek Harness | fail-open-crash | fail-open-outage | unverified |
| `freehand` | Freehand | fail-closed | unsupported | unverified |
| `gemini` | Gemini CLI | fail-open-timeout | fail-open-outage | unverified |
| `goose` | Goose | fail-closed | unsupported | unverified |
| `grok` | Grok Build | fail-closed | fail-open-outage | unverified |
| `hermes` | Hermes | fail-closed | fail-open-outage | unverified |
| `iflow` | iFlow CLI | fail-open-timeout | fail-open-outage | unverified |
| `jcode` | jcode | fail-open-timeout | unsupported | unverified |
| `junie` | Junie CLI | fail-closed | fail-open-outage | unverified |
| `kilo` | Kilo Code | fail-closed | unsupported | unverified |
| `kimi` | Kimi Code CLI | fail-open-timeout | fail-open-outage | unverified |
| `kiro` | Kiro | fail-closed | fail-open-outage | unverified |
| `letta` | Letta Code | fail-open-timeout | fail-open-outage | unverified |
| `mimo` | MiMo Code | fail-closed | fail-open-outage | unverified |
| `minimax` | MiniMax Code | fail-open-timeout | fail-open-outage | unverified |
| `muse` | Muse Code | fail-open-timeout | fail-open-outage | unverified |
| `omp` | Oh My Pi (omp) | fail-closed | fail-open-outage | unverified |
| `open-interpreter` | Open Interpreter | release-dependent | fail-open-outage | unverified |
| `openclaw` | OpenClaw | fail-closed | fail-open-outage | unverified |
| `opencode` | OpenCode | fail-closed | unsupported | unverified |
| `openhands` | OpenHands | fail-closed | fail-open-outage | unverified |
| `paseo` | Paseo | fail-closed | fail-open-outage | unverified |
| `pi` | Pi | fail-closed | fail-open-outage | unverified |
| `qoder` | Qoder CLI | fail-open-crash | fail-open-outage | unverified |
| `qwen` | Qwen Code | release-dependent | fail-open-outage | unverified |
| `reasonix` | Reasonix | fail-open-crash | fail-open-outage | unverified |
| `tau` | Tau | fail-closed | fail-open-outage | unverified |
| `trae` | Trae CLI | unknown | fail-open-outage | unverified |
| `vibe` | Mistral Vibe | fail-closed | fail-open-outage | unverified |
| `windsurf` | Windsurf / Cascade | unknown | fail-open-outage | unverified |
| `zcode` | ZCode | fail-closed | fail-open-outage | unverified |
<!-- END GENERATED HOOK FAILURE MODES -->

## Failure-mode verification and operator mitigation

Run the hook failure harness directly:

```bash
cd sensor && go test ./hooksinstall -run 'TestHookHarness|TestOpenCodePluginFailureHarness' -count=1
```

The harness drives generated Python hook commands against endpoint-down,
bounded 2s timeout, malformed-response, and malformed-stdin/script-exception
cases, plus the OpenCode plugin against endpoint-down, malformed-response, and
timeout responses. Tool hooks must fail closed; synchronous prompt hooks must
fail open on outage by design. Hosted Windows CI also runs
`TestWindowsShellSafeHookCommandsFailClosed`, which executes the shell-safe
inline Python commands directly under `cmd.exe`, PowerShell, and Git Bash and
checks the script-level deny/exit-code behavior. Direct script execution does
not upgrade host-level `windowsHookExecution` metadata: it stays `unverified`
until the real host is exercised.

Mitigation for fail-open hosts:

- **Prefer fail-closed hosts for high-risk tools.** Use hosts whose
  pre-action hook contract fails closed (for example Claude Code/Desktop/Cowork
  with `onFailure: block`, Codex with `onFailure: block`, Factory Droid, Kiro,
  Cline, Crush with `on_error: deny`, and other `fail-closed` rows in the matrix
  above). Hosts marked `fail-open-timeout`,
  `fail-open-crash`, `release-dependent`, or `unknown` cannot guarantee tool
  gating if the hook process times out, crashes, or fails to load; treat their
  hooks as best-effort and add compensating controls.
- **Keep the hook runtime healthy.** Ensure `python3` is on the host PATH and
  the token file is readable by the agent user. Run
  `aperture-sensor hooks status --tool all` (or `--json`), `aperture-sensor
  doctor`, and `aperture-sensor agents` after upgrades; fix `degraded` warnings
  and confirm the host trusts the installed hooks (for example Codex `/hooks`
  review, Cursor workspace trust, managed Claude policy merge).
- **Pair hooks with independent controls.** Hooks are cooperative in-process
  checks and a hostile process can bypass them. Combine them with network
  egress allowlists/proxies, the Aperture MCP proxy (`tools/call` gating and
  response redaction), OS sandboxing or least-privilege credentials, and a
  secret manager/vault workflow for credential-shaped content.
- **Do not rely on prompt-secret hooks as the only DLP control.** Prompt hooks
  intentionally fail open when the local enforcement endpoint is unavailable
  so a dead daemon cannot block every prompt. Cursor CLI headless `-p` runs
  skip `beforeSubmitPrompt`, and Claude Desktop first title-generation requests
  plus full-VM-sandbox/remote Cowork sessions bypass device managed settings.
  Use prompt checks as an early warning alongside vaulting, egress controls,
  and secret scanning; hosts marked `unsupported` have no prompt blocking gate
  at all.
- **Monitor and re-verify.** Watch the Aperture audit log, alerts, and checkin
  coverage diagnostics for installed adapters with fail-open/unknown host
  behavior, missing prompt gates, or unverified/unsupported Windows execution.
  Review host hook logs after version upgrades, and re-check
  `release-dependent` hosts (for example Qwen Code and Open Interpreter) to
  confirm the installed release still honors its fail-closed setting. Pass
  `--tool` explicitly for hosts that require interactive trust approval or
  project-scope opt-in.

## Manual Cascade transcript hook (verification lab)

Windsurf Cascade transcripts under `~/.windsurf/transcripts/<trajectory>.jsonl`
are written only when the desktop app has a
`post_cascade_response_with_transcript` hook configured. For real-host lab
verification (not headless CI), install the marker-owned lab hook:

```bash
python3 scripts/verification-kit/setup-windsurf-transcript-hook.py --dry-run
python3 scripts/verification-kit/setup-windsurf-transcript-hook.py
# run one Cascade prompt in Windsurf, then capture with
# scripts/verification-kit/import_evidence.py collect --surface windsurf ...
python3 scripts/verification-kit/setup-windsurf-transcript-hook.py --status
python3 scripts/verification-kit/setup-windsurf-transcript-hook.py --uninstall
```

The setup script preserves foreign hooks/config, refuses malformed JSON, writes
a one-time backup, and owns only the marked hook entry. The hook helper records
stdin transcripts under `~/.windsurf/transcripts` with mode `0600` and never
prints prompt/transcript content. Windsurf remains `unverified`/`partial` until
a real host run produces a parsed session row and imported lab evidence.

## Local authentication

The enforcement daemon and generated hook scripts share a per-user token file:

- default: `~/.aperture/enforce.token`
- override: `APERTURE_ENFORCE_TOKEN_FILE` or `--token-file PATH`
- permissions: directory `0700`, file `0600`; symlinks and wider modes are
  rejected on Unix
- generated hooks contain only a safely encoded reference to the token-file
  path and read the credential at execution time; raw tokens are never
  embedded in agent configuration
- Python hooks bypass ambient/system HTTP proxies for loopback decisions so
  proxy settings cannot break enforcement or receive the bearer header
- `aperture-sensor enforce` and `hooks install` create the file if absent
- legacy `APERTURE_ENFORCE_TOKEN` is migrated atomically to that file; prefer
  supplying the local file through your secret/vault mechanism directly

If the token file is unavailable, requests fail authentication and hooks take
their documented fail-closed path. `hooks status` marks an installed adapter
`degraded` (and emits warnings) when its token file is missing/insecure, its
Python runtime is missing from `PATH`, or its generated script/config needs
attention. Installed adapters with fail-open/unknown host behavior, no
prompt-secret gate, or unverified/unsupported Windows execution also emit
`advisory` lines from `hooks status`, `hooks install`, `agents`, and `doctor`
(and a checkin coverage diagnostic) without marking an otherwise healthy hook
degraded. `agents`, `doctor`, and checkin coverage diagnostics surface the
same degraded state instead of reporting a broken hook as healthy.

## CLI

```bash
# Inspect declared hooks and scopes
aperture-sensor hooks status --tool all

# Preview without writing
aperture-sensor hooks install --tool cursor --dry-run

# User-scope install for the current OS user
aperture-sensor hooks install --tool copilot

# Managed/system policy target (requires appropriate OS privileges).
# Point --token-file at the target user's existing mode-0600 file; do not
# create a root-owned token when the agent runs as another user.
sudo aperture-sensor hooks install --tool cursor --scope managed \
  --token-file <target-user-home>/.aperture/enforce.token

# Stage managed JSON at an explicit path; the configured token file encoded in
# the staged command must resolve to the final runtime path for the target user.
aperture-sensor hooks install --tool cursor --scope managed \
  --settings ./cursor-managed.json --token-file <target-user-home>/.aperture/enforce.token

# Remove only Aperture entries
aperture-sensor hooks uninstall --tool cursor
```

`--tool all` selects every adapter supporting the requested scope. `--json`
emits structured changes/statuses as pure JSON on stdout (human summary lines
and migration notes are omitted). Existing malformed JSON is refused without
modification. The first install preserves the preexisting config as
`<path>.aperture.bak`, and replaced files are written atomically with mode
`0600`.

## Adapter matrix

| Tool (`--tool`) | Hook config / target | Events | Managed scope | Decision path |
|---|---|---|---|---|
| `claude` | `~/.claude/settings.json` (Claude Code and Desktop Code tab) or managed `managed-settings.d/aperture.json` (Claude Code, Desktop tasks/chats/local Code, local Cowork) | `PreToolUse`, `UserPromptSubmit` | yes | PreToolUse sets `onFailure: block` and emits Claude permission ask/deny; prompt-secret hook stays fail-open on outage by design; Desktop/Cowork first-message title request and full-VM/remote Cowork sessions bypass device hooks |
| `codex` | `~/.codex/hooks.json` / system `/etc/codex/hooks.json` (`%ProgramData%\OpenAI\Codex\hooks.json`) | `PreToolUse`, `UserPromptSubmit` | yes | `onFailure: block` on PreToolUse; deny JSON; holds render as deny with STEP_UP guidance; prompt-secret hook fails open on outage by design |
| `gemini` | `~/.gemini/settings.json` | `BeforeTool`, `BeforeAgent` | yes | timeout in ms; top-level allow/deny decision; script exits 2 on reachable errors; BeforeAgent prompt-secret hook fails open on outage by design |
| `opencode` | `~/.config/opencode/plugin/aperture-decision.js` | `tool.execute.before` | no | plugin throws on non-allow/unreachable (v1+v2 API support) |
| `cursor` | `~/.cursor/hooks.json` (shared by Cursor IDE and Cursor CLI `cursor-agent`) | `preToolUse`, `beforeReadFile`, `beforeSubmitPrompt` | yes | native `permission: deny` JSON; endpoint failure emits deny and exits 2; beforeSubmitPrompt returns `continue: false` and fails open on outage by design; Cursor CLI headless `-p` runs skip beforeSubmitPrompt, so prompt-secret prevention is not claimed there |
| `copilot` | `~/.copilot/hooks/aperture.json` | `preToolUse` | yes | shared Copilot CLI / VS Code hook file; non-zero exit requests deny |
| `windsurf` | `~/.codeium/windsurf/hooks.json` | `pre_user_prompt`, pre-read, pre-write, pre-command, pre-MCP | yes | exit 2 + stderr reason on deny/hold/unreachable; `pre_user_prompt` blocks secret-shaped prompts with exit 2 and fails open on outage by design |
| `qwen` | `~/.qwen/settings.json` | `PreToolUse`, `UserPromptSubmit` | yes | exit 2 + stderr reason on deny/hold/unreachable; strict JSON; UserPromptSubmit prompt-secret hook fails open on outage by design |
| `cline` | `~/.cline/hooks/PreToolUse.sh`, `~/.cline/hooks/UserPromptSubmit.sh` | `PreToolUse`, `UserPromptSubmit` | no | global file hooks; `cancel`/`errorMessage` JSON; PreToolUse fails closed on endpoint errors, UserPromptSubmit prompt-secret hook fails open on outage by design |
| `cline-ide` | `~/Documents/Cline/Hooks/PreToolUse`, `~/Documents/Cline/Hooks/UserPromptSubmit` | `PreToolUse`, `UserPromptSubmit` | no | extensionless executable file hooks; enable Hooks in Cline settings; Unix/macOS only (host does not support Windows hooks); `cancel`/`errorMessage` JSON; PreToolUse fails closed on endpoint errors, UserPromptSubmit prompt-secret hook fails open on outage by design |
| `crush` | `~/.config/crush/crush.json` | `PreToolUse` | no | flat `hooks.PreToolUse` entries with `on_error: deny`; shell-safe inline Python exits 2 on deny/hold/unreachable (fail closed) and stays silent on allow so normal permission flow applies; no synchronous prompt-submit hook, so no prompt-secret gate is claimed |
| `auggie` | `~/.augment/settings.json` | `PreToolUse` | no | nested matcher groups; timeout in milliseconds; matcher `.*` also covers MCP tools; host hook timeout/crash is fail-open, but shell-safe inline Python exits 2 on deny/hold/unreachable; `PromptSubmit` runs in background and cannot block, so no prompt-secret gate is claimed |
| `devin` | `~/.config/devin/config.json` | `PreToolUse` | no | nested matcher groups under `hooks`; timeout in seconds; host hook timeout/crash is fail-open, but shell-safe inline Python prints `decision: block` JSON on deny/hold/unreachable; `UserPromptSubmit` blocking behavior is undocumented, so no prompt-secret gate is claimed |
| `junie` | `~/.junie/config.json` | `PreToolUse`, `UserPromptSubmit` | no | nested matcher groups under `hooks`; timeout in seconds; PreToolUse sets `blockOnError` + `strictJsonOutput` (host failures/invalid output fail closed); UserPromptSubmit scans prompts and fails open on outage by design; project-local hooks are ignored by Junie by default |
| `grok` | `~/.grok/hooks/aperture-policy.json` | `PreToolUse`, `UserPromptSubmit` | no | dedicated hooks file; PreToolUse sets `failClosed: true` per host docs and prints allow/deny JSON; UserPromptSubmit blocks via `decision: block` and fails open on outage by design; project hooks require folder trust |
| `antigravity` | `~/.gemini/config/hooks.json` (named `aperture-policy` group) | `PreToolUse`, `PreInvocation` | no | shared by Antigravity App/CLI/IDE; PreToolUse prints allow/ask/deny JSON exit 0 (hold maps to `ask`); PreInvocation scans `lastUserInput` and terminates before model call on secret-shaped prompts, failing open on outage by design; workspace `.agents/hooks.json` hooks can add more |
| `muse` | `~/.config/muse/settings.json` | `PreToolUse`, `UserPromptSubmit` | no | nested matcher groups under `hooks`; settings requires `schema_version: 1`; timeout in seconds; PreToolUse prints `decision: block` JSON on deny/hold/unreachable; UserPromptSubmit scans prompts and fails open on outage by design; host hook timeout/crash fails open |
| `hermes` | `~/.hermes/config.yaml` | `pre_tool_call`, `pre_llm_call` | no | YAML `hooks` entries; `pre_tool_call` sets `fail_closed: true` and prints `action: block` JSON on deny/hold/errors; `pre_llm_call` scans `extra.user_message` and fails open on outage by design; first use may prompt for per-hook consent unless `hooks_auto_accept` is set (not modified) |
| `zcode` | `~/.zcode/cli/config.json` | `PreToolUse`, `UserPromptSubmit` | no | process hooks under `hooks.events` (`python3 -c <script>` with no shell); `hooks.enabled` set true while preserving foreign config; PreToolUse sets `onError: deny` and prints nested `permissionDecision: deny` JSON on deny/hold/unreachable errors; UserPromptSubmit blocks secret-shaped prompts with `decision: block` and fails open on outage by design; project `zcode.json`/`.zcode/config.json` hooks require separate workspace trust |
| `vibe` | `~/.vibe/hooks.toml` (`VIBE_HOME` respected) | `pre_tool`, `pre_agent` | no | managed marker block preserving foreign TOML; `pre_tool` sets `strict = true` and prints flat `decision: deny` JSON on deny/hold/unreachable errors (host strict failure also blocks); `pre_agent` matches `main`, scans prompts for credential shapes, blocks with flat deny JSON without echoing secrets, and fails open on outage by design; project `.vibe/hooks.toml` requires folder trust |
| `codebuddy` | `~/.codebuddy/settings.json` (`CODEBUDDY_CONFIG_DIR` respected) | `PreToolUse`, `UserPromptSubmit` | no | Claude-Code-shaped nested hook groups; PreToolUse prints nested `hookSpecificOutput.permissionDecision: deny` JSON on deny/hold/unreachable errors and stays silent on allow (never prints allow); UserPromptSubmit blocks credential-shaped prompts with `continue: false` without echoing secrets and fails open on outage by design; host script crashes/timeouts fail open; project settings require folder trust |
| `qoder` | `~/.qoder/settings.json` (`QODER_CONFIG_DIR` respected) | `PreToolUse`, `UserPromptSubmit` | no | Claude-Code-shaped nested hook groups; PreToolUse prints nested `hookSpecificOutput.permissionDecision: deny` JSON on deny/hold/unreachable errors and stays silent on allow; UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason without echoing and fails open on outage by design; host script errors fail open; project/local settings require folder trust |
| `omp` | `<agentDir>/hooks/pre/aperture-decision.js` (default `~/.omp/agent`, profile/`PI_CODING_AGENT_DIR` aware) | `tool_call`, `input` | no | Extension module; `tool_call` returns `block: true` with reason on deny/hold/unreachable errors and handler throws also fail closed in host; `input` consumes credential-shaped interactive/RPC submissions with `handled: true` plus a warning and fails open on outage by design; print/ACP input is outside omp input interception while `tool_call` still gates tools |
| `codewhale` | `$CODEWHALE_HOME/config.toml` (default `~/.codewhale/config.toml`; legacy `~/.deepseek/config.toml` fallback; `CODEWHALE_CONFIG_PATH`/`DEEPSEEK_CONFIG_PATH` respected) | `tool_call_before`, `message_submit` | no | Managed marker block preserving foreign TOML; enables `[hooks].enabled` and refuses malformed/ambiguous hooks config; `tool_call_before` sets `background:false` + `continue_on_error:false` (host timeouts/spawn failures fail closed) and prints `decision: deny` JSON on deny/hold/unreachable while staying silent on allow; `message_submit` blocks credential-shaped stdin text with structured reason JSON + exit 2 without echoing and fails open on outage by design; operator hooks fire only in the interactive TUI, Runtime API threads (`tool_call_before`), ACP foreground tool gate, and `codewhale exec --hooks` (`tool_call_before` only), never see sub-agent tool calls, and project `.codewhale/hooks.toml` requires workspace trust + `/hooks approve` |
| `open-interpreter` | `$INTERPRETER_HOME/hooks.json` (default `~/.openinterpreter/hooks.json`; Codex-format) | `PreToolUse`, `UserPromptSubmit` | no | Codex-format nested hooks requiring interactive trust review (`/hooks`); `INTERPRETER_HOME` is used verbatim and `CODEX_HOME` is ignored; preserves foreign hooks/config and refuses malformed JSON, non-object `hooks`, non-array event values, or symlinked/non-regular files; `PreToolUse` sets `matcher:"*"` + `onFailure:"block"` (honored on current main; release 0.0.71 has no host fail-closed switch), posts tool name/command strings or arrays (`-lc` reduced)/path targets to `/decide`, prints nested `permissionDecision: deny` JSON on deny/hold/unreachable while printing `{}` on allow, and exits 2 with non-empty stderr on script/endpoint errors (script-level errors fail closed; host timeout/crash behavior is release-dependent); `UserPromptSubmit` blocks credential-shaped prompts with `decision:"block"` without echoing and fails open on outage by design; project `.openinterpreter` hooks require project trust and are not modified; shared `/etc/codex` system hooks are not claimed |
| `mimo` | `<config dir>/plugin/aperture-policy.ts` (default `~/.config/mimocode/plugin`; absolute `MIMOCODE_HOME` -> `<home>/config`, `XDG_CONFIG_HOME` / explicit absolute `MIMOCODE_CONFIG_DIR` aware) | `tool.execute.before`, `session.userQuery.pre` | no | TypeScript plugin auto-loaded by MiMo Code from the user config `plugin/` directory (trusted in-process code); preserves foreign plugin files and refuses symlinked/non-regular paths or a foreign `aperture-policy.ts`. `tool.execute.before` posts tool id/args (shell `-lc` arrays reduced, path/apply_patch targets) to `/decide`, sets `output.cancel` + `cancelReason` and throws on deny/hold/unreachable errors so external-plugin rejections fail the call (script catches all errors to fail closed); `session.userQuery.pre` posts visible user query text to `/scan-prompt`, cancels before each model step with `output.cancel`/`cancelReason` without echo on credential shapes, and fails open on outage/errors by design; `--pure`/`MIMOCODE_PURE` skips external plugins, Node builds and `MIMOCODE_ONLY_CONFIG_DIR_PLUGINS` only load plugins under `MIMOCODE_CONFIG_DIR`, file hooks under `hook(s)/` are not installed (fail-open/rollback/circuit-break), and project `.mimocode` plugins are not modified |
| `letta` | `~/.letta/settings.json` (absolute `LETTA_CONFIG_DIR` honored; relative path rejected by host) | `PreToolUse`, `UserPromptSubmit` | no | Marker-identified command hooks in user `settings.json`; upstream marks harness hooks deprecated (replacement Mods are not used: they fail open on handler errors and lack this synchronous prompt-submission gate); preserves foreign settings/hooks and creates a one-time `<settings>.aperture.bak`; refuses malformed JSON, non-object `hooks`, non-array `PreToolUse`/`UserPromptSubmit` values, or symlinked/non-regular files. `PreToolUse` sets matcher `*`, timeout 10000 ms, quiet true, extracts command strings or arrays (`-lc` reduced), `cmd` forms, `file_path`/`file_paths` targets and `ApplyPatch` file paths, posts to `/decide`, exits silently 0 on allow, writes deny/hold/unreachable reason to stderr and exits 2 (script/endpoint errors fail closed), while host timeout/crash/non-2 hook errors fail open; `UserPromptSubmit` posts visible prompt text to `/scan-prompt`, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design; project `.letta/settings.json` and `settings.local.json` require workspace trust and are not modified, but project `hooks.disabled: true` disables hooks; no managed scope is invented |
| `reasonix` | `<Reasonix home>/settings.json` (default `~/.reasonix/settings.json`; Windows `%APPDATA%/reasonix` with `%USERPROFILE%/AppData/Roaming/reasonix` fallback; expanded/absolute `REASONIX_HOME` override; `REASONIX_STATE_HOME` moves session state only) | `PreToolUse`, `UserPromptSubmit` | no | Upstream archived/discontinued (final v2.61.0, 2026-11-12). Marker-identified flat command hooks (`match`, `command`, `description`, `timeout`) in user `settings.json`; preserves foreign settings/hooks and creates a one-time `<settings>.aperture.bak`; refuses malformed JSON, non-object `hooks`, non-array `PreToolUse`/`UserPromptSubmit` values, or symlinked/non-regular files. `PreToolUse` sets `match: "*"` and timeout 5000 ms; marker-identified shell-safe base64-wrapped inline Python works in POSIX `sh` and Windows `cmd.exe`; reads `toolName`/`toolArgs` command strings or arrays (`-lc` reduced), `cmd` forms, and `path`/`file_paths`/`edits` targets, posts to `/decide`, exits silently 0 on allow, writes deny/hold/unreachable reasons to stderr and exits 2 (script/endpoint errors fail closed). Reasonix blocks on exit 2 for gating events and treats timeouts/spawn errors as blocking on gating events, while other non-2 exits including shell exit 127 (missing python/script) warn/pass. `UserPromptSubmit` posts prompt text to `/scan-prompt`, writes credential-shape patterns plus vault-push guidance to stderr without echoing the prompt and exits 2, and fails open on endpoint outage/errors by design. Project `.reasonix/settings.json` hooks require `reasonix trust` and are not modified; no managed scope is invented |
| `dsh` | `<DSH_HOME>/cordis.patch.yml` (default `~/.dsh/cordis.patch.yml`; `DSH_HOME` trimmed/tilde-expanded/relative-absolute) + `<DSH_HOME>/hooks/aperture-policy.mjs` | `tools/pre-execute`, `agent/pre-step` | no | Local Cordis ESM plugin loaded through a marker-managed `insert` row in the home patch (applies across profiles); preserves foreign YAML/comments/`!!js` expressions and creates one-time backups; refuses malformed YAML, non-array top-level patches, non-mapping patch entries, non-array insert values, conflicting `aperture-policy` rows/names, foreign plugin files, or symlinked/non-regular files/directories. Native plugin registers `tools/pre-execute` (PreToolUse) and `agent/pre-step` (UserPromptSubmit): `tools/pre-execute` extracts bash/pwsh/shell command strings or argv (`-c` reduced), `cmd` forms, and `path`/`file_paths`/`edits`/apply_patch targets, posts to `/decide`, delegates on allow, and returns `{kind:"deny",reason}` on deny/hold/unreachable (`hold` includes STEP_UP guidance; script/endpoint errors fail closed); host-level plugin load/missing-file/loader errors may leave the gate inactive (fail open; no host fail-closed switch is documented). `agent/pre-step` scans only direct human user messages (`source.kind:"user"`, text blocks only) via `/scan-prompt`, returns `{kind:"reject"}` on credential-shaped content without echoing it, and fails open on outage/errors by design. Profile patches, `--patch` overlays, and project configs are not modified |
| `paseo` | `<PASEO_HOME>/config.json` + `<PASEO_HOME>/hooks/aperture-policy/` (default `~/.paseo`; `PASEO_HOME` blank counts as unset, non-blank values expand `~/` and resolve relative paths) | `command.run.before`, `terminal.create.before`, `agent.permission.before`, `agent.message.before` (current main; v0.22.4 uses legacy `agent.permission_requested` and has no message hook) | no | Writes local Paseo directory plugin `<PASEO_HOME>/hooks/aperture-policy/{paseo-plugin.json,index.server.ts}` and a marker-managed `aperture-policy` directory-plugin entry in `<PASEO_HOME>/config.json`; sets `pluginsEnabled: true`, preserves foreign config/plugin entries, and creates one-time `config.json.aperture.bak`; refuses malformed JSON, unsupported version, non-object `plugins`/entries, conflicting `aperture-policy` entries, unexpected/foreign plugin files, or symlinked/non-regular files/directories. Restart the Paseo daemon to load the config source entry. Plugin requires Paseo `>=0.22.4`. `command.run.before` and `terminal.create.before` are waiting hooks (present in v0.22.4 and current main): they post Paseo workspace setup/teardown/port commands and terminal commands to `/decide` and throw on deny/hold/unreachable/errors so the operation fails closed; required-plugin load/crash failures stop the daemon. On current main, `agent.permission.before` is a decision hook for `tool`/`other` permission requests (allow auto-approves; deny/hold/unreachable deny with STEP_UP guidance; `plan`/`question`/`mode` passthrough; required plugin failures deny), and `agent.message.before` scans direct/queued human prompts (`source` `user` or `queue`) via `/scan-prompt`, denying credential-shaped prompts without echo and failing open on endpoint outage/errors by design (`agent` source skipped). On Paseo v0.22.4, which lacks `agent.message.before` and treats `agent.permission.before` as a notification, the plugin uses the legacy `agent.permission_requested` event plus SDK `respondToPermission` for permission-request gating and has no prompt-secret gate. Paseo is a wrapper harness: individual tool calls inside underlying agent CLIs stay with those agents and are not intercepted; only provider permission requests are gated. Project/profile configs are not modified; no managed scope is invented |
| `trae` | `${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json` (Codex-format) | `PreToolUse`, `UserPromptSubmit` | no | Codex-format nested hooks requiring interactive startup trust review (`/hooks`); preserves foreign hooks/config and refuses malformed JSON; `PreToolUse` sets `matcher:"*"` + `onFailure:"block"` (Codex-compatible; script exits 2 on endpoint errors; host timeout/crash fail-open limit unverified) and prints nested `permissionDecision: deny` JSON on deny/hold/unreachable while printing `{}` on allow; `UserPromptSubmit` blocks credential-shaped prompts with `decision:"block"` without echoing and fails open on outage by design; Trae IDE `~/.trae/hooks.json` and the IDE SQLCipher store are not managed/decoded |
| `jcode` | `$JCODE_HOME/config.toml` (default `~/.jcode/config.toml`) + `<jcode home>/hooks/aperture_pre_tool.py` | `pre_tool` | no | Marker-managed `[hooks] pre_tool` entry plus Python hook script; preserves foreign TOML and refuses malformed/ambiguous config or an existing foreign `pre_tool`; jcode executes hooks directly without a shell, passing `JCODE_HOOK_TOOL_NAME` and tool input JSON on stdin; script prints nested `permissionDecision: deny` JSON on deny/hold/unreachable and script-level errors fail closed, while host timeout/spawn/crash fails open by design; `JCODE_HOOK_PRE_TOOL` env override wins; no prompt-secret gate because jcode has no synchronous prompt-submission hook |
| `minimax` | `<data dir>/hooks.json` (default `~/.minimax/hooks.json`; `MINIMAX_DATA_DIR`/`MAVIS_DATA_DIR`/`MINIMAX_PROFILE` aware) + `<data dir>/hooks/aperture-decision-hook-{pre-tool,prompt}.py` | `PreToolUse`, `UserPromptSubmit` | no | Nested hook groups plus Python scripts; preserves foreign hooks/config and refuses malformed JSON or non-regular files; enables the top-level scope only when no foreign hooks are present (disabled scope with foreign hooks refused unchanged); PreToolUse prints nested `hookSpecificOutput.permissionDecision: deny` JSON on deny/hold/unreachable and script errors fail closed while host timeout/spawn/crash fails open by design; UserPromptSubmit blocks credential-shaped prompts with `decision: block` without echo and fails open on outage by design |
| `iflow` | `~/.iflow/settings.json` + `<config dir>/hooks/aperture-decision-hook-{pre-tool,prompt}.py` | `PreToolUse`, `UserPromptSubmit` | no | Nested matcher groups plus Python scripts; strict JSON only (comments refused rather than rewritten); preserves foreign settings/hooks and refuses malformed config, non-regular files, or foreign scripts. PreToolUse prints top-level `decision: block` plus nested `hookSpecificOutput.permissionDecision: deny` JSON (iFlow discards nested-only stdout JSON) on deny/hold/unreachable and stays silent on allow; script errors fail closed while host timeout/spawn/crash fails open by design. UserPromptSubmit blocks credential-shaped prompts with exit 2 + stderr reason without echo (interactive and headless paths both honor blocked/exit 2) and fails open on outage by design; project `.iflow/settings.json` hooks require workspace trust and are not modified |
| `freehand` | `$FREEHAND_HOME/config.json` (default `~/.freehand/config.json`) + `<config dir>/hooks/aperture-decision-hook-pre-bash.py` | `pre_bash` | no | User-only `hooks.pre_bash` entry plus Python script; strict JSON; preserves foreign settings and string/object/array hook entries (normalized to an array); refuses malformed config, non-regular files, or foreign scripts. `pre_bash` receives `{event,session,cwd,command}` on stdin (bash is the only tool; MCP calls run through bash), posts to `/decide`, writes deny/hold/unreachable reasons to stderr without echoing the command and exits 2; allow exits 0 silently. Freehand treats any non-zero exit, hook timeout, missing binary, hook crash, or runner error as a block, so pre-bash gating is fail-closed at host contract and script levels. No synchronous prompt-submit hook exists, so no prompt-secret gate is claimed; there is no project or managed config layer |
| `tau` | `$TAU_HOME/extensions/aperture-policy.py` (default `~/.tau/extensions/aperture-policy.py`) | `tool_call`, `input` | no | User extension Python file (executed in Tau's own Python process); preserves foreign extension files; refuses symlinked/non-regular paths or a foreign `aperture-policy.py`. `tool_call` posts tool name/arguments to `/decide`, returns `ToolCallHookResult(block=True, reason=...)` on deny/hold/unreachable errors, and stays silent on allow; Tau blocks tool_call handler exceptions fail-closed and the extension catches all errors to block. `input` posts `source=interactive` prompt text to `/scan-prompt`, consumes credential-shaped prompts with `InputHookResult(action="handled", message=...)` without echo and fails open on endpoint outage/errors by design; `source=extension` inputs are skipped, while Tau labels direct interactive/print/RPC prompts and subagent task prompts as interactive so delegated tasks can also be consumed if credential-shaped. Disabling the extension via `/extensions` or `TAU_DISABLED_EXTENSIONS` prevents loading; project extensions require trust and are not modified |
| `kimi` | `~/.kimi-code/config.toml` (`[[hooks]]`) | `PreToolUse`, `UserPromptSubmit` | no | exit 2 + stderr reason on deny/hold/unreachable; host timeout/crash is fail-open; UserPromptSubmit prompt-secret hook fails open on outage by design |
| `openclaw` | `~/.openclaw/extensions/aperture-policy/` | `before_tool_call`, `before_agent_run` | no | tool hook `block`/`blockReason` fails closed; prompt hook `outcome: block` fails open on outage and requires conversation-access approval; enable/reload when an allowlist is configured |
| `pi` | `~/.pi/agent/extensions/aperture-decision.js` | `tool_call`, `input` | no | extension `block`/`reason` on tool failures; `input` prompt-secret matches return `action: handled` with a warning and fail open on outage by design |
| `goose` | `~/.agents/plugins/aperture-policy/` | `PreToolUse` | no | hook plugin; exit 2 + stderr reason on deny/hold/unreachable with `on_failure: block`; host `UserPromptSubmit` is observation-only so prompt-secret blocking is unavailable |
| `droid` | `~/.factory/hooks.json` | `PreToolUse`, `UserPromptSubmit` | no | exit 2 + stderr reason; PreToolUse uses `onFailure: block`; shell-safe inline Python works with POSIX sh and Windows `cmd.exe`; UserPromptSubmit prompt-secret hook fails open on outage by design |
| `kiro` | `~/.kiro/hooks/aperture-policy.json` | `PreToolUse`, `UserPromptSubmit` | no | exit 2 + stderr reason; shell-safe inline Python works with POSIX sh and Windows `cmd.exe`; PreToolUse fails closed on errors, UserPromptSubmit prompt-secret hook fails open on outage by design |
| `openhands` | `~/.openhands/hooks.json` | `PreToolUse`, `UserPromptSubmit` | no | exit 2 + stderr reason; shell-safe inline Python works with POSIX sh and Windows `cmd.exe`; preserves foreign hooks and snake_case/PascalCase/Claude-wrapper layout; PreToolUse fails closed on errors, UserPromptSubmit prompt-secret hook fails open on outage by design |
| `amp` | `~/.config/amp/plugins/aperture-policy.ts` | `tool.call`, `agent.start` | no | TypeScript plugin executed by Bun; reload configuration after install/removal; `tool.call` returns `reject-and-continue` on deny/hold/unreachable (fail closed); `agent.start` scans prompts, cancels the turn with `ctx.thread.cancel()` on credential-shaped content, and fails open on outage by design |
| `kilo` | `~/.config/kilo/plugin/aperture-policy.ts` | `tool.execute.before` | no | TypeScript plugin auto-loaded by Kilo CLI and VS Code extension via Bun; hook throws on deny/hold/unreachable (fail closed); host `chat.message` cannot reliably block prompts, so no prompt-secret gate is claimed |

Managed paths by OS are declared in the adapter registry and are reported by
`hooks status --scope managed` (seven adapters, ten managed-capable surfaces
because Claude covers Claude Code, Claude Desktop, and Cowork, and Copilot
covers CLI and VS Code). OpenCode, Cline, Kimi, OpenClaw, Pi,
Goose, Droid, Kiro, OpenHands, Amp, Kilo, Cline IDE, Crush, Auggie, Devin,
Junie, Grok Build, Antigravity, Muse Code, Hermes, ZCode, Vibe, CodeBuddy,
CodeWhale, Trae CLI, jcode, MiniMax Code, iFlow CLI, Freehand, Tau, Open
Interpreter, MiMo Code, Letta Code, Reasonix, DeepSeek Harness, Paseo, Qoder, and omp intentionally do not invent a managed path; use
their documented user configuration or staging mechanism.

Plugin/extension adapters (`amp`, `kilo`, `openclaw`, `pi`, `goose`) use their
plugin directory as the `--settings` path and load the token file at execution time.
The Kimi adapter owns only its marked `[[hooks]]` block in `config.toml`, and
the CodeWhale adapter owns only its marked `[hooks]`/`[[hooks.hooks]]` block
in CodeWhale's `config.toml`, preserving foreign TOML content; the Trae CLI
adapter owns only marker-identified entries in its Codex-format `hooks.json`,
preserving foreign hooks; the jcode adapter owns only its marker-managed
`[hooks] pre_tool` entry in `config.toml` plus `hooks/aperture_pre_tool.py`,
preserving foreign TOML/hooks; the MiniMax Code adapter owns only
marker-identified entries in `hooks.json` plus two scripts under `hooks/`,
preserving foreign hooks/config; the iFlow CLI adapter owns only
marker-identified matcher groups in `~/.iflow/settings.json` plus two scripts
under `<config dir>/hooks/`, preserving foreign settings/hooks; the Freehand
adapter owns only its marker-identified `hooks.pre_bash` entry in
`$FREEHAND_HOME/config.json` plus one script under `<config dir>/hooks/`,
preserving foreign settings/hooks; the Tau adapter owns only
`$TAU_HOME/extensions/aperture-policy.py`, preserving foreign extension files; the Open Interpreter adapter owns only
marker-identified entries in `$INTERPRETER_HOME/hooks.json`, preserving foreign
hooks/config; the MiMo Code adapter owns only
`<config dir>/plugin/aperture-policy.ts`, preserving foreign plugin files; the
Letta Code adapter owns only marker-identified entries in user
`settings.json`, preserving foreign settings/hooks; the Reasonix adapter owns
only marker-identified flat entries in `<Reasonix home>/settings.json`,
preserving foreign settings/hooks; the DeepSeek Harness adapter owns only a
marker-managed insert row in `<DSH_HOME>/cordis.patch.yml` plus
`<DSH_HOME>/hooks/aperture-policy.mjs`, preserving foreign YAML/comments; the Paseo adapter owns only
`<PASEO_HOME>/hooks/aperture-policy/` and the marker-managed `aperture-policy`
entry in `<PASEO_HOME>/config.json`, preserving foreign config/plugin entries;
the Goose adapter owns
`plugin.json` and `hooks/hooks.json`; malformed or foreign managed artifacts
are refused.

## Host trust and limits

- Codex user hooks require interactive hook trust review (`/hooks`) after
  changes; managed system hooks are trusted by policy (onFailure:block).
- Claude Code project/local hooks require workspace trust; managed delivery
  depends on the active policy tier. PreToolUse sets `onFailure: "block"` so
  hook failures/timeouts deny the tool call rather than silently allowing it;
  UserPromptSubmit intentionally remains fail-open on endpoint outage. The
  same `claude` adapter covers Claude Desktop and Cowork: user-scope
  `~/.claude/settings.json` hooks apply to Claude Code and the Desktop Code
  tab, while managed `managed-settings.d/aperture.json` hooks are read by
  Claude Code, Desktop tasks/chats/local Code sessions, and local Cowork
  sessions. Device managed settings are not read by full-VM-sandbox or remote
  Cowork sessions; the first prompt's title-generation request bypasses hooks;
  GUI bash tool names use `mcp__workspace__bash`; and `PreToolUse` denials
  remain subject to Claude's documented hook-failure behavior unless
  `onFailure: block` is honored. Managed `claude` installs add
  `parentSettingsBehavior: "merge"` when absent so Claude Desktop's parent
  policy is merged rather than ignored once the device has Claude Code
  managed settings; deployments should still verify their organization's
  managed-source precedence.
- Cursor project hooks require workspace trust; managed policy requires the
  corresponding enterprise/team configuration. Cursor CLI (`cursor-agent`)
  reads the same user hooks file and project `.cursor/hooks.json` as the IDE;
  headless `-p` runs currently skip `beforeSubmitPrompt`, so prompt-secret
  prevention is not guaranteed there. Some CLI releases have reported
  user-level hook loading gaps, so verify hook execution in the host's hook
  log before relying on it for pre-action enforcement.
- Gemini CLI hook crashes/timeouts are fail-open in the host; the generated
  script exits 2 on reachable errors, but host-level termination remains a
  documented limit.
- Qwen Code may fail-open on hook timeout/crash depending on host version;
  malformed config is never rewritten.
- Kimi Code CLI hook timeouts/crashes are fail-open in the host; the generated
  PreToolUse script exits 2 on reachable deny/hold/unreachable errors, while
  the UserPromptSubmit prompt-secret hook stays fail-open on outage by design.
- Cline CLI (`~/.cline/hooks/PreToolUse.sh`/`UserPromptSubmit.sh`) and Cline
  IDE extension (`~/Documents/Cline/Hooks/PreToolUse`/`UserPromptSubmit`, no
  extensions, executable; enable Hooks in Cline settings) file hooks require
  `python3`; output is `cancel`/`errorMessage` JSON. PreToolUse failures
  return a blocking error; UserPromptSubmit prompt checks fail open on outage
  by design. A foreign script at either path blocks install/uninstall rather
  than partially rewriting hooks. Cline reports IDE extension hooks as
  Unix/macOS only; Windows hooks are unsupported by the host.
- oh-my-pi (omp) loads user hook factories from
  `<agentDir>/hooks/pre/*.{ts,js}` (default `~/.omp/agent`; named profiles via
  `OMP_PROFILE`/`PI_PROFILE`, or `PI_CODING_AGENT_DIR` override). The adapter
  writes `aperture-decision.js` there, refusing to overwrite or remove a
  foreign file. `tool_call` returns `{ block: true, reason }` on deny/hold or
  endpoint failure, and the host also fails closed when a tool_call handler
  throws. `input` runs at interactive/RPC submission ingress: credential-shaped
  prompts consume the submission with `{ handled: true }` and a warning, and
  endpoint outage fails open by design. omp explicitly excludes print and ACP
  input from `input` interception; the `tool_call` gate still applies to tools
  in those modes.
- jcode reads lifecycle hooks from the `[hooks]` table in
  `$JCODE_HOME/config.toml` (default `~/.jcode/config.toml`). The adapter owns
  a marker-managed `pre_tool` entry and writes the Python hook script at
  `<jcode home>/hooks/aperture_pre_tool.py`; it preserves foreign TOML/other
  hook keys, refuses malformed/ambiguous config, malformed marker blocks, or an
  existing foreign `pre_tool` key instead of overwriting it. jcode parses hook
  commands shell-style and executes them directly without a shell; the
  configured command is `python3 "<script path>"`. `pre_tool` receives
  `JCODE_HOOK_TOOL_NAME` plus the full tool input JSON on stdin (and the
  truncated `JCODE_HOOK_TOOL_INPUT` env mirror). On deny/hold or endpoint
  failure the script prints nested
  `hookSpecificOutput.permissionDecision: "deny"` JSON and exits 0 (script
  exceptions are caught and also deny). On allow it stays silent. jcode's host
  contract is deliberately fail-open for hook timeouts, spawn failures, and
  unexpected exits; because jcode offers no fail-closed hook setting, those
  host-level failures remain a documented limit even though the generated
  script fails closed for its own errors. `JCODE_HOOK_PRE_TOOL` always wins
  over config and an empty value disables the hook. jcode exposes no
  synchronous prompt-submission hook (its `turn_start`/`turn_end` and
  `post_tool` hooks are observers, while `pre_tool_transform` and
  `post_tool_feedback` only transform tool interactions), so no
  prompt-secret prevention gate is claimed for jcode.
- MiniMax Code reads user hooks from `<data dir>/hooks.json` (default
  `~/.minimax/hooks.json`; `MINIMAX_DATA_DIR`, `MAVIS_DATA_DIR`, and
  `MINIMAX_PROFILE` are respected). The adapter writes marker-identified
  `PreToolUse` and `UserPromptSubmit` groups plus
  `<data dir>/hooks/aperture-decision-hook-pre-tool.py` and
  `aperture-decision-hook-prompt.py`. It preserves foreign hooks/config,
  refuses malformed JSON or non-regular files, and refuses to overwrite or
  remove foreign scripts. MiniMax only executes user hooks when top-level
  `enabled` is `true`; the adapter enables the scope when no foreign hooks are
  present, and refuses a disabled scope that contains foreign hooks rather
  than silently activating them. `PreToolUse` reads
  `tool_name`/`tool_input`/`tool_use_id` from stdin (and handles command arrays
  and `path`/`paths` targets), posts to `/decide`, prints nested
  `hookSpecificOutput.permissionDecision: "deny"` JSON on deny/hold or
  endpoint failure, and stays silent on allow; script-level exceptions also
  print deny. `UserPromptSubmit` reads `prompt`, posts to `/scan-prompt`, and
  prints top-level `{"decision":"block","reason":...}` without echoing the
  prompt on credential-shaped content, failing open on endpoint outage by
  design. MiniMax's host contract fails open on hook timeouts, spawn failures,
  crashes, and invalid output, and offers no fail-closed host setting, so those
  host-level failures remain a documented limit even though the PreToolUse
  script fails closed for its own caught errors. Handler timeout is 10 seconds
  (the host maximum). Project `.minimax/hooks.json` entries use a separate
  enablement scope and are not modified by this adapter; no managed scope is
  claimed. Windows paths and shell execution remain unverified.
- iFlow CLI reads user hooks from `~/.iflow/settings.json` (`hooks` key with
  matcher groups and `type: "command"` handlers; strict JSON only: comments
  and trailing commas are refused rather than rewritten). The adapter writes
  marker-identified `PreToolUse` and `UserPromptSubmit` groups plus
  `<config dir>/hooks/aperture-decision-hook-pre-tool.py` and
  `aperture-decision-hook-prompt.py`, preserving foreign settings and hooks,
  and refusing malformed JSON, non-regular files, or foreign scripts.
  `PreToolUse` reads `tool_name`/`tool_input` from stdin (handling command
  arrays and `file_path`/`absolute_path`/`path`/`paths` targets), posts to
  `/decide`, and on deny/hold or endpoint failure prints both top-level
  `{"decision":"block","reason":...}` and nested
  `hookSpecificOutput.permissionDecision: "deny"` JSON; iFlow's hook output
  parser only retains `hookSpecificOutput` when top-level
  `decision`/`reason` is present, so both are emitted. On allow it stays
  silent. Script-level exceptions print deny JSON; iFlow's host contract
  treats hook timeouts, spawn failures, crashes, and non-2 exit codes as
  fail-open and offers no fail-closed setting, so those host-level failures
  remain a documented limit. `UserPromptSubmit` reads `prompt`, posts to
  `/scan-prompt`, and on credential-shaped content writes a reason naming the
  matched patterns to stderr (never echoing the prompt) and exits 2, which
  blocks both interactive and headless (`-p`) prompt paths without JSON; on
  endpoint outage it stays silent and exits 0 by design. Project
  `.iflow/settings.json` hooks are filtered by iFlow's workspace trust gate
  and are not modified by the adapter; `IFLOW_HOME` relocates session data,
  while the current host hook loader still reads `~/.iflow/settings.json`.
  Handler timeout is 10 seconds. Windows paths and shell execution remain
  unverified.
- Freehand reads user-only hooks from `$FREEHAND_HOME/config.json` (default
  `~/.freehand/config.json`; strict JSON only; there is no project or
  managed config layer, and invalid JSON stops the host at startup). The
  adapter writes a marker-identified `hooks.pre_bash` entry plus
  `<config dir>/hooks/aperture-decision-hook-pre-bash.py`, preserves foreign
  settings/hooks, normalizes existing string/object `pre_bash` entries into
  an array without altering them, and refuses malformed config/non-regular
  files/foreign scripts. `pre_bash` receives
  `{ "event": "pre_bash", "session": ..., "cwd": ..., "command": ... }` on
  stdin (bash is the only tool; MCP calls also run through bash and are seen
  by this gate), posts to `/decide`, writes a reason naming the rule/hold/fail
  state to stderr without echoing the command, and exits 2 on deny/hold or
  endpoint failure; on allow it exits 0 silently. Freehand blocks the command
  on any non-zero hook exit and also fails closed on hook timeout (default 15
  s, clamped to 1-120 s; configured here as `timeout_s: 10`), missing binary,
  spawn/runner error, and hook-process crash, so enforcement is fail-closed at
  both host-contract and script levels. Freehand exposes no synchronous prompt-submission
  hook, so no prompt-secret prevention gate is claimed. Windows support runs
  through WSL/Git Bash and remains unverified.
- Tau loads user extensions from `$TAU_HOME/extensions/*.py` (default
  `~/.tau/extensions`; `TAU_HOME` supports leading `~` and must be absolute).
  The adapter writes `aperture-policy.py`, preserving foreign extension files
  and refusing symlinked/non-regular paths or a foreign `aperture-policy.py`
  without the Aperture marker. The extension runs in Tau's own Python process
  and registers `tool_call` and `input` hooks. `tool_call` reads
  `event.tool_name`/`event.arguments` (command arrays reduced for `-lc`
  forms; `file_path`/`filePath`/`absolute_path`/`path`/`paths` targets),
  posts to `/decide`, and returns `ToolCallHookResult(block=True, reason=...)`
  on deny/hold or endpoint failure while returning no opinion on allow. Tau's
  host contract blocks the tool when a `tool_call` handler raises, and the
  generated handler catches all errors to return an explicit deny reason, so
  tool gating is fail-closed at both host and script levels. `input` reads
  `event.text`/`event.source`, skips `source="extension"`, posts interactive
  prompt text to `/scan-prompt`, and on credential-shaped content returns
  `InputHookResult(action="handled", message=...)`, consuming the prompt
  before any run and showing only the pattern/vault reason (never the
  prompt); endpoint outage or handler failure fails open by design. Tau
  labels direct TUI/print/RPC prompts and subagent task prompts as
  `source="interactive"`, so a credential-shaped delegated subagent task can
  also be consumed; parser-side prompt scanning excludes subagent sessions.
  Disabling the extension via `/extensions`, `--disable-extension`, or
  `TAU_DISABLED_EXTENSIONS` prevents hooks from loading; project extensions
  require project trust plus `--project-extensions` and are not modified by
  this adapter. No managed scope is invented. Windows paths are unverified.
- Open Interpreter reads Codex-format hooks from
  `$INTERPRETER_HOME/hooks.json` (default `~/.openinterpreter/hooks.json`;
  `INTERPRETER_HOME` is used verbatim without tilde expansion and `CODEX_HOME` is
  deliberately ignored). Hooks are enabled by default (`[features] hooks =
  true`), and non-managed command hooks require interactive trust review via
  `/hooks`; changed hook definitions need review again. The adapter preserves
  foreign hooks/config and refuses malformed JSON, non-object `hooks`,
  non-array event values, or symlinked/non-regular files. `PreToolUse` uses
  matcher `*`, timeout 10s, and `onFailure: "block"` (honored on current main;
  release 0.0.71 has no host fail-closed switch). It reads
  `tool_name`/`tool_input` (command strings or arrays with shell `-lc` reduced
  to the script, `cmd` forms, and path targets), posts to `/decide`, prints
  nested `hookSpecificOutput.permissionDecision: "deny"` JSON on deny/hold or
  endpoint failure while printing `{}` on allow, and exits 2 with non-empty
  stderr on script/endpoint errors so reachable/script-level failures block.
  Host timeout/crash behavior is release-dependent: fail-open on 0.0.71 and
  fail-closed where `onFailure: "block"` is honored. `UserPromptSubmit` scans
  prompt text for credential shapes, blocks with `decision: "block"` and a
  reason without echoing it, and intentionally fails open on endpoint outage.
  Project `.openinterpreter/config.toml`/`hooks.json` require project trust
  and are not modified. System `/etc/codex` hooks are inherited by the host
  but shared with Codex and are not modified or claimed as a managed scope.
  Windows paths are unverified.
- MiMo Code auto-loads user plugins from `<config dir>/plugin(s)/*.{ts,js}`
  (default config dir `~/.config/mimocode`; absolute `MIMOCODE_HOME` resolves
  to `<home>/config`; `XDG_CONFIG_HOME` and an explicit absolute
  `MIMOCODE_CONFIG_DIR` are respected). The adapter writes
  `plugin/aperture-policy.ts`, preserving foreign plugin files and refusing
  symlinked/non-regular paths or a foreign `aperture-policy.ts`. Plugins are
  trusted in-process code; the host skips external plugins under
  `--pure`/`MIMOCODE_PURE`, and Node builds or
  `MIMOCODE_ONLY_CONFIG_DIR_PLUGINS` only load plugins under
  `MIMOCODE_CONFIG_DIR`. The plugin registers `tool.execute.before` and
  `session.userQuery.pre`. `tool.execute.before` reads
  `input.tool`/`output.args` (shell command strings or arrays with `-lc`
  reduced, `cmd` forms, path targets, and `apply_patch` file paths), posts to
  `/decide`, stays silent on allow, and on deny/hold or endpoint failure sets
  `output.cancel`/`cancelReason` and throws; the script catches all errors to
  fail closed, and MiMo fails the tool call when an external plugin handler
  rejects. `session.userQuery.pre` reads `input.query`, posts visible user
  query text to `/scan-prompt`, and on credential-shaped content sets
  `output.cancel`/`cancelReason` (pattern names plus vault-push guidance,
  never the prompt text) before the model step; endpoint outage or handler
  failure fails open by design. MiMo file hooks under `hook(s)/` are
  intentionally not installed because they roll back and fail open on errors
  with a circuit breaker. Project `.mimocode` plugins are not modified and no
  managed scope is invented. Windows paths are unverified.
- Letta Code reads user hooks from `~/.letta/settings.json` (absolute
  `LETTA_CONFIG_DIR` relocates the config dir; a relative value is rejected by
  the host). Upstream marks harness hooks deprecated but current hosts still
  load them; the replacement Mods are not used because mod handlers fail open
  and do not provide this synchronous prompt-submission gate. The adapter
  preserves foreign settings/hooks and refuses malformed JSON, non-object
  `hooks`, non-array `PreToolUse`/`UserPromptSubmit` values, or
  symlinked/non-regular files. `PreToolUse` registers matcher `*` with
  `timeout: 10000` (milliseconds) and `quiet: true`, reads
  `tool_name`/`tool_input` (command strings or arrays with shell `-lc` reduced,
  `cmd` forms, `file_path`/`file_paths` targets, and `ApplyPatch` file paths),
  posts to `/decide`, exits silently 0 on allow, and writes the deny/hold or
  endpoint-unreachable reason to stderr and exits 2. The script catches all
  errors to fail closed, and Letta treats exit 2 as blocking; host timeout,
  crash, or other non-2 exits fail open, and a project `.letta/settings.json`
  or `.letta/settings.local.json` with `hooks.disabled: true` disables hooks.
  Project settings require workspace trust and are not modified.
  `UserPromptSubmit` posts visible prompt text to `/scan-prompt`, writes
  credential-shape patterns plus vault-push guidance to stderr without echoing
  the prompt, exits 2, and fails open on endpoint outage/errors by design.
  Existing Letta Code sessions may need a restart to reload `settings.json`.
  Letta Cloud/API conversations and the client-side memory-reflection
  transcripts cache are not decoded. No managed scope is invented. Windows
  paths are unverified.
- Reasonix (archived/discontinued upstream, final v2.61.0) reads flat user
  hooks from `<Reasonix home>/settings.json` (`REASONIX_HOME`
  expanded/absolute override; Unix default `~/.reasonix`, Windows default
  `%APPDATA%/reasonix` with a `%USERPROFILE%/AppData/Roaming/reasonix`
  fallback; `REASONIX_STATE_HOME` moves runtime state only and never global
  settings). The adapter preserves foreign settings/hooks, creates a one-time
  `<settings>.aperture.bak`, and refuses malformed JSON, non-object `hooks`,
  non-array `PreToolUse`/`UserPromptSubmit` values, or symlinked/non-regular
  files. Entries use Reasonix's flat native schema (`match`, `command`,
  `description`, `timeout`) with no nested `hooks` array and no `matcher`
  field. `PreToolUse` registers `match: "*"`, timeout 5000 ms, and
  marker-identified base64-wrapped inline Python that runs under POSIX `sh`
  and Windows `cmd.exe`; it reads `toolName`/`toolArgs` (command strings or
  argv with `-lc` reduced, `cmd` forms, and `path`/`file_paths`/`edits`
  targets), posts to `/decide`, exits silently 0 on allow, and writes the
  deny/hold or endpoint-unreachable reason to stderr followed by exit 2
  (script/endpoint errors fail closed). Reasonix treats exit 2 as blocking for
  `PreToolUse`/`UserPromptSubmit` and treats timeouts and spawn errors as
  blocking on those gating events, but other non-2 exits — including shell
  exit 127 from a missing python/script — warn and pass, so host-level
  missing-runtime failures are fail-open. `UserPromptSubmit` posts prompt
  text to `/scan-prompt`, writes credential-shape patterns plus vault-push
  guidance to stderr without echoing the prompt and exits 2, and fails open on
  endpoint outage/errors by design. Project `.reasonix/settings.json` hooks
  require `reasonix trust` approval and are not modified. No managed scope is
  invented. Windows paths are unverified.
- DeepSeek Harness (`dsh`) is configured through Cordis profiles and YAML
  patch layers. The adapter writes a marker-managed insert row in the
  home-level patch `<DSH_HOME>/cordis.patch.yml` (`DSH_HOME` trimmed,
  tilde-expanded, and relative paths absolutized; default `~/.dsh` on every
  platform; the home patch applies across profiles) that mounts the local
  Cordis ESM plugin `<DSH_HOME>/hooks/aperture-policy.mjs`. It preserves
  foreign YAML, comments, and `!!js` expressions and creates one-time backups;
  malformed YAML, non-array top-level patches, non-mapping patch entries,
  non-array `insert` values, conflicting `aperture-policy` rows or plugin
  names, foreign plugin files, and symlinked/non-regular files or directories
  are refused. The in-process plugin runs with the daemon user's privileges
  and registers `tools/pre-execute` and `agent/pre-step`. `tools/pre-execute`
  reads `exec.name`/`exec.arguments` (bash/pwsh/shell command strings or argv
  with `-c` reduced, `cmd` forms, `path`/`file_paths`/`edits`/apply_patch
  targets), posts to `/decide`, calls `next()` on allow, and returns a
  `{kind:"deny",reason}` decision on deny/hold/unreachable; holds include
  STEP_UP guidance, and script/endpoint errors fail closed. Host-level plugin
  load, missing-file, or loader errors may leave the gate inactive (fail
  open), because DSH documents no host-level fail-closed switch.
  `agent/pre-step` scans only direct human user messages (`source.kind:"user"`,
  text blocks only), posts prompt text to `/scan-prompt`, returns
  `{kind:"reject"}` for credential-shaped content without echoing it, and
  fails open on endpoint outage/errors by design. Profile patches, `--patch`
  overlays, and project configs are not modified. No managed scope is
  invented. Windows paths are unverified.
- Paseo is a wrapper harness that launches and supervises other coding agents;
  it has no per-tool-call hook, so underlying agent CLI tools still need that
  agent's own Aperture adapter. The adapter writes a local directory plugin
  `<PASEO_HOME>/hooks/aperture-policy/` (`paseo-plugin.json` plus marker-
  identified `index.server.ts`) and a marker-managed `aperture-policy`
  directory-plugin entry in `<PASEO_HOME>/config.json` (`PASEO_HOME` blank
  counts as unset, non-blank values expand `~/` and resolve relative paths,
  default `~/.paseo` on every platform). It sets `pluginsEnabled: true`,
  preserves foreign config and plugin entries, and creates a one-time
  `config.json.aperture.bak`; malformed JSON, unsupported version, non-object
  `plugins`/entries, conflicting `aperture-policy` entries, unexpected or
  foreign plugin files, and symlinked/non-regular files or directories are
  refused. Paseo does not reload plugin source entries from manual config
  edits, so restart the daemon after installing or removing the hook.
  Uninstall removes only the Aperture entry/files and leaves `pluginsEnabled`
  as-is. The
  plugin declares Paseo `>=0.22.4`. On v0.22.4 and current main it registers
  waiting hooks `command.run.before` and `terminal.create.before`, posting
  Paseo workspace setup/teardown/port and terminal commands to `/decide` and
  throwing on deny/hold/unreachable/errors; waiting hook failures fail the
  operation, and because the configured plugin is `required: true`, plugin
  load failures or unexpected exits stop the daemon rather than continuing
  unguarded. On current main (decision-hook API), `agent.permission.before`
  gates `tool`/`other` permission requests (allow auto-approves; deny/hold/
  unreachable deny with STEP_UP guidance; `plan`/`question`/`mode` pass
  through unchanged) and `agent.message.before` scans direct and queued human
  prompts (`source` `user` or `queue`) through `/scan-prompt`, denying
  credential-shaped prompts without echo and failing open on endpoint outage
  or errors by design (`agent` source is skipped). Paseo v0.22.4 lacks
  `agent.message.before` and treats `agent.permission.before` as a
  notification, so the plugin falls back to the legacy
  `agent.permission_requested` event and SDK `respondToPermission` for
  permission-request gating (host does not await the handler; a failure leaves
  the request pending for a human) and provides no prompt-secret gate on that
  release. Only provider permission requests are visible; plan/question/mode
  requests and tools the underlying agent runs without a permission request
  are not gated. No managed scope is invented. Windows paths are unverified.
- Trae CLI reads Codex-format hooks from
  `${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json` (`TRAECLI_HOME`
  relocates the `cli` directory directly; `TRAE_HOME` relocates the Trae home
  with `cli/` beneath it). The adapter preserves foreign hooks and config,
  refuses malformed JSON, and marker-identifies its own entries. Trae CLI
  requires interactive trust review at startup (`/hooks`); changed hook
  definitions may need review again. `PreToolUse` uses matcher `*` and sets
  `onFailure: "block"` (Codex-compatible), reads the `tool_name`/`tool_input`
  stdin payload (joining command arrays and extracting path targets), prints
  nested `hookSpecificOutput.permissionDecision: "deny"` JSON on deny/hold or
  endpoint failure while printing `{}` on allow, and exits 2 on script or
  endpoint errors so reachable failures block. Trae CLI's host-level handling
  of hook timeouts/crashes beyond that is unverified and may fail open.
  `UserPromptSubmit` scans the prompt for credential shapes, blocks with
  `decision: "block"` and a reason without echoing it, and intentionally fails
  open on endpoint outage. Trae CLI is a separate surface from Trae IDE:
  Trae IDE's `~/.trae/hooks.json` is not managed by this adapter, and both the
  IDE hooks file and its SQLCipher chat store are outside scope.
- CodeWhale reads lifecycle hooks from the `[hooks]` table and
  `[[hooks.hooks]]` entries in its user-global `config.toml` (resolved from
  `CODEWHALE_HOME`, `CODEWHALE_CONFIG_PATH`/`DEEPSEEK_CONFIG_PATH`, or the
  `~/.codewhale` primary with a legacy `~/.deepseek/config.toml` fallback when
  the primary is absent). The adapter owns a marked block, preserves foreign
  TOML, refuses malformed/ambiguous `hooks` definitions (including inline and
  top-level forms), and sets `[hooks].enabled = true` when needed.
  `tool_call_before` receives `DEEPSEEK_TOOL_NAME` and
  `DEEPSEEK_TOOL_ARGS` in the environment, parses the argument preview, and
  prints `{ "decision": "deny", "reason": ... }` on deny/hold or endpoint
  failure while staying silent on allow; the entry sets `background = false`
  and `continue_on_error = false` so host timeouts and spawn failures also
  deny. `message_submit` receives `{ "event": "message_submit", "text": ... }`
  on stdin, scans credential shapes, and on a hold prints a structured
  `{ "reason": ... }` stdout document and exits 2 without echoing the prompt;
  endpoint outage and other failures fail open by design. Operator hooks fire
  only in the interactive TUI, Runtime API threads (`tool_call_before`), ACP
  foreground sessions (`tool_call_before`), and `codewhale exec --hooks`
  (`tool_call_before` and `shell_env`, so our prompt gate does not fire there);
  operator `tool_call_before` never sees sub-agent tool calls, and Fleet worker
  subprocesses run no operator hooks. Project `.codewhale/hooks.toml` entries
  require workspace trust and exact-byte `/hooks approve`. The generated
  command follows the same marked inline-Python shell pattern as Kimi/Vibe;
  `sh -c` is used on Unix and `cmd /C` on Windows, so Windows hook execution
  is unverified.
- Qoder CLI reads hooks from the `hooks` key in `~/.qoder/settings.json`
  (`QODER_CONFIG_DIR` relocates the config directory) using Claude-Code-shaped
  nested `matcher` + `hooks[]` groups. The adapter preserves foreign
  settings/hooks and refuses malformed JSON. `PreToolUse` emits nested
  `hookSpecificOutput.permissionDecision: "deny"` JSON on deny/hold or
  endpoint failure and stays silent on allow. `UserPromptSubmit` blocks
  credential-shaped prompts with exit 2 and a stderr reason (no prompt echo)
  and intentionally fails open on endpoint outage; host script errors fail
  open. `timeout` is seconds. Project/local `.qoder` settings and hooks require
  folder trust and are not modified by the adapter.
- CodeBuddy Code reads hooks from the `hooks` key in
  `~/.codebuddy/settings.json` (`CODEBUDDY_CONFIG_DIR` relocates the config
  directory) in the Claude-Code-shaped nested `matcher` + `hooks[]` format.
  The adapter preserves foreign settings/hooks and refuses malformed JSON.
  `PreToolUse` prints nested `hookSpecificOutput.permissionDecision: "deny"`
  JSON on deny/hold or endpoint failure and stays silent on allow (printing
  `allow` would bypass CodeBuddy's permission prompt); `timeout` is seconds.
  `UserPromptSubmit` blocks credential-shaped prompts with
  `continue: false`/`stopReason` without echoing them and intentionally fails
  open on endpoint outage. Host script crashes/timeouts fail open (no native
  fail-closed switch); project/local `.codebuddy` settings and hooks require
  folder trust and are not modified by the adapter.
- Mistral Vibe reads user hooks from `~/.vibe/hooks.toml` (`VIBE_HOME`
  relocates the file). The adapter owns a marked `[[hooks]]` block and
  preserves foreign TOML/comments; malformed marker blocks are refused. Vibe
  hooks respond via exit 0 + JSON on stdout: flat `decision: deny` with
  `reason`. `pre_tool` runs for all tools (`match = "*"`), sets
  `strict = true` so host parse/runtime failures also deny, and emits deny JSON
  on deny/hold or endpoint failure. `pre_agent` matches `main`, scans `prompt`
  for credential shapes, blocks with deny JSON without echoing the prompt, and
  intentionally fails open on endpoint outage (`strict = false`). Project
  `.vibe/hooks.toml` hooks load only in trusted folders; the adapter manages
  only the user file. Vibe treats non-zero exits as hook failures, not denies.
- ZCode reads user hooks from `hooks.events` in `~/.zcode/cli/config.json`
  (the adapter sets `hooks.enabled: true` and preserves foreign settings,
  matcher groups, events, and entries; malformed JSON or malformed
  `hooks`/`events` shapes are refused). Generated hooks use `type: "process"`
  with `command: "python3"` and `args: ["-c", script]`, avoiding shell quoting
  and Windows shell differences. PreToolUse sets `onError: "deny"`, accepts
  camelCase and snake_case stdin aliases (`tool_name`/`toolName`,
  `tool_input`/`toolInput`), and prints nested
  `hookSpecificOutput.permissionDecision: "deny"` JSON on deny/hold or
  endpoint failure. UserPromptSubmit scans `prompt`, blocks with
  `decision: "block"` without echoing secrets, and intentionally fails open on
  endpoint outage. Project hooks declared in `zcode.json` or
  `.zcode/config.json` are untrusted until reviewed with `zcode hooks trust`;
  the adapter only manages the user config.
- Hermes reads shell hooks from the `hooks` block in
  `~/.hermes/config.yaml` (CLI, Gateway, Desktop/TUI/dashboard chat). The
  adapter preserves foreign YAML keys, hook events, and entries; malformed YAML
  or malformed `hooks`/event structures are refused. Commands run through
  `shlex.split` (`shell=False`), so the generated command stays single-line
  base64-wrapped Python. `pre_tool_call` sets `fail_closed: true`, prints Hermes
  `action: block` JSON on deny/hold/reachable errors, and stays silent on
  allow. `pre_llm_call` scans `extra.user_message`, blocks credential-shaped
  prompts without echoing them, and fails open on outage by design. Hermes
  requires per-(event, command) consent on first use unless `hooks_auto_accept`
  is enabled; the adapter leaves that setting unchanged.
- Muse Code reads nested Claude-style hooks from user settings
  `~/.config/muse/settings.json` under `hooks.PreToolUse` and
  `hooks.UserPromptSubmit` (the settings file requires `schema_version: 1`;
  the adapter preserves existing settings and adds `schema_version: 1` when
  absent, refusing non-numeric values). Project `.muse/hooks.json` and managed
  files can add more. PreToolUse prints `decision: block` JSON on
  deny/hold/unreachable (and on reachable script errors) while staying silent
  on allow; UserPromptSubmit scans `prompt`, blocks credential-shaped content
  without echoing it, and intentionally fails open on outage. Host hook
  timeout/crash remains a documented fail-open limit. Foreign settings/hooks
  are preserved; malformed JSON is refused.
- Antigravity App/CLI/IDE share global hooks in
  `~/.gemini/config/hooks.json` (workspace `.agents/hooks.json` and plugin hooks
  can add more). The adapter owns only the named `aperture-policy` group and
  preserves foreign groups. PreToolUse prints `allow`/`ask`/`deny` JSON with
  exit 0 (`hold` maps to `ask`); PreInvocation scans `lastUserInput`, prints
  `terminate` with an `errorMessage` step on credential-shaped prompts without
  echoing them, and prints `{}` otherwise. User/workspace hook execution
  failures are fail-open in the host, so the generated PreToolUse script catches
  errors and prints a deny decision; PreInvocation prompt checks intentionally
  fail open on endpoint outage. Foreign files/malformed JSON are refused.
- Grok Build reads personal hooks from `~/.grok/hooks/aperture-policy.json`
  (dedicated file, always trusted; project `.grok/hooks/*.json` hooks require
  folder trust). PreToolUse sets `failClosed: true` and a 10s timeout, reads
  camelCase stdin fields (`toolName`/`toolInput`) with snake_case fallbacks,
  and prints allow/deny JSON. UserPromptSubmit scans the prompt for credential
  shapes, blocks with `decision: block` without echoing it, and intentionally
  fails open on endpoint outage. Foreign files at the managed path are
  refused untouched.
- Junie CLI reads nested Claude-style hooks from user config
  `~/.junie/config.json` under `hooks.PreToolUse` and `hooks.UserPromptSubmit`
  (project-local hooks are ignored by default; explicit `--config-location`
  files and extensions can add more). PreToolUse sets `blockOnError: true` and
  `strictJsonOutput: true` with timeout `10` seconds so host failures, timeouts,
  launch errors, and invalid output fail closed; the generated shell-safe
  inline Python prints `decision: block` JSON with a reason on
  deny/hold/unreachable and stays silent on allow. UserPromptSubmit scans
  prompts for credential shapes, blocks them via `decision: block` JSON without
  echoing, and intentionally fails open on endpoint outage. Foreign settings
  and hooks are preserved; malformed JSON is refused.
- Devin CLI reads nested Claude-style hooks from user config
  `~/.config/devin/config.json` under `hooks.PreToolUse` (project
  `.devin/hooks.v1.json`, `.devin/config.json`, and `.claude/` hook files can
  add more hooks; the adapter preserves the rest of the user config). It uses
  matcher `.*`, timeout `10` seconds, and shell-safe inline Python that prints
  `decision: block` JSON with a reason on deny/hold/unreachable while staying
  silent on allow. The host treats hook crashes/timeouts and other non-zero
  exits as fail-open, so host-level termination remains a documented limit.
  `UserPromptSubmit` blocking semantics are not documented, so no
  prompt-secret gate is claimed. Malformed JSON is refused.
- Auggie reads nested Claude-style hooks from user settings
  `~/.augment/settings.json` under `hooks.PreToolUse` (system `/etc/augment/
  settings.json` and workspace `.augment/settings*.json` files can add more
  hooks; every matching hook runs). The adapter uses matcher `.*` (also covers
  MCP tools), timeout `10000` ms, and shell-safe inline Python that exits 2
  with a stderr reason on deny/hold/unreachable. The host treats hook
  crashes/timeouts as fail-open, so host-level termination remains a
  documented limit. `PromptSubmit` runs in the background and cannot block,
  so no prompt-secret gate is claimed. Foreign settings and hooks are
  preserved; malformed JSON is refused.
- Crush reads global JSON hooks from `~/.config/crush/crush.json` under
  `hooks.PreToolUse` (flat `name`/`command`/`timeout`/`on_error` entries;
  project config can add hooks alongside). The adapter preserves foreign
  config/events, sets `on_error: deny`, and its shell-safe inline Python exits
  2 with a stderr reason on deny/hold/unreachable (fail closed) while staying
  silent on allow so Crush keeps its normal permission flow. Crush has no
  synchronous prompt-submit hook, so no prompt-secret gate is claimed.
- Kilo Code auto-loads every `.ts`/`.js` file in
  `~/.config/kilo/plugin/` (global) in both the Kilo CLI and the VS Code
  extension via Bun. The adapter writes `aperture-policy.ts` and preserves
  other plugin files; `tool.execute.before` throws on deny/hold/unreachable
  (fail closed), blocking the tool call. The host `chat.message` hook cannot
  reliably block a prompt, so Kilo has no prompt-secret prevention gate.
  Project `.kilo/plugin/` files run alongside global plugins.
- Amp plugins are TypeScript files executed by Bun. The adapter writes
  `~/.config/amp/plugins/aperture-policy.ts` and preserves other plugin files;
  reload configuration (`thread: reload configuration`) after install or
  removal. A project `.amp/plugins/` plugin with the same filename takes
  precedence when present. `tool.call` scans the event's shell command/path
  metadata and returns `reject-and-continue` on deny/hold/unreachable (fail
  closed); `agent.start` sends the prompt to `/scan-prompt` and calls
  `ctx.thread.cancel()` on credential-shaped content without echoing the
  prompt, failing open on endpoint outage by design.
- OpenHands reads user hooks from `~/.openhands/hooks.json` (the project
  `.openhands/hooks.json` takes precedence when present). The adapter keeps
  the file's existing snake_case, PascalCase, or Claude-compatible
  `{"hooks": {...}}` wrapper layout and preserves foreign entries; commands
  use base64-wrapped inline Python for POSIX `sh` and Windows `cmd.exe`.
  PreToolUse exits 2 on deny/hold/unreachable (fail closed); UserPromptSubmit
  reads the OpenHands `message` payload, blocks credential-shaped prompts with
  exit 2/stderr without echoing them, and fails open on outage by design.
- Kiro CLI V3 reads global hooks from `~/.kiro/hooks/aperture-policy.json`
  (standalone v1 schema with trigger entries). PreToolUse fails closed on
  errors; Prompt Submit (UserPromptSubmit) secret prevention fails open on
  outage and accepts either stdin JSON or the IDE `USER_PROMPT` variable.
  Commands use the same shell-safe wrapper as Droid.
- Factory Droid reads user hooks from `~/.factory/hooks.json` (event-keyed,
  preserving `hooksDisabled` and foreign events). PreToolUse uses
  `onFailure: block`; hook commands are single-line base64-wrapped inline
  Python so they run under both POSIX `sh` and Windows `cmd.exe` without
  quoting hazards. UserPromptSubmit secret prevention fails open on outage.
- Goose discovers hook plugins under `~/.agents/plugins/`; PreToolUse blocks
  on exit 2 with stderr reason and `on_failure: block` covers hook failures.
  Host `UserPromptSubmit` is observation-only, so Goose cannot block
  credential-shaped prompts before submission.
- OpenClaw plugins run in-process with the host; enable the discovered
  `aperture-policy` plugin if an allowlist is configured and reload after
  changes. The manifest requests `conversationAccess: ["read"]` for the
  `before_agent_run` prompt gate; approve the capability review (or set
  `plugins.entries.aperture-policy.hooks.allowConversationAccess: true`), and
  note the prompt gate fails open on endpoint outage while tool checks fail
  closed. Pi extensions run with the Pi process's permissions; tool handler
  failures fail closed, while the `input` prompt gate fails open on outage.
- Prompt-secret prevention hooks are installed for Claude Code (and Claude
  Desktop/Cowork via the shared Claude hook adapter; see Desktop/Cowork limits
  above), Codex, Gemini CLI, Cursor, Qwen Code, Windsurf, Kimi Code CLI, Cline CLI, Cline IDE
  extension, Pi, OpenClaw, Factory Droid, Kiro, OpenHands, Amp, Junie, Grok
  Build, Antigravity, Muse Code, Hermes, ZCode, Mistral Vibe, CodeBuddy Code,
  Qoder, omp, CodeWhale, Trae CLI, MiniMax Code, iFlow CLI, Tau, Open
  Interpreter, MiMo Code, Letta Code, Reasonix, DeepSeek Harness, and Paseo (current main only; v0.22.4 lacks `agent.message.before`; CodeWhale `message_submit` fires only in the interactive TUI; Trae CLI hooks require
  startup trust; MiniMax Code requires an enabled user hook scope; iFlow CLI
  hooks live in `~/.iflow/settings.json` and project `.iflow/settings.json`
  hooks require workspace trust; Tau's extension must stay enabled and also
  checks interactive-sourced subagent task prompts; Open Interpreter user hooks
  require interactive trust review `/hooks` and its project hooks require
  project trust and are not modified; MiMo Code requires its Bun plugin host to
  load user plugins outside `--pure`/`MIMOCODE_ONLY_CONFIG_DIR_PLUGINS` and
  project `.mimocode` plugins are not modified; Letta Code hooks are deprecated
  upstream, project `.letta` settings require trust and are not modified, and
  project `hooks.disabled: true` disables hooks; Reasonix is archived upstream,
  its flat user hooks live in `<Reasonix home>/settings.json`, project
  `.reasonix/settings.json` hooks require `reasonix trust` and are not
  modified, and its host blocks timeout/spawn errors but treats other non-2
  exits including shell exit 127 as warnings; DeepSeek Harness uses a local
  Cordis plugin mounted from `<DSH_HOME>/cordis.patch.yml`, scans only direct
  `source.kind:"user"` messages, and host plugin load errors may leave the gate
  inactive). They scan prompts
  locally through the loopback `/scan-prompt` endpoint and block
  credential-shaped submissions without echoing the prompt; all of them
  deliberately fail open when the local endpoint is unreachable so a dead
  daemon cannot block every prompt. jcode and Freehand are not in this list
  because neither exposes a synchronous prompt-submission hook to gate.
- Pre-action hooks are not a complete OS sandbox boundary.

## Unsupported live capture

These surfaces remain deliberately live-unsupported (no hook adapter is
claimed) because the current host does not expose a user-installable local
lifecycle hook path that Aperture can rely on:

- **Roo** — current Roo Code exposes no user-configurable lifecycle hook file;
  exploratory Claude-compatible hook work is unmerged and not part of the
  shipped host hook surface.
- **Zed** — the built-in agent exposes no PreToolUse/UserPromptSubmit hook
  API; external agents over ACP are covered by their own hook adapters.
- **Continue** — upstream includes a Claude-Code-shaped hooks loader, but
  `firePreToolUse`/`fireUserPromptSubmit` have no call sites in current tool
  and prompt execution paths (headless hooks never fire).
- **LM Studio** — plugins expose prompt preprocessors/tools providers/
  generators, not lifecycle hooks that intercept built-in or MCP tool calls;
  prompt preprocessors only rewrite input and cannot enforce tool gating.
- **Aider** — official Aider (v0.86.x) has no generalized lifecycle hook
  framework; only lint/test commands and git commit verification exist.
- **Warp** — agent hooks run only for server/factory runs using the Warp Agent
  harness and are configured solely through factory definition files; Warp
  does not scan home/repo hook files and interactive GUI/TUI sessions do not
  run hooks.
- **ChatGPT desktop** — this legacy chat/catalog surface reads no local
  lifecycle hook file; OpenAI plugin lifecycle hooks run in the Codex runtime
  covered by the `codex` surface/shared hook adapter, and cloud-coordinated
  ChatGPT tasks do not support command/plugin hooks.
