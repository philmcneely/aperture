# Windows path mappings

Aperture's Go registry (`sensor/paths/registry.go`) is the single source of
truth for on-device data locations across macOS, Linux, and Windows. See
[`UNIX-PATHS.md`](UNIX-PATHS.md) for the companion Linux/macOS probe evidence.

## Verified on a real Windows host (hosted-runner probe, Dec 2026)

The `windows-probe.yml` workflow installed and ran the real npm CLIs on
`windows-latest` and snapshotted the resulting file trees. Confirmed:

| Source | Confirmed Windows location | Evidence |
|---|---|---|
| Codex | `%USERPROFILE%\.codex\` (home dotdir) | dir created by `codex --version/--help`; `tmp/arg0-windows` payload cache observed |
| Gemini CLI | `%USERPROFILE%\.gemini\` (home dotdir) | dir created; `projects.json.*.tmp` writes observed |
| Copilot CLI | `%USERPROFILE%\.copilot\` (home dotdir) + `%LOCALAPPDATA%\copilot\pkg\` (runtime cache) | `.copilot\logs` created; versioned pkg cache observed |
| OpenCode | `%USERPROFILE%\.local\share\opencode\` (XDG-style even on Windows) + `.local\state\opencode`, `.config\opencode`, `.cache\opencode` | all four XDG dirs created by `opencode --version` |
| Auggie | `%USERPROFILE%\.augment\sessions-v2\` (+ `auth.json`) | bundle discovered after `auggie --version/--help` (session transcript files not created) |
| CodeBuddy Code | `%USERPROFILE%\.codebuddy\projects\` (+ logs/channels/local_storage) | bundle discovered after `codebuddy --version/--help` (session files not created) |
| MiMo Code | `%USERPROFILE%\.local\share\mimocode\mimocode.db` (+ `-wal`/`-shm`) + `.config\mimocode`, `.cache\mimocode`, `.local\state\mimocode` | SQLite store bundle discovered after `mimo --version/--help` (session rows not created) |
| Pi | `%USERPROFILE%\.pi\agent\sessions\` (+ `auth.json`) | bundle discovered after `pi --version/--help` (session transcript files not created) |
| Reasonix | `%APPDATA%\reasonix\` (Roaming state root) | root observed after `reasonix --version/--help`; `sessions`/`projects` appear after a session |
| Paseo | `%USERPROFILE%\.paseo\paseo.db` (+ `-wal`/`-shm`) | bundle discovered after a brief `paseo daemon run` initialization (agent/session rows not created) |
| Devin CLI | `%APPDATA%\devin\cli\sessions.db` (+ `-wal`/`-shm`, `installation_id`, logs) | bundle discovered after `devin list` (session rows not created) |
| Factory Droid | `%USERPROFILE%\.factory\sessions\` (+ cache/logs/telemetry) | bundle discovered after `droid doctor` (session files not created) |
| Kimi Code | `%USERPROFILE%\.kimi-code\` (`sessions\`, `projects.json`, logs) | bundle discovered after `kimi session list` (session rows not created) |
| OpenClaw | `%USERPROFILE%\.openclaw\` (`openclaw.json`, `agents\main\sessions`, `state\openclaw.sqlite`, workspace) | bundle discovered after `openclaw setup --baseline` (no conversation rows created) |
| DeepSeek Harness | `%USERPROFILE%\.dsh\sessions\...\session.v4.jsonl.zstd` (+ `profiles\headless`, `storages\`) | bundle discovered after `dsh --profile headless probe-init` failed closed on missing model credentials; session log created |
| Crush | `%LOCALAPPDATA%\crush\` root (`providers.json`, `hyper.json`) | root observed after `crush models`; `projects.json`/`crush.db` appear after a session |
| MiniMax Code | `%USERPROFILE%\.minimax\` root (`config.yaml`, `.builtin-skills`, `v2\sqlite\runtime-state.sqlite`) | root observed after `mcode provider list`; `v2\sessions` appears after a session |
| Qwen Code | `%USERPROFILE%\.qwen\` root (`extensions\`, `extension-store\`) | root observed after `qwen -l`; `projects\` transcripts appear after a session |
| Continue CLI | `%USERPROFILE%\.continue\sessions\` (`sessions.json`, `logs\cn.log`) | bundle discovered after `cn ls` (session rows not created) |
| Hermes Agent | `%LOCALAPPDATA%\hermes\` root | home bundle discovered after `hermes --help`; `state.db` and session stores appear after a session |
| Claude Code | `%USERPROFILE%\.claude.json` (+ `.claude\backups\`) | settings bundle discovered after `claude mcp list`; project/history/todo stores appear after a session |
| Codewhale | `%USERPROFILE%\.codewhale\sessions\` | bundle discovered after `codewhale sessions` (session files not created) |
| Cline CLI | `%USERPROFILE%\.cline\` root (`data\db\sessions.db`) | root observed after `cline history`; `data\tasks` appears after a session |
| Tau | `%USERPROFILE%\.tau\sessions\` (project/session JSONL + `index.jsonl`) | bundle discovered after `tau -p probe-init` failed closed on missing provider key (session log created) |
| oh-my-pi (omp) | `%USERPROFILE%\.omp\agent\sessions\` (+ `agent.db`, logs) | bundle discovered after `omp -p probe-init` failed closed on missing model credentials (session files not created) |
| Grok Build | `%USERPROFILE%\.grok\sessions\` (+ `config.toml`, docs/plugins, `session_search.sqlite`) | bundle discovered after `grok -p probe-init` failed closed on missing credentials (session rows not created) |
| Freehand | `%USERPROFILE%\.freehand\sessions\` (+ `trace`) | bundle discovered after `freehand -p probe-init` failed closed on missing sign-in (session files not created) |
| Antigravity CLI | `%USERPROFILE%\.gemini\antigravity-cli\brain\` (+ config/cache/conversations) | bundle discovered after `agy -p probe-init` failed closed on authentication required (conversation rows not created) |
| Muse Code | `%USERPROFILE%\.local\share\muse\sessions\` (+ runtime/local-tracing, `.config\muse` auth lock) | bundle discovered after `muse exec probe-init` failed closed on missing meta credentials (session rows not created) |
| Open Interpreter | `%USERPROFILE%\.openinterpreter\sessions\` (`rollout-*.jsonl` + SQLite `state_5.sqlite`, logs/memories/queue stores) | sessions bundle discovered after `interpreter exec probe-init` with dead proxy (session rows unprobed) |
| Mistral Vibe | `%USERPROFILE%\.vibe\` root (`logs\vibe.log`, `trusted_folders.toml`, `vibehistory`) | root observed after `vibe -p probe-init` failed closed on missing Mistral API key; `logs\session` appears after a session |
| Amp | `%LOCALAPPDATA%\amp\` | directory + `logs\cli.log` created by `amp --version/--help`; registry expects `amp\threads` after a session |
| iFlow CLI | `%USERPROFILE%\.iflow\` | `settings.json` + `log` created by `iflow --version/--help`; `projects` appears after a session |
| Qoder CLI | `%USERPROFILE%\.qoder\` | auth/logs/tmp dirs created by `qodercli --version/--help`; `projects` appears after a session |
| Letta Code | `%USERPROFILE%\.letta\` | `settings.json` created by `letta --version/--help`; `lc-local-backend\conversations` appears after a session |

Every installed probe CLI created Windows roots or bundles (table above)
without auth except OpenHands CLI: Qwen Code, Kimi Code, Crush, OpenClaw,
MiniMax Code, Factory Droid, DeepSeek Harness, Continue CLI, Hermes Agent,
Claude Code, Codewhale, Cline CLI, Tau, oh-my-pi (omp), Grok Build, Freehand,
Antigravity CLI, Muse Code, Open Interpreter, and Mistral Vibe were all
observed. OpenHands CLI (`openhands` 1.16.0) failed during startup before
creating `%USERPROFILE%\.openhands`, so its Windows path remains unverified.

Session/history/config **rows** inside these dirs require an authenticated
run; for some sources even bundle-level files stay unexercised until a real
session exists. The Dec 2026 probes did create the Pi sessions directory and
empty/initialized stores for Paseo, Devin CLI, Factory Droid, Kimi Code,
OpenClaw, DeepSeek Harness, Continue CLI, Hermes Agent, Claude Code,
Codewhale, Cline CLI, Tau, oh-my-pi (omp), Grok Build, Freehand, Antigravity
CLI, Muse Code, Open Interpreter, and Mistral Vibe without auth, exercising
those bundle paths, but session rows are still unprobed — the directory/file
locations themselves are confirmed, not assumed.

## Remaining Windows-unverified surfaces (21)

All actionable headless probes have been exercised; the remaining Windows
paths require a real GUI install/session or an authenticated CLI session:

- **GUI/IDE desktop apps and extensions:** `claude-desktop`, `claude-cowork`,
  `cursor`, `vscode`, `cline`, `roo`, `kilo`, `zed`, `kiro`, `lmstudio`,
  `warp`, `chatgpt-desktop`, and `windsurf` (Cascade GUI-only transcripts).
- **Authenticated or non-headless CLIs:** `junie` (no store before auth),
  `goose`, `openhands` (1.16.0 CLI fails at startup on Windows before
  creating `%USERPROFILE%\.openhands`), `aider` (opt-in analytics log only),
  `cursor-cli`, `jcode`, `trae`, and `zcode` (no official headless
  npm/PyPI init path found that creates their stores without a session).

With these residuals, Windows has 35 `partial` surfaces and 21 `unverified`
surfaces; Linux and macOS each have 33 `verified`, 21 `partial`, and 2
`unverified` (Windsurf and Junie).

## Verified against published app behavior (not yet probed)

| Source | Windows path |
|---|---|
| Cursor ai-tracking | `%USERPROFILE%\.cursor\ai-tracking\ai-code-tracking.db` |
| Cursor globalStorage | `%LOCALAPPDATA%\Cursor\User\globalStorage\state.vscdb` (Local is primary; Roaming also probed) |
| Claude Desktop config | `%LOCALAPPDATA%\AnthropicClaude\claude_desktop_config.json` |
| Roo/Cline extension tasks | both `%APPDATA%` and `%LOCALAPPDATA%` `<Editor>\User\globalStorage\<ext>\tasks` |
| Kilo Code extension tasks (unverified) | both `%APPDATA%` and `%LOCALAPPDATA%` `<Editor>\User\globalStorage\kilocode.kilo-code\tasks` |

## Unverified (GUI-only apps — cannot be probed headlessly)

Cursor IDE, Claude Desktop, ChatGPT Desktop, Warp, Zed, Goose desktop.
Their Windows candidates stay in the registry (multi-candidate probing)
but are reported as `coverage: unverified` until observed on a real
install.

## Verification — no VM required

The `.github/workflows/windows-probe.yml` workflow uses a hosted
`windows-latest` runner as the probe machine:

1. Installs the npm-distributed agent CLIs (Claude Code, Codex, Gemini
   CLI, OpenCode, Copilot CLI, Qwen Code, Auggie, Amp, iFlow CLI, CodeBuddy
   Code, Qoder CLI, Crush, Letta Code, Kimi Code, MiMo Code, OpenClaw, Pi,
   MiniMax Code, Reasonix, Factory Droid, Paseo, Devin CLI, DeepSeek
   Harness) — best-effort, failures reported.
2. Runs them headlessly (`--version`/`--help`) to initialize config dirs
   without auth; snapshots the home/AppData dot-directories.
3. Builds the sensor, runs `paths --json` + `paths --all --json` +
   `doctor`, and diffs discovered bundles against the registry's win32
   candidates.
4. Uploads `probe-report.json` as an artifact; gaps are warnings, never
   build failures (an app may be auth-gated or simply not installed).
5. Every Windows hosted CI run executes the full Go suite on native Windows,
   including `TestAllCandidatesExpandCleanlyOnAllOS`,
   `TestAllWindowsCandidatesExpandCleanly` (every win32 candidate expands to
   a clean backslash path under the user home), and the SQLite/WAL + `.zst`
   fixture tests. Registry verification tests also check that every declared
   path bundle and live/pre-action hook adapter exists.

Run it on demand: `gh workflow run windows-probe.yml`, then
`gh run download <id> -n windows-path-probe`. It also runs weekly
(Sunday 08:00 UTC). Update the tables above from the report; anything
the probe confirms moves from "new candidates" to "verified".

GUI-only apps (Cursor IDE, Claude Desktop, ChatGPT Desktop, Warp, Zed)
cannot be probed this way — their Windows paths stay marked unverified
until observed on a real install. The registry probes multiple
candidates for exactly this reason.
