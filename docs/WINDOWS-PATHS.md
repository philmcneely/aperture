# Windows path mappings

Aperture's Go registry (`sensor/paths/registry.go`) is the single source of
truth for on-device data locations across macOS, Linux, and Windows. See
[`UNIX-PATHS.md`](UNIX-PATHS.md) for the companion Linux/macOS probe evidence.

<!-- BEGIN GENERATED VERIFICATION EVIDENCE -->
<!-- Generated from sensor/capabilities/verification_evidence.json by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->

**Generated summary:** windows — 15 verified / 20 partial / 21 unverified.

### Windows (`windows`) verification evidence

**Summary:** 15 verified · 20 partial · 21 unverified · evidence kinds: real-host-session 15, real-host-bundle 20, fixture-only 0, none 21.

| Surface | Status | Evidence kind | App version | Observed at | Source | Artifact | Observed paths | Notes |
|---|---|---|---|---|---|---|---|---|
| `claude-code` | verified | real-host-session | 2.1.358 | 2027-01-01T20:09:35Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.claude.json | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `claude-desktop` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `claude-cowork` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `codex` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.codex | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `cursor` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `cursor-cli` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | Cursor CLI chat store requires an authenticated session on Windows. |
| `opencode` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.local\share\opencode; %USERPROFILE%\.config\opencode | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `gemini-cli` | verified | real-host-session | 0.74.1 | 2027-01-01T20:09:35Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.gemini | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `copilot-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.copilot; %LOCALAPPDATA%\copilot\pkg | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `vscode` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `cline` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `roo` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `cline-standalone` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.cline | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `kilo` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `goose` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | Headless Windows probe did not create the Goose sessions store without an authenticated session. |
| `zed` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `qwen-code` | verified | real-host-session | 0.36.0 | 2027-01-01T20:09:35Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.qwen | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `kiro` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `openhands` | unverified | none | 1.16.0 | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | 1.16.0 CLI exited during startup before creating %USERPROFILE%\.openhands. |
| `continue` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.continue\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `amp` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %LOCALAPPDATA%\amp | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `lmstudio` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `aider` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | Aider analytics logging is opt-in and no Windows analytics path was observed. |
| `warp` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `chatgpt-desktop` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI/IDE desktop surface; no headless Windows probe path observed. |
| `windsurf` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | GUI-only Cascade transcripts require a desktop transcript hook; no headless Windows path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md). |
| `kimi-code` | verified | real-host-session | 2.9.1 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.kimi-code | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `pi` | verified | real-host-session | 0.73.1 | 2027-01-02T05:24:18Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.pi\agent\sessions | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `openclaw` | verified | real-host-session | 2026.9.2 | 2027-01-02T05:24:18Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.openclaw | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `factory-droid` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.factory\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `crush` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %LOCALAPPDATA%\crush | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `auggie` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.augment\sessions-v2 | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `devin-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %APPDATA%\devin\cli\sessions.db | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `junie` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | Authenticated JetBrains Junie CLI probe created no store without a session. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md. |
| `grok-build` | verified | real-host-session | 1.0.122 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.grok\sessions | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `antigravity` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.gemini\antigravity-cli\brain | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `muse-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.local\share\muse\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `omp` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.omp\agent\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `jcode` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | jcode session store was not created without an authenticated Windows session. |
| `minimax-code` | verified | real-host-session | 0.9.4 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.minimax | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `iflow-cli` | verified | real-host-session | 0.5.19 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.iflow | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `freehand` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.freehand\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `tau` | verified | real-host-session | 0.5.0 | 2027-01-01T20:09:35Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.tau\sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `open-interpreter` | verified | real-host-session | 0.0.75 | 2027-01-02T06:12:25Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.openinterpreter\sessions | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; sanitized fixture regression test covers the observed store shape. |
| `mimo-code` | verified | real-host-session | 0.1.18 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.local\share\mimocode\mimocode.db | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `letta-code` | verified | real-host-session | 0.34.145 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.letta | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `reasonix` | verified | real-host-session | v2.61.0 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %APPDATA%\reasonix | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `deepseek-harness` | verified | real-host-session | 0.4.0-rc.1 | 2027-01-02T15:00:29Z | windows-probe | windows-path-probe:deep-probe-report.json | %USERPROFILE%\.dsh\sessions | 2027-01-02 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean Windows host; existing adapter unit and forensic-depth tests cover the recorded store schema. |
| `paseo` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.paseo\paseo.db | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `trae` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | Trae CLI session store requires an authenticated session on Windows. |
| `codewhale` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.codewhale\sessions | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `qoder` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.qoder | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `codebuddy` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.codebuddy\projects | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `vibe` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %USERPROFILE%\.vibe | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
| `zcode` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | windows-probe | docs/WINDOWS-PATHS.md#remaining-windows-unverified-surfaces-21 | — | ZCode session database requires a real Windows session. |
| `hermes` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | windows-probe | workflow:windows-probe | %LOCALAPPDATA%\hermes | Dec 2026 Windows probe observed the root or bundle; session rows remain unprobed. |
<!-- END GENERATED VERIFICATION EVIDENCE -->

The generated section above is authoritative for per-surface statuses and evidence;
the narrative and historical probe notes below record the Dec 2026 probe sweep.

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
| Pi | `%USERPROFILE%\.pi\agent\sessions\` (+ `auth.json`) | bundle discovered after `pi --version/--help`; Jan 2027 deep-session probe parsed a session/turn row |
| Reasonix | `%APPDATA%\reasonix\` (Roaming state root) | root observed after `reasonix --version/--help`; `sessions`/`projects` appear after a session |
| Paseo | `%USERPROFILE%\.paseo\paseo.db` (+ `-wal`/`-shm`) | bundle discovered after a brief `paseo daemon run` initialization (agent/session rows not created) |
| Devin CLI | `%APPDATA%\devin\cli\sessions.db` (+ `-wal`/`-shm`, `installation_id`, logs) | bundle discovered after `devin list` (session rows not created) |
| Factory Droid | `%USERPROFILE%\.factory\sessions\` (+ cache/logs/telemetry) | bundle discovered after `droid doctor` (session files not created) |
| Kimi Code | `%USERPROFILE%\.kimi-code\` (`sessions\`, `projects.json`, logs) | bundle discovered after `kimi session list` (session rows not created) |
| OpenClaw | `%USERPROFILE%\.openclaw\` (`openclaw.json`, `agents\main\sessions`, `state\openclaw.sqlite`, workspace) | bundle discovered after `openclaw setup --baseline`; Jan 2027 deep-session probe parsed a session/turn row |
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
| Open Interpreter | `%USERPROFILE%\.openinterpreter\sessions\` (`rollout-*.jsonl` + SQLite `state_5.sqlite`, logs/memories/queue stores) | sessions bundle discovered after `interpreter exec probe-init` with dead proxy; Jan 2027 deep-session probe (local model stub) parsed a session/turn row |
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
session exists. The Dec 2026 probes created the Pi sessions directory and
empty/initialized stores for Paseo, Devin CLI, Factory Droid, Kimi Code,
OpenClaw, DeepSeek Harness, Continue CLI, Hermes Agent, Claude Code,
Codewhale, Cline CLI, Tau, oh-my-pi (omp), Grok Build, Freehand, Antigravity
CLI, Muse Code, Open Interpreter, and Mistral Vibe without auth. The Jan 2027
deep-session probe waves later parsed session/turn rows for surfaces marked
`verified` in the generated evidence table above (including Pi, OpenClaw, and
Open Interpreter); remaining `partial` entries still rely on root/bundle
observations only.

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

After the Jan 2027 deep-session probe waves, Windows has 15 `verified`, 20
`partial`, and 21 `unverified` surfaces; Linux and macOS each have 46
`verified`, 8 `partial`, and 2 `unverified` (Windsurf and Junie).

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
   Harness, Cline, Codewhale, oh-my-pi, Grok) — best-effort, failures
   reported. Each package install is bounded at 600 seconds and the whole
   install step has a 55-minute budget (process tree killed on timeout) so
   large packages such as OpenClaw or DeepSeek Harness cannot hang the runner.
2. Runs them headlessly (`--version`/`--help`) to initialize config dirs
   without auth; snapshots the home/AppData dot-directories.
3. Starts the keyless loopback model stub (`scripts/probe_model_stub.py`) and
   runs bounded single-turn sessions in isolated probe homes
   (`scripts/deep_session_probe.py`), then snapshots the relative tree. The
   structured report records only counts, app versions, bundle slugs, and
   generic blocker categories — never prompts, completions, or raw paths.
4. Builds the sensor, runs `capabilities --json`, `paths --json` +
   `paths --all --json` + `doctor`, parses each isolated probe home with
   `scan --json` and `timeline`, diffs discovered bundles against the
   registry's win32 candidates, and emits `probe-gaps.json` coverage deltas.
   A deep profile is eligible for real-host-session evidence only after an
   exit-0 bounded run contacted the local stub, the expected bundle resolved,
   and the sensor parsed a session/event row.
5. Uploads `probe-report.json`, `probe-gaps.json`, `probe-found.json`,
   `probe-registry.json`, `probe-capabilities.json`, `probe-tree.json`,
   `deep-probe-report.json`, and `deep-probe-tree.json` as artifacts; install,
   auth, and probe gaps are warnings, never build failures. Previously
   probe-derived coverage regressions open/update one tracking issue per OS.
6. Every Windows hosted CI run executes the full Go suite on native Windows,
   including `TestAllCandidatesExpandCleanlyOnAllOS`,
   `TestAllWindowsCandidatesExpandCleanly` (every win32 candidate expands to
   a clean backslash path under the user home), and the SQLite/WAL + `.zst`
   fixture tests. Registry verification tests also check that every declared
   path bundle and live/pre-action hook adapter exists.

Run it on demand: `gh workflow run windows-probe.yml`, then
`gh run download <id> -n windows-path-probe`. It also runs weekly
(Sunday 08:00 UTC). Record observations in
`sensor/capabilities/verification_evidence.json` (status, evidence kind, app
version, observed date, source, run/artifact reference, redacted path templates,
and notes), then run `cd sensor && go run ./cmd/gen-coverage -write`. Never edit
`osVerification` or the generated evidence tables by hand; bundle-only
observations stay `partial`, and `verified` requires real-host session evidence
(or an explicitly justified real-host bundle). Coverage counts path bundles
resolved by either the shallow seed probe or the isolated deep-session probe
homes. A probe-derived `partial` entry only regresses when neither any declared
path bundle resolves nor its recorded `observedPaths` template (such as
`%USERPROFILE%\.minimax` or `%LOCALAPPDATA%\amp`) is still present in the probe
tree; `verified` entries also fail on a deep-probe parse regression.
`scripts/probe_gap_issue.py` opens, updates, or closes a single tracking issue
per OS when regressions appear or clear. Run
`cd sensor && go run ./cmd/verification-watch` for the stale-evidence (default
180 days), app major-version drift (`-app-versions`), and failed-probe
(`-probe-status`/`-probe-failure`) report; `.github/workflows/verification-watch.yml`
runs it weekly. GUI-only/manual Windows surfaces use the verification kit under
`scripts/verification-kit/` (see its README).

GUI-only apps (Cursor IDE, Claude Desktop, ChatGPT Desktop, Warp, Zed)
cannot be probed this way — their Windows paths stay marked unverified
until observed on a real install. The registry probes multiple
candidates for exactly this reason.
