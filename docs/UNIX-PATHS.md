# Unix path mappings

Aperture's Go registry (`sensor/paths/registry.go`) is the single source of
truth for on-device data locations across macOS, Linux, and Windows. See
[`WINDOWS-PATHS.md`](WINDOWS-PATHS.md) for the Windows probe evidence.

<!-- BEGIN GENERATED VERIFICATION EVIDENCE -->
<!-- Generated from sensor/capabilities/verification_evidence.json by `go run ./cmd/gen-coverage -write`. Do not edit by hand. -->

**Generated summary:** darwin — 37 verified / 17 partial / 2 unverified · linux — 37 verified / 17 partial / 2 unverified.

### macOS (`darwin`) verification evidence

**Summary:** 37 verified · 17 partial · 2 unverified · evidence kinds: real-host-session 37, real-host-bundle 17, fixture-only 0, none 2.

| Surface | Status | Evidence kind | App version | Observed at | Source | Artifact | Observed paths | Notes |
|---|---|---|---|---|---|---|---|---|
| `claude-code` | verified | real-host-session | 2.1.358 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ~/.claude/projects | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `claude-desktop` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Claude/claude-code-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `claude-cowork` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Claude/local-agent-mode-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codex` | verified | real-host-session | 0.180.0 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ${CODEX_HOME:-~/.codex}/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `cursor` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Cursor/User/globalStorage/state.vscdb | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cursor-cli` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CURSOR_CONFIG_DIR:-~/.cursor}/chats | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `opencode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `gemini-cli` | verified | real-host-session | 0.74.1 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ${GEMINI_CLI_HOME:-~/.gemini}/tmp | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `copilot-cli` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${COPILOT_HOME:-~/.copilot}/session-state | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `vscode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Code/User/workspaceStorage | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cline` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `roo` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cline-standalone` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.cline/data/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `kilo` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Code/User/globalStorage/kilocode.kilo-code/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `goose` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_DATA_HOME:-~/.local/share}/goose/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `zed` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Zed/threads/threads.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `qwen-code` | verified | real-host-session | 0.36.0 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ${QWEN_HOME:-~/.qwen}/projects | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `kiro` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `openhands` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.openhands/conversations | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `continue` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `amp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `lmstudio` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.lmstudio/conversations | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `aider` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `warp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-*/warp.sqlite | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `chatgpt-desktop` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/Library/Application Support/com.openai.chat; ~/.codex/sqlite/codex-dev.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `windsurf` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable | — | Cascade is GUI/IDE-only; ~/.windsurf/transcripts is written only after configuring a desktop transcript hook, so no headless path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md). |
| `kimi-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.kimi-code | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `pi` | verified | real-host-session | 0.73.1 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ~/.pi/agent/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `openclaw` | verified | real-host-session | 2026.9.2 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ~/.openclaw | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `factory-droid` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.factory/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `crush` | verified | real-host-session | v1.2.1 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ~/.local/share/crush | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `auggie` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.augment/sessions-v2 | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `devin-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/devin/cli | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `junie` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable | — | JetBrains Junie CLI creates ~/.junie/sessions only after an authenticated session; a dead-proxy dummy-auth probe produced no data directory. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md. |
| `grok-build` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.grok/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `antigravity` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.gemini/antigravity-cli/brain | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `muse-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/muse/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `omp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${PI_CODING_AGENT_DIR:-~/.omp/agent}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `jcode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${JCODE_HOME:-~/.jcode}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `minimax-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.minimax | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `iflow-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.iflow | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `freehand` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.freehand/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `tau` | verified | real-host-session | 0.5.0 | 2027-01-01T19:14:57Z | unix-probe | unix-path-probe-macos:deep-probe-report.json | ~/.tau/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `open-interpreter` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.openinterpreter | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `mimo-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/mimocode/mimocode.db | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `letta-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.letta | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `reasonix` | partial | real-host-bundle | 2.61.0 | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.reasonix | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `deepseek-harness` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.dsh/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `paseo` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.paseo/paseo.db | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `trae` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codewhale` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CODEWHALE_HOME:-~/.codewhale}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `qoder` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${QODER_CONFIG_DIR:-~/.qoder}/projects | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codebuddy` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `vibe` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${VIBE_SESSION_LOGGING__SAVE_DIR:-${VIBE_HOME:-~/.vibe}/logs/session} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `zcode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${ZCODE_SESSION_DB_PATH:-${ZCODE_SESSION_DB:-~/.zcode/cli/db/db.sqlite}} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `hermes` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.hermes | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |

### Linux (`linux`) verification evidence

**Summary:** 37 verified · 17 partial · 2 unverified · evidence kinds: real-host-session 37, real-host-bundle 17, fixture-only 0, none 2.

| Surface | Status | Evidence kind | App version | Observed at | Source | Artifact | Observed paths | Notes |
|---|---|---|---|---|---|---|---|---|
| `claude-code` | verified | real-host-session | 2.1.358 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ~/.claude/projects | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `claude-desktop` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.config/Claude/claude-code-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `claude-cowork` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.config/Claude/local-agent-mode-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codex` | verified | real-host-session | 0.180.0 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ${CODEX_HOME:-~/.codex}/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `cursor` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.config/Cursor/User/globalStorage/state.vscdb | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cursor-cli` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CURSOR_CONFIG_DIR:-~/.cursor}/chats | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `opencode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_DATA_HOME:-~/.local/share}/opencode/opencode.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `gemini-cli` | verified | real-host-session | 0.74.1 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ${GEMINI_CLI_HOME:-~/.gemini}/tmp | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `copilot-cli` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${COPILOT_HOME:-~/.copilot}/session-state | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `vscode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_CONFIG_HOME:-~/.config}/Code/User/workspaceStorage | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cline` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/saoudrizwan.claude-dev/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `roo` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `cline-standalone` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.cline/data/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `kilo` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_CONFIG_HOME:-~/.config}/Code/User/globalStorage/kilocode.kilo-code/tasks | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `goose` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_DATA_HOME:-~/.local/share}/goose/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `zed` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.local/share/zed/threads/threads.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `qwen-code` | verified | real-host-session | 0.36.0 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ${QWEN_HOME:-~/.qwen}/projects | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `kiro` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${XDG_CONFIG_HOME:-~/.config}/Kiro/User/globalStorage/kiro.kiroagent/workspace-sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `openhands` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.openhands/conversations | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `continue` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `amp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `lmstudio` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.lmstudio/conversations | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `aider` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `warp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.local/state/warp-terminal/warp.sqlite | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `chatgpt-desktop` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ~/.config/com.openai.chat; ~/.codex/sqlite/codex-dev.db | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `windsurf` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable | — | Cascade is GUI/IDE-only; ~/.windsurf/transcripts is written only after configuring a desktop transcript hook, so no headless path was observed. Manual lab setup: scripts/verification-kit/setup-windsurf-transcript-hook.py (see docs/HOOKS.md). |
| `kimi-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.kimi-code | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `pi` | verified | real-host-session | 0.73.1 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ~/.pi/agent/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `openclaw` | verified | real-host-session | 2026.9.2 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ~/.openclaw | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `factory-droid` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.factory/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `crush` | verified | real-host-session | v1.2.1 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ~/.local/share/crush | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `auggie` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.augment/sessions-v2 | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `devin-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/devin/cli | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `junie` | unverified | none | unrecorded | 2026-12-30T00:00:00Z | manual-lab | docs/UNIX-PATHS.md#residual-unverified-surfaces-not-headlessly-probeable | — | JetBrains Junie CLI creates ~/.junie/sessions only after an authenticated session; a dead-proxy dummy-auth probe produced no data directory. Manual lab checklist: scripts/verification-kit/junie-auth-sandbox.md. |
| `grok-build` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.grok/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `antigravity` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.gemini/antigravity-cli/brain | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `muse-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/muse/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `omp` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${PI_CODING_AGENT_DIR:-~/.omp/agent}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `jcode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${JCODE_HOME:-~/.jcode}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `minimax-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.minimax | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `iflow-cli` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.iflow | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `freehand` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.freehand/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `tau` | verified | real-host-session | 0.5.0 | 2027-01-01T19:15:22Z | unix-probe | unix-path-probe-linux:deep-probe-report.json | ~/.tau/sessions | 2027-01-01 deep-session probe (keyless local model stub) exited 0, contacted the stub, discovered expected bundles, and the sensor parsed a session/turn row on a clean host; sanitized fixture regression test covers the observed store shape. |
| `open-interpreter` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.openinterpreter | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `mimo-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.local/share/mimocode/mimocode.db | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `letta-code` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.letta | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `reasonix` | partial | real-host-bundle | 2.61.0 | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.reasonix | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `deepseek-harness` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.dsh/sessions | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `paseo` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.paseo/paseo.db | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
| `trae` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codewhale` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CODEWHALE_HOME:-~/.codewhale}/sessions | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `qoder` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${QODER_CONFIG_DIR:-~/.qoder}/projects | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `codebuddy` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `vibe` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${VIBE_SESSION_LOGGING__SAVE_DIR:-${VIBE_HOME:-~/.vibe}/logs/session} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `zcode` | verified | real-host-session | unrecorded | 2026-12-30T00:00:00Z | manual-lab | baseline:registry-osVerification | ${ZCODE_SESSION_DB_PATH:-${ZCODE_SESSION_DB:-~/.zcode/cli/db/db.sqlite}} | Baseline carry-over from the Dec 2026 coverage registry; real-host session evidence predates this manifest and has no archived run artifact yet. Revalidation is tracked by the verification-watch staleness report. |
| `hermes` | partial | real-host-bundle | unrecorded | 2026-12-30T00:00:00Z | unix-probe | workflow:unix-path-probe | ~/.hermes | Dec 2026 Linux/macOS probe observed the root or bundle; session rows remain unprobed. |
<!-- END GENERATED VERIFICATION EVIDENCE -->

The generated section above is authoritative for per-surface statuses and evidence;
the narrative and historical probe notes below record the Dec 2026 probe sweep.

## Verified on real Linux + macOS hosts (runner probe, Dec 2026)

The `unix-path-probe.yml` workflow installed npm-distributed agent CLIs on
`ubuntu-latest` and the self-hosted Apple Silicon macOS runner. Each job ran
the CLI `--version`/`--help` headlessly in a clean temporary `HOME` with XDG
overrides unset, snapshotted the resulting tree, built the sensor, and ran
`paths --json` + `paths --all --json` to diff discovered bundles against the
registry. Confirmed on both platforms:

| Source | Confirmed location | Evidence |
|---|---|---|
| Auggie | `~/.augment/sessions-v2` (+ `auth.json`) | bundle discovered after `auggie --version/--help`; session transcript files not created |
| CodeBuddy Code | `~/.codebuddy/projects` (+ logs/channels/local_storage) | bundle discovered after `codebuddy --version/--help`; session files not created |
| MiMo Code | `~/.local/share/mimocode/mimocode.db` (+ `-wal`/`-shm`) and `.config/mimocode`, `.cache/mimocode`, `.local/state/mimocode` | SQLite store bundle discovered after `mimo --version/--help`; session rows not created |
| Pi | `~/.pi/agent/sessions` (+ `auth.json`) | bundle discovered after `pi --version/--help`; session files not created |
| Reasonix | `~/.reasonix` state root | root observed after `reasonix --version/--help`; `sessions`/`projects` appear after a session |
| Paseo | `~/.paseo/paseo.db` (+ `-wal`/`-shm`) | bundle discovered after a brief `paseo daemon run` initialization; agent/session rows not created |
| Devin CLI | `~/.local/share/devin/cli` (`sessions.db` + WAL/SHM, `installation_id`, logs; Linux also `.config/devin/cli`) | bundle discovered after `devin list`; session rows not created. On macOS the CLI uses this XDG-style path, not `~/Library/Application Support/devin/cli` |
| Factory Droid | `~/.factory/sessions` (+ cache/logs/telemetry) | bundle discovered after `droid doctor`; session files not created |
| Kimi Code | `~/.kimi-code` (`sessions/`, `projects.json`, `device_id`, logs) | bundle discovered after `kimi session list`; session rows not created |
| OpenClaw | `~/.openclaw` (`openclaw.json`, `agents/main/sessions`, `state/openclaw.sqlite`, `workspace/`) | bundle discovered after `openclaw setup --baseline`; no conversation rows created |
| DeepSeek Harness | `~/.dsh/sessions/.../session.v4.jsonl.zstd` (+ `profiles/headless`, `storages/`) | bundle discovered after `dsh --profile headless probe-init` failed closed on missing model credentials; session log created |
| Crush | `~/.local/share/crush` root (`providers.json`, `hyper.json`, `projects.json.lock`) | root observed after `crush models`; `projects.json`/`crush.db` appear after a session |
| MiniMax Code | `~/.minimax` root (`config.yaml`, `.builtin-skills`, `v2/sqlite/runtime-state.sqlite`) | root observed after `mcode provider list`; `v2/sessions` appears after a session |
| Qwen Code | `~/.qwen` root (`extensions/`, `extension-store/`) | root observed after `qwen -l`; `projects/` transcripts appear after a session |
| Continue CLI | `~/.continue/sessions` (`sessions.json`, `logs/cn.log`) | bundle discovered after `cn ls`; session rows not created |
| Hermes Agent | `~/.hermes` root (`logs/agent.log`, `logs/errors.log`) | root observed after `hermes --help`; `state.db` and session stores appear after a session |
| Claude Code | `~/.claude.json` (+ `.claude/backups/`) | settings bundle discovered after `claude mcp list`; project/history transcripts remain unprobed |
| Codewhale | `~/.codewhale/sessions` | bundle discovered after `codewhale sessions`; session files not created |
| Cline CLI | `~/.cline` root (`data/db/sessions.db`) | root observed after `cline history`; `data/tasks` appears after a session |
| Tau | `~/.tau/sessions/<project>/<session>.jsonl` + `index.jsonl` | bundle discovered after `tau -p probe-init` failed closed on missing provider key; session log created |
| OpenHands | `~/.openhands` root | root observed after non-TTY `openhands`; `conversations/` appears after a session |
| oh-my-pi (omp) | `~/.omp/agent/sessions` (+ `agent.db`, logs) | bundle discovered after `omp -p probe-init` failed closed on missing model credentials; session files not created |
| Grok Build | `~/.grok/sessions` (+ `config.toml`, docs/plugins, `session_search.sqlite`) | bundle discovered after `grok -p probe-init` failed closed on missing credentials; session rows not created |
| Freehand | `~/.freehand/sessions` (+ `trace`) | bundle discovered after `freehand -p probe-init` failed closed on missing sign-in; session files not created |
| Antigravity CLI | `~/.gemini/antigravity-cli/brain` (+ config/cache/conversations) | bundle discovered after `agy -p probe-init` failed closed on authentication required; conversation rows not created |
| Muse Code | `~/.local/share/muse/sessions` (+ runtime/local-tracing, `.config/muse` auth lock) | bundle discovered after `muse exec probe-init` failed closed on missing meta credentials; session rows not created |
| Open Interpreter | `~/.openinterpreter` home root (`state_5.sqlite`, logs/memories/queue stores) | root observed after `interpreter exec probe-init` with dead proxy; the companion Windows probe also discovered the `sessions/` bundle with an initial rollout JSONL (session rows remain unprobed) |
| Mistral Vibe | `~/.vibe` root (`logs/vibe.log`, `trusted_folders.toml`, `vibehistory`) | root observed after `vibe -p probe-init` failed closed on missing Mistral API key; `logs/session` appears after a session |
| Amp | Linux/macOS `~/.cache/amp/logs/cli.log` data root | created by `amp --version/--help`; registry expects `amp/threads` after a session |
| iFlow CLI | `~/.iflow` (`settings.json`, `log`) | created by `iflow --version/--help`; `projects` appears after a session |
| Letta Code | `~/.letta/settings.json` | created by `letta --version/--help`; `lc-local-backend/conversations` appears after a session |
| Qoder CLI | `~/.qoder` (auth/logs/tmp) | created by `qodercli --version/--help`; `projects` appears after a session |
| OpenCode | `~/.local/share/opencode`, `~/.config/opencode`, `~/.cache/opencode`, `~/.local/state/opencode` | XDG dirs created by `opencode --version` |
| Copilot CLI | `~/.copilot/logs` + Linux `~/.cache/copilot/pkg`, macOS `~/Library/Caches/copilot/pkg` | logs + versioned runtime cache observed |

No installed probe CLI remained a headless non-observation after the
store-init commands above: Qwen Code, Kimi Code, Crush, OpenClaw, MiniMax
Code, Factory Droid, DeepSeek Harness, Continue CLI, Hermes Agent, Claude
Code, Codewhale, Cline CLI, Tau, OpenHands, oh-my-pi (omp), Grok Build,
Freehand, Antigravity CLI, Muse Code, Open Interpreter, and Mistral Vibe all
created roots or bundles on Linux and macOS. As with the Windows probe, session/history/config **rows** inside the
confirmed roots require an authenticated session, so OS verification marks
these locations `partial` (location observed; file-level behavior unprobed)
rather than `verified`.

The registry reports `partial` on darwin/linux/windows for Auggie, iFlow CLI,
Letta Code, MiMo Code, Pi, Reasonix, Paseo, Devin CLI, Crush, DeepSeek
Harness, Factory Droid, Kimi Code, MiniMax Code, OpenClaw, Hermes Agent,
Tau, Grok Build, Freehand, Antigravity CLI, Muse Code, and Open Interpreter
based on the Windows and Unix probe root/bundle observations (Qwen Code,
Claude Code, Codewhale, and Cline standalone remain `verified` on
darwin/linux with Windows evidence recorded separately; Continue keeps its
darwin/linux `verified` status with Windows evidence recorded separately).
OpenHands remains `verified` on darwin/linux and `unverified` on Windows: the
1.16.0 Windows CLI failed during startup before creating `~/.openhands`.

## Residual unverified surfaces (not headlessly probeable)

After the Dec 2026 path probe and Jan 2027 deep-session probe waves, 54 of 56
surfaces have darwin/linux evidence (37 `verified`, 17 `partial`). The
remaining two are:

| Surface | Why the path store cannot be exercised headlessly |
|---|---|
| `windsurf` | Cascade is a GUI/IDE agent; `~/.windsurf/transcripts/<trajectory>.jsonl` is written only when a Cascade transcript hook is configured in the desktop app, and no official headless CLI creates that path. Manual lab setup: `scripts/verification-kit/setup-windsurf-transcript-hook.py` (see `docs/HOOKS.md`). |
| `junie` | The JetBrains Junie CLI runs headlessly but creates `~/.junie/sessions/` only after an authenticated session; a dead-proxy dummy-auth probe produced no `~/.junie` data directory. |

## Running the Unix probe

`.github/workflows/unix-path-probe.yml` runs on manual dispatch and weekly
(Monday 09:00 UTC). It has two jobs:

1. **Linux** on hosted `ubuntu-latest` (best-effort npm/pip installs, seed,
   snapshot, sensor discovery, deep session probe, coverage delta/artifact
   upload).
2. **macOS** on the repo's self-hosted Apple Silicon runner, never on
   `pull_request`, with the same clean-HOME procedure.

Both jobs also start a keyless loopback model stub (`scripts/probe_model_stub.py`,
supporting OpenAI Chat Completions/Responses, Anthropic Messages, and Gemini
generateContent shapes) and run bounded single-turn sessions through the
installed CLIs in isolated probe homes (`scripts/deep_session_probe.py`). The
probe records only counts, version strings, bundle slugs, and generic blocker
categories — never prompts, model output, raw paths, or tokens. A profile is
marked eligible for real-host-session evidence only when the CLI exited 0,
talked to the local stub, the expected bundle resolved, the sensor parsed at
least one session/event row, and timeline extraction succeeded; command,
install, auth, and parse failures become warnings/blockers, never failures.

Download artifacts with:

```bash
gh run download <run-id> -n unix-path-probe-linux
gh run download <run-id> -n unix-path-probe-macos
```

Each artifact contains `probe-report.json`, `probe-gaps.json`,
`probe-found.json`, `probe-registry.json`, `probe-capabilities.json`,
`probe-tree.json`, `probe-doctor.txt`, `deep-probe-report.json`, and
`deep-probe-tree.json`. Record observations in
`sensor/capabilities/verification_evidence.json` (status, evidence kind, app
version, observed date, source, run/artifact reference, redacted path templates,
and notes), then run `cd sensor && go run ./cmd/gen-coverage -write`. Never edit
`osVerification` or the generated evidence tables by hand; bundle-only
observations stay `partial`, and `verified` requires real-host session
evidence (or an explicitly justified real-host bundle). Coverage counts path
bundles resolved by either the shallow seed probe or the isolated deep-session
probe homes. A probe-derived `partial` entry only regresses when neither any
declared path bundle resolves nor its recorded `observedPaths` template (such
as a root directory that exists before a session creates a deeper store) is
still present in the probe tree; `verified` entries also fail on a deep-probe
parse regression. `scripts/probe_gap_issue.py` opens, updates, or closes a
single tracking issue per OS when regressions appear or clear; gaps stay
warnings rather than failing the probe.
Run `cd sensor && go run ./cmd/verification-watch` for the stale-evidence
(default 180 days), app major-version drift (`-app-versions`), and failed-probe
(`-probe-status`/`-probe-failure`) report; `.github/workflows/verification-watch.yml`
runs it weekly and tracks findings in one issue. GUI/IDE surfaces use the manual
verification kit under `scripts/verification-kit/` (see its README).
