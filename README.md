# Aperture

[![Aperture — see what your agents are doing](docs/images/aperture-lockup.svg)](docs/images/aperture-lockup.svg)

[![CI](https://github.com/therandomsecurityguy/aperture/actions/workflows/ci.yml/badge.svg)](https://github.com/therandomsecurityguy/aperture/actions/workflows/ci.yml)
[![BSD 3-Clause](https://img.shields.io/badge/License-BSD_3--Clause-blue.svg)](LICENSE)
[![Go 1.27.5](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg?logo=go&logoColor=white)](https://go.dev)
[![Node.js 22](https://img.shields.io/badge/Node.js-22-339933.svg)](https://nodejs.org)
[![PQC-only](https://img.shields.io/badge/crypto-PQC--only-b5432a.svg)](docs/HOUSE-RULES.md)

**See what your agents are doing.**

Run the full local demo from a fresh clone (requires Docker with Compose v2):

```bash
git clone https://github.com/therandomsecurityguy/aperture.git
cd aperture
./scripts/quickstart.sh --no-open
# open http://127.0.0.1:8788/app and enter the dashboard token printed by the script
```

Aperture is agentic security observability: a lightweight cross-platform
sensor (macOS / Linux / Windows, ~10 MB static binary) and a central
server that answer the questions security teams actually ask about AI
agents on their fleet:

1. **What agents are running, where, and as whom?** — inventory + attribution
2. **What can each agent reach?** — tools, MCP servers, credentials, blast radius
3. **What did each agent actually do?** — action-grain audit trail
4. **Was any of it risky?** — lethal-trifecta scoring, exfiltration signals, findings
5. **Can we stop it?** — observe → enforce: holds, blocks, mid-flight kill switch

What makes it different:

- **Post-quantum only, end to end.** ML-KEM-1024 sealing, ML-DSA-65/87
  signatures, AES-256-GCM. No RSA/ECDH/X25519 anywhere in controlled code
  paths — a CI audit fails the build on classical asymmetric primitives.
  Releases carry an ML-DSA-87 root signature you can verify offline.
- **Observe before enforcing.** The policy engine first records the
  decisions it *would* make and publishes projection reports; enforcement
  (allow / hold / block / redact) is opt-in, class-by-class, fail-closed.
- **Privacy invariants, CI-tested.** Raw secrets never leave the device
  (on-device redaction); prompt text never lands in the database;
  transcripts are opt-in and sealed ciphertext-only; findings are leads
  for a human, never automated conclusions about people.
- **Dedup by design.** Deterministic ids everywhere; re-pushes merge,
  never double-count; findings recur on one row instead of flooding.
- **Decisions live in the system of record.** Holds, approvals, access
  reviews, revocations, and every retrieval are audit-logged — a chat
  thread is not evidence.

## Status

**v0.11.x** — feature-complete: detection, enforcement, governance,
coverage, interop, and dashboard surfaces are all shipped (see
`docs/RELEASES.md` and the CHANGELOG). Releases are cut automatically
every 5 commits to main, with signed checksums and six prebuilt sensor
binaries.

| Component | What ships |
|---|---|
| `sensor/` (Go) | **56 source surfaces** (Claude Code, Codex, Cursor IDE + CLI, OpenCode, Gemini CLI, Copilot CLI, VS Code/Copilot Chat, Roo/Cline/Kilo family, Goose, Aider, Warp, Zed, Continue, Amp, LM Studio, Qwen Code, Kiro, OpenHands, Claude Desktop/Cowork, ChatGPT Desktop, and more; see [`docs/COVERAGE.md`](docs/COVERAGE.md)); WAL-safe SQLite snapshots + bounded `.zst` artifact support; browser/OS-assistant usage metadata; MCP/credential/hook/skill/inventory discovery; **prompt-secret detection + prevention hook**; on-device redaction; lossless sealed push; self-healing collector (launchd/systemd/Scheduled Task); sealed capture; local sensor hash-chain ledger + direct collector shipping for record digests/enforcement decisions (sensor-owned ML-DSA-65 key, separate collector sensor write token); opt-in enforcement (decision endpoint, kill switch, MCP proxy with result redaction); decoy planting/watch; **vault migration** (Bitwarden MCP preferred, bw/op CLI); release verification |
| `server/` (TypeScript) | Sealed ingest (dedup, fail-closed, per-batch volume caps); Postgres persistence + append-only migrations; identity graph + Agent 360; findings engine; observe-mode policy + projections; signed policy bundles + session capabilities; signed rule catalog distribution (validate/preview/rollout/rollback, historical dry-run + review, audit-logged); generated coverage matrix + checkin telemetry; destination policy; governance (holds, decoys, access reviews); tamper-evident audit chain + ML-DSA-65 checkpoints; external checkpoint anchoring + standalone append-only collector (directory/S3 Object Lock); credential-posture grades; RBAC + OIDC; export registry (13 datasets); Slack alerts; bounded configurable retention; trends; bounded OTLP ingest; Docker image + dashboard |
| `web/` (React) | Token-gated SPA at `/app`: overview with trend sparklines, paginated sessions/actions browsers with machine/tool/user/date filters, findings + evidence drawer, agents, machines, posture, policy, holds, governance, billing, coverage matrix/telemetry, indicators/cases, rule catalog rollout/preview/historical dry-run + false-positive review; automated accessibility and role/viewer-scope page tests |
| `client/` (TS) | `@aperture/client` — zero-dependency SDK; OpenAPI 3.1 at `/api/openapi.json`; read-only MCP tools at `/mcp` |
| `contract/` | Shared event fixtures + cross-language PQC vectors, tested by both pipelines |

## Quick start

### Server + dashboard (one command)

Requires Docker with Compose v2. From the repository root:

```bash
./scripts/quickstart.sh --no-open
# omit --no-open to open the dashboard automatically on macOS/Linux
```

The script will:

1. copy `.env.example` to a **non-secret** `.env` (gitignored, mode `0600`),
2. create generated credentials/keys in `.secrets/` (directory `0700`, files
   `0600`) and migrate any legacy secret values out of `.env`,
3. build the server + dashboard image,
4. generate an ML-KEM-1024 ingest keypair with the private seed in
   `.secrets/ingest_private_seed` and the public key in `.env`,
5. start Postgres and the server with read-only mounted secret files, then
6. seed a clearly synthetic fleet (3 sessions, 25 actions, findings,
   browser/assistant usage, and spend trends) and mint a human
   dashboard token.

Open **http://127.0.0.1:8788/app** and enter the **Dashboard token** it
prints. Repeat runs reuse the same login and are idempotent. Set
`APERTURE_DEMO=0` for an empty server; quickstart generates unique random
credentials and binds published host ports to loopback only. For a real
deployment set `APERTURE_DEMO=0`, use unique secrets, and set
`APERTURE_TLS_TERMINATED=1` behind a trusted TLS proxy — the server refuses
demo credentials and plaintext non-loopback startup outside demo mode.

To point a sensor at the same server, use the **Sensor token** and
public key printed by the script (the sensor uses a different credential
class from the dashboard):

```bash
export APERTURE_SERVER_URL=http://127.0.0.1:8788
export APERTURE_TOKEN=<sensor-token>
export APERTURE_INGEST_PUBLIC_KEY=<public-key-from-.env>
./aperture-sensor push
```

The sensor is independently distributed:

```bash
# Verify the release (ML-DSA-87 root signature)
aperture-sensor verify-release SHA256SUMS.txt SHA256SUMS.txt.sig
shasum -a 256 -c SHA256SUMS.txt

# Scan this machine — read-only, nothing leaves the box
./aperture-sensor scan
./aperture-sensor push --dry-run     # preview what would ship
./aperture-sensor scan --findings    # local observe findings from declarative rules
./aperture-sensor scan --emit events # versioned redacted NDJSON record stream
./aperture-sensor scan --emit indicators # normalized/defanged indicator records
./aperture-sensor scan --spool       # write redacted records to private local spool
./aperture-sensor collect            # loopback OTLP/HTTP GenAI/tool logs collector
./aperture-sensor ship               # durable sealed-ingest spool shipping
./aperture-sensor chain keygen       # sensor ML-DSA-65 record-chain signing key (0600 files)
./aperture-sensor chain status|verify|checkpoint|ship  # local hash chain + direct collector shipping
./aperture-sensor sync               # scheduled cycle: server push + direct chain ship
./aperture-sensor agents --all       # local agent/artifact/hook inventory
./aperture-sensor timeline --json    # offline chronological session reconstruction
./aperture-sensor capabilities       # generated coverage registry (labels, OS verification, trust gates)
./aperture-sensor rules check        # validate 54 built-in rules + operator rules + companion tests
./aperture-sensor rules sync         # fetch + verify ML-DSA-65 signed rule catalog (rollback-protected)
./aperture-sensor doctor             # sources, coverage summary, rule catalog, state, remote auth, collector
```

Schema v2 batches add normalized event types, tool-call/result/permission
correlation, source-reported session lineage, outcome metadata, and native
source provenance while schema v1 remains accepted during rolling upgrades.

### Dashboard preview

Captured from the deterministic demo fleet above:

| Overview | Findings | Approval holds |
|---|---|---|
| ![Aperture overview](docs/images/dashboard-overview.png) | ![Aperture findings](docs/images/dashboard-findings.png) | ![Aperture approval holds](docs/images/dashboard-holds.png) |

![Aperture coverage page](docs/images/dashboard-coverage.png)

### Server configuration

`.env.example` documents the supported settings. The server image runs
as a non-root user, applies append-only migrations at boot, and exposes
`GET /healthz` (liveness) plus `GET /readyz` (DB readiness). SIGTERM/SIGINT
allow in-flight requests to finish before Postgres is closed. Run the
readiness doctor after changing configuration:

```bash
docker compose exec server node dist/cli/main.js doctor
```

It checks token strength, port, ingest/policy/capture keys (fingerprints
only — secrets are never printed), capture keypair consistency, Postgres
connectivity + migrations, and dashboard assets. Blocking checks fail the
command; warnings highlight demo credentials or optional features.

### Operational secret files

Compose never interpolates secret values into container environment
entries. It mounts files from `${APERTURE_SECRETS_DIR:-./.secrets}` into
`/run/secrets` read-only; Postgres reads `POSTGRES_PASSWORD_FILE` and the
server loads each referenced `<NAME>_FILE`. `APERTURE_REQUIRE_SECRET_FILES=1`
makes startup fail if a supported secret is reintroduced as a raw environment
value. The file pointer and the direct value are mutually exclusive.

| Secret file | Loaded setting |
|---|---|
| `postgres_password` | Postgres native `POSTGRES_PASSWORD_FILE` |
| `db_url` | `APERTURE_DB_URL` |
| `api_tokens` | `APERTURE_TOKENS` (comma-separated) |
| `ingest_private_seed` | `APERTURE_INGEST_PRIVATE_SEED` |
| `capture_public_key`, `capture_private_seed` | capture keypair |
| `policy_signing_seed`, `audit_signing_seed` | ML-DSA signing seeds |
| `host_policy` | host egress policy JSON |
| `slack_webhook_url`, `oidc_client_secret` | optional integrations |
| `anthropic_admin_key`, `openai_admin_key` | optional provider billing |
| `aws_credentials` | standard AWS credential file |
| `collector_server_public_key`, `collector_signing_seed`, `collector_write_token`, `collector_read_token`, `collector_public_key`, `collector_sensor_public_keys`, `collector_sensor_write_tokens`, `collector_sensor_write_token` | optional standalone collector pin/tokens/keypair (server mounts write token + collector public key; optional sensor-chain direct shipping uses sensor public keys + per-sensor write tokens in `collector_sensor_write_tokens`, legacy single-token fallback) |
| `demo_token` | quickstart-reused dashboard token (not read by the server) |

Empty optional files leave their feature disabled. Keep host files owned by
the same UID/GID configured in `APERTURE_UID`/`APERTURE_GID` (quickstart sets
these), with directory mode `0700` and file mode `0600`. For direct Linux
process runs, the same `<NAME>_FILE` convention is supported; keep secrets out
of `.env` and container definitions in every deployment. If you relocate the
secret directory, keep it outside the image build context or add an explicit
`.dockerignore` exclusion.

Common production additions:

- `APERTURE_POLICY_SIGNING_SEED_FILE` — mounted vault-only ML-DSA-65 seed
  that signs policy bundles; sensors refuse unsigned bundles when a key is
  configured
- `APERTURE_HOST_POLICY_FILE` — mounted JSON egress rules, e.g.
  `{"paste.rs":"block","*.corp.example.com":"allow"}`
- `APERTURE_CAPTURE_PUBLIC_KEY_FILE` / `APERTURE_CAPTURE_PRIVATE_SEED_FILE` —
  sealed transcript retrieval
- `APERTURE_SLACK_WEBHOOK_URL_FILE` — finding and STEP_UP alerts
- `APERTURE_OIDC_*` — federated sign-in, with `APERTURE_OIDC_CLIENT_SECRET_FILE`
  for the confidential-client secret
- `APERTURE_AUTH_FAILURE_LIMIT` / `APERTURE_AUTH_FAILURE_WINDOW_SECONDS` —
  shared authentication-failure throttling (defaults: 10 failures / 60
  seconds). Independent client-IP and credential-fingerprint buckets are
  stored in Postgres across replicas and shared with browser token login;
  valid credentials are never throttled
- `APERTURE_TRUST_PROXY=1` — trust `X-Forwarded-For` only when a trusted
  proxy overwrites it (otherwise socket addresses are used)
- `APERTURE_AUDIT_ANCHOR_SINKS=collector` / `collector,s3,directory` —
  external audit checkpoint anchoring and append-only collector delivery;
  collector write token/collector public key use mounted `_FILE` inputs.
  See [`docs/AUDIT.md`](docs/AUDIT.md) for the full trust model, S3 Object
  Lock/IAM guidance, backup/restore divergence runbook, and honest limits
- `APERTURE_LOG_FORMAT=json` — emit timestamped JSON lifecycle/metric
  lines with credential-shaped fields redacted (default: human-readable
  text)

### Enforcement (opt-in)

```bash
./aperture-sensor enforce --port 8790        # loopback decision endpoint
./aperture-sensor hooks install --tool all   # wire supported hosts (opt-in; writes agent config; says so)
./aperture-sensor hooks status --tool all    # inspect installed targets
./aperture-sensor mcp-proxy -- <mcp-server>  # gate tools/call before forwarding
```

Supported hook targets: `claude`, `codex`, `gemini`, `opencode`, `cursor`
(shared IDE/Cursor CLI config), `copilot` (shared CLI/VS Code config), `windsurf`, `qwen`, `cline`, `cline-ide`,
`kimi`, `openclaw`, `pi`, `goose`, `droid`, `kiro`, `openhands`, `amp`,
`kilo`, `crush`, `auggie`, `devin`, `junie`, `grok`, `antigravity`, `muse`, `hermes`, `zcode`, `vibe`, `codebuddy`, `codewhale`, `trae`, `jcode`, `minimax`, `iflow`, `freehand`, `tau`, `open-interpreter`, `mimo`, `letta`, `reasonix`, `dsh`, `paseo`, `qoder`, and `omp` (45 adapters). Seven adapters support `--scope managed`
policy paths, covering ten managed-capable surfaces (Claude covers Claude
Code, Claude Desktop, and Cowork; Copilot covers CLI and VS Code). Hooks read a per-user
`0600` token file (`~/.aperture/enforce.token` by default) — raw tokens are
never embedded in agent configuration. `--dry-run`, `--settings`,
`hooks status`, and `hooks uninstall` are available; see
[`docs/HOOKS.md`](docs/HOOKS.md) for host trust gates and failure semantics.
Codex and Open Interpreter require trust review (`/hooks`) before their user
hooks run; MiMo Code loads user plugin files from its config dir under Bun and
`--pure`/`MIMOCODE_PURE` skips external plugins; Letta Code user hooks are
deprecated upstream but functional in `~/.letta/settings.json`; Reasonix is
archived upstream (final v2.61.0) and uses flat native hooks in
`<Reasonix home>/settings.json` (project `.reasonix/settings.json` hooks require
`reasonix trust` and are not modified); DeepSeek Harness loads a local Cordis
plugin via `<DSH_HOME>/cordis.patch.yml` (preserves foreign YAML/comments/`!!js`
expressions; project/profile patches and `--patch` overlays are not modified;
host-level plugin load/missing-file errors can leave the gate inactive);
Paseo mounts a required local directory plugin through
`<PASEO_HOME>/config.json` (sets `pluginsEnabled`, preserves foreign
config/plugins, and requires a daemon restart; waits on Paseo workspace/terminal
commands and provider permission requests, while tool calls inside underlying
agent CLIs remain with those agents' own adapters; v0.22.4 gates permission
requests through the legacy notification event and has no prompt gate); Gemini CLI and Kimi Code CLI hosts treat hook crashes as warnings/fail-open (our scripts exit
2 on reachable errors); the OpenCode plugin supports both v1 and v2 plugin
APIs; OpenClaw, Pi, Amp, and Kilo plugins fail closed for tool calls, and
Crush hooks use `on_error: deny` plus fail-closed exit codes, Auggie
PreToolUse hooks exit 2 on reachable errors, Devin hooks print
`decision: block` JSON on errors (host timeout/crash remains fail-open), and
Junie PreToolUse sets `blockOnError`/`strictJsonOutput`, and Grok PreToolUse
sets `failClosed: true`, Antigravity PreToolUse hooks emit allow/ask/deny JSON
on reachable errors, Muse Code hooks emit `decision: block` JSON on reachable
errors, Hermes `pre_tool_call` sets `fail_closed: true`, ZCode
`PreToolUse` sets `onError: deny` with nested `permissionDecision: deny`
JSON, Mistral Vibe `pre_tool` sets `strict = true` with flat
`decision: deny` JSON, CodeBuddy Code/Qoder `PreToolUse` print nested
`permissionDecision: deny` JSON, CodeWhale `tool_call_before` sets
`continue_on_error = false` and prints fail-closed `decision: deny` JSON on
errors, Trae CLI `PreToolUse` uses Codex-format `onFailure: block` with nested
deny JSON, Open Interpreter `PreToolUse` uses Codex-format `onFailure: block`
with nested deny JSON (script/endpoint errors exit 2 with stderr; the 0.0.71
release has no host fail-closed switch, so host timeout/crash behavior is
release-dependent), Letta Code `PreToolUse` writes the deny/hold/unreachable
reason to stderr and exits 2 (script-level errors fail closed; the host treats
only exit 2 as blocking, so timeout/crash/non-2 errors fail open), Reasonix
`PreToolUse` writes the deny/hold/unreachable reason to stderr and exits 2
(script/endpoint errors fail closed; the host blocks on exit 2 and treats
timeouts/spawn errors as blocking on gating events, while other non-2 exits
including shell exit 127 warn/pass), DeepSeek Harness plugin
`tools/pre-execute` returns a deny decision with the deny/hold/unreachable
reason (hold carries STEP_UP guidance; script/endpoint errors fail closed;
host-level plugin load errors may leave the gate inactive), Paseo plugin
`command.run.before`/`terminal.create.before` throw on deny/hold/unreachable
(waiting hooks fail closed and required plugin load/crash stops the daemon),
`agent.permission.before` denies tool/other permission requests fail-closed on
current main (v0.22.4 uses a legacy SDK response fallback), and underlying
agent tool calls are not intercepted, MiMo Code plugin `tool.execute.before` sets
`output.cancel` and throws on deny/hold/unreachable (script-level errors fail
closed; external plugin rejection fails the call), jcode `pre_tool` prints
nested deny JSON (script-level errors fail closed; host timeout/spawn/crash
fails open), MiniMax Code `PreToolUse` prints
nested deny JSON (script-level errors fail closed; host timeout/spawn/crash
fails open), iFlow CLI `PreToolUse` prints top-level `decision: block` plus
nested deny JSON (script-level errors fail closed; host timeout/spawn/crash
fails open), Freehand `pre_bash` prints the refusal reason to stderr and exits
non-zero (Freehand fails closed on hook errors, timeouts, hook crashes, and
missing binaries; no prompt hook exists), Tau extension `tool_call` blocks
fail-closed on deny/hold/unreachable and handler errors while `input` consumes
credential-shaped prompts and fails open on outage by design, Open Interpreter
`PreToolUse`/`UserPromptSubmit` mirror Codex-format fail-closed tool gating and
fail-open prompt scanning, MiMo Code plugin `session.userQuery.pre` cancels
credential-shaped prompts before the model step and fails open on outage,
Letta Code `UserPromptSubmit` writes credential-shape patterns plus vault
guidance to stderr and exits 2 without echoing the prompt while failing open on
outage, Reasonix `UserPromptSubmit` does the same with flat native hooks and
fails open on endpoint outage by design, DeepSeek Harness plugin
`agent/pre-step` scans direct human user messages and rejects credential-shaped
prompts without echo while failing open on outage, Paseo plugin
`agent.message.before` scans direct/queued human prompts on current main
(v0.22.4 has no prompt gate) and fails open on outage, and omp `tool_call` returns `block: true` with
failing tool_call handlers also blocked by the host (host
execution failures/timeouts remain fail-open where the host lacks a
fail-closed setting). Prompt-secret prevention hooks are installed for Claude
Code, Codex, Gemini CLI, Cursor, Qwen Code, Windsurf, Kimi Code CLI, Cline CLI,
Cline IDE extension, Pi, OpenClaw, Factory Droid, Kiro, OpenHands, Amp, Junie,
Grok Build, Antigravity, Muse Code, Hermes, ZCode, Mistral Vibe, CodeBuddy
Code, Qoder, omp, CodeWhale, Trae CLI, MiniMax Code, iFlow CLI, Tau, Open
Interpreter, MiMo Code, Letta Code, Reasonix, DeepSeek Harness, and Paseo (current main only; v0.22.4 lacks `agent.message.before`; OpenClaw requires conversation access approval; omp input interception covers interactive/RPC
submission, not print/ACP; CodeWhale `message_submit` fires only in the
interactive TUI and `tool_call_before` does not see sub-agent tool calls; Trae
CLI hooks require startup trust and Trae IDE hooks are not managed; MiniMax
Code requires an enabled user hook scope and its project `.minimax/hooks.json`
is not modified; iFlow CLI hooks live in `~/.iflow/settings.json` (strict JSON;
project `.iflow/settings.json` hooks require workspace trust and are not
modified; Tau's extension is disabled by `/extensions` or
`TAU_DISABLED_EXTENSIONS` and its `input` hook also sees interactive-sourced
subagent task prompts; Open Interpreter user hooks require interactive trust
review `/hooks`, its project `.openinterpreter` hooks require project trust and
are not modified, and shared `/etc/codex` system hooks are not modified or
claimed as a managed scope; MiMo Code user plugins require the Bun host
plugin loader and remain disabled by `--pure`/`MIMOCODE_PURE` or
`MIMOCODE_ONLY_CONFIG_DIR_PLUGINS` outside `MIMOCODE_CONFIG_DIR`, and project
`.mimocode` plugins are not modified; Letta Code's harness hooks are deprecated
upstream, its project `.letta` settings require trust and are not modified but
project `hooks.disabled: true` disables user hooks, and Mods are not used
because they fail open on handler errors; Reasonix is archived upstream, uses
flat native user hooks in `<Reasonix home>/settings.json`, its project
`.reasonix/settings.json` hooks require `reasonix trust` and are not modified,
and its host blocks timeout/spawn errors but treats other non-2 exits
(including shell exit 127) as warnings; DeepSeek Harness uses an in-process
Cordis plugin mounted by `<DSH_HOME>/cordis.patch.yml` plus
`<DSH_HOME>/hooks/aperture-policy.mjs`, scans only direct `source.kind:"user"`
messages, and host-level plugin load/missing-file errors may leave the gate
inactive; Paseo mounts a required directory plugin in
`<PASEO_HOME>/hooks/aperture-policy/` through `<PASEO_HOME>/config.json`,
gates Paseo workspace/terminal commands fail-closed, gates only provider
permission requests (not every underlying agent tool call) on current main and
via the legacy notification event on v0.22.4, scans only direct/queued human
prompts on current main, and fails prompt scanning open on outage); jcode and
Freehand expose no synchronous prompt-submission hook, so no prompt gate is
claimed); they fail open on endpoint outage by design.

Policy bundles are ML-DSA-65 signed (server seed in vault; public key
committed at `contract/policy-signing.pub`, embedded in the binary) —
a stolen bearer token alone cannot weaken policy. Shell network
commands (`curl`/`nc`/`ssh`/…) are classified and gated against host
egress rules; live holds become STEP_UP approval requests (Slack +
dashboard → approve grants a time-boxed agent+class exception).
Cooperative enforcement stops mistakes and prompt injection — a fully
hostile process needs a sandbox/VM.

Server-side: `POST /api/v1/enforce/revoke` stops an agent's next call
mid-flight; approving a hold grants a time-boxed, scoped exception.

## Usage examples

Runnable examples live in [`examples/`](examples/README.md):

```bash
./examples/local-scan.sh                  # build sensor in a temp dir + offline findings scan
npm --prefix client run build             # once, for the SDK example
APERTURE_SERVER_URL=http://127.0.0.1:8788 APERTURE_TOKEN=<token> \
  node examples/client-sdk.mjs            # print health, stats, and recent sessions
```

## Development

The root `package.json` dispatches to each module (`npm run sensor:test`,
`npm run server:typecheck`, `npm run web:test`,
`npm run client:check:openapi`, `npm run check`).

```bash
cd sensor && go test ./...                   # Go 1.27.5 (toolchain pinned in go.mod)
cd server && npm install && npm test         # Node >= 22 (DB tier needs APERTURE_TEST_DB_URL)
cd web && npm install && npm test && npm run build
npm --prefix server ci && npm --prefix server run build
npm --prefix client ci && npm --prefix client run check:openapi  # OpenAPI snapshot + SDK drift gate
node scripts/interop.mjs                     # cross-language PQC contract
node scripts/audit-crypto.mjs                # PQC-only rule
(cd sensor && go build -trimpath -gcflags="github.com/aperture-security/aperture/sensor/sources/...=-l" -ldflags="-s -w" -o bin/aperture-sensor ./cmd/aperture-sensor)
python3 scripts/e2e-live.py                  # disposable Compose live retest (Docker)
```

House rules: strict TS, ESM-only, Zod schemas are the single source of
truth (Go mirrors them via shared fixtures), migrations append-only,
**PQC-only crypto** — see `docs/HOUSE-RULES.md`.

## Documentation

- [`docs/HOUSE-RULES.md`](docs/HOUSE-RULES.md) — engineering + crypto rules
- [`docs/RULES.md`](docs/RULES.md) — declarative detection rule format, tests, signed catalog distribution, and CLI
- [`docs/COVERAGE.md`](docs/COVERAGE.md) — generated endpoint coverage matrix, labels, OS verification, and trust gates
- [`docs/VOLUME.md`](docs/VOLUME.md) — retention windows, bounded deletes, ingest/OTLP caps, pagination, and storage controls
- [`docs/HOOKS.md`](docs/HOOKS.md) — live hook adapters, managed scopes, local auth, host limits
- [`docs/FORENSICS.md`](docs/FORENSICS.md) — offline agents/timeline, acquired roots, signed case bundles
- [`docs/RECORDS.md`](docs/RECORDS.md) — versioned NDJSON records, sinks, private spool, durable sealed `ship`
- [`docs/OTLP.md`](docs/OTLP.md) — loopback OTLP/HTTP GenAI/tool logs collector and standard mapping
- [`docs/INDICATORS.md`](docs/INDICATORS.md) — derived defanged indicators, pivots, API/export, viewer scoping
- [`docs/CASES.md`](docs/CASES.md) — server investigation cases, signed portable export/import, RBAC and dashboard view
- [`docs/RELEASES.md`](docs/RELEASES.md) — release cadence, signing, verification
- [`docs/CI-MINUTES.md`](docs/CI-MINUTES.md) — CI budget + self-hosted runners
- [`docs/WINDOWS-PATHS.md`](docs/WINDOWS-PATHS.md) — Windows path verification status
- [`docs/UNIX-PATHS.md`](docs/UNIX-PATHS.md) — Linux/macOS path probe evidence and verification status
- **API contract**: `GET /api/openapi.json` (OpenAPI 3.1) · **MCP**: read-only `aperture_*` tools at `/mcp` · **SDK**: `client/` (`@aperture/client`)
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to contribute
- [`examples/README.md`](examples/README.md) — runnable offline sensor and client SDK examples

## License

BSD 3-Clause — see [LICENSE](LICENSE).
