# Changelog

All notable changes are documented here. Releases are cut automatically
every 5 commits to `main` (see `docs/RELEASES.md`); this file summarizes
each released version.

## v0.14.0 (upcoming)

- Sensor binary headroom restored: CI/release builds now disable inlining only
  in source-parser packages (`-gcflags=".../sensor/sources/...=-l"`), reducing
  every target by roughly 0.9 MB with no feature/privacy/rule-engine changes;
  all six targets regain >1.1 MiB headroom under the 20 MiB cap (above the
  512 KiB target and soft-warning threshold), with size report artifacts
  retained
- Optional Postgres least-privilege role: `scripts/postgres-least-privilege.sql`
  creates/refreshes a login role with normal DML plus SELECT/INSERT-only audit
  tables (no UPDATE/DELETE/TRUNCATE on `audit_log`, `audit_checkpoints`,
  `audit_chain_meta`, or `audit_anchor_deliveries`); `APERTURE_DB_SKIP_MIGRATIONS=1`
  (or `openDb(..., {skipMigrations:true})`) supports app boot after admin-role
  migrations; integration test proves append/read/normal app operations work
  while direct audit mutation is denied; runbook documents superuser/OS limits
- S3/collector deployment preflight: `aperture-collector doctor --check-s3`
  now performs read-only HeadBucket, Versioning=Enabled, Object Lock mode/
  retention compatibility, Public Access Block, and default-encryption checks,
  distinguishing missing IAM read permissions (warnings) from failed
  invariants (failures); server `doctor` warns for same-host directory anchor
  sinks, plaintext collector URLs, and anchor cursor lag/failure/backoff;
  add least-privilege `docs/collector-s3-iam-policy.json` and Object Lock/IAM
  setup checklist in `docs/AUDIT.md`
- Independent collector-export cross-check: `aperture-server audit
  verify-export --collector-export FILE` independently verifies collector
  chain/checkpoint/receipt signatures and compares chain id, head/row count,
  and checkpoint history against the server export, flagging
  `ROLLBACK_OR_TRUNCATION`/`FORK` for older or diverged server exports;
  add read-only `scripts/fetch-collector-export.mjs` token-file helper,
  runbook docs, unit tests, and live e2e coverage
- Sensor local ledger hardening: `sync` verifies the local hash chain before
  shipping and surfaces tampering failures without changing enforcement
  decisions; `doctor` reports local chain verification; new
  `aperture-sensor chain verify-records --spool` correlates spool record
  digests against chain `record.*` entries (detects altered/unknown spool
  records and pending chain records missing from spool without shipping or
  printing record content); docs add OS-level protection guidance
- Hook failure-mode metadata + operator advisories: every live adapter now
  declares host failure mode, prompt-hook failure mode, and Windows execution
  status; `hooks status`/`install`, `agents`, `doctor`, and checkin coverage
  diagnostics surface fail-open/unknown/missing-prompt-gate advisories without
  marking healthy hooks degraded; generated failure-mode matrix in
  `docs/HOOKS.md` (single source with adapter metadata)
- Security/supply-chain watch cleanup: nightly audit workflow pins
  `govulncheck` (`v1.11.0`) and no longer emits a warning for a missing label;
  sensor CI now reports per-target binary size/headroom JSON+Markdown artifacts
  with a 256 KiB soft-headroom warning beside the 20 MiB hard cap
- Verification evidence ledger: bounded non-secret
  `sensor/capabilities/verification_evidence.json` keyed by `(surface, OS)`
  with status, evidence kind, app version, observed date, source,
  artifact/run reference, redacted path templates, and notes; `gen-coverage`
  now derives per-OS statuses and regenerates `contract/coverage.json`,
  generated TS, `docs/COVERAGE.md`, and the Unix/Windows evidence tables;
  validation rejects `verified` without real-host session evidence (or a
  justified real-host bundle), fixture-only promotion, and private
  paths/emails/secrets; `verification-watch` reports stale evidence (>180
  days), app major-version drift, and failed weekly probes; baseline counts
  preserved (33/21/2 Unix, 35/21 Windows)
- Sensor chain hardening + background delivery: collector background schedule
  now runs `aperture-sensor sync` (server push when configured + direct chain
  ship when configured; captures chain env pointers and preserves env on
  self-heal/repair), per-sensor collector write tokens bound to sensor key
  fingerprints (`collector_sensor_write_tokens`, token for sensor A cannot
  write sensor B; legacy single token fallback retained), and enforce-process
  warnings when local chain ledger appends fail without changing fail-closed
  decisions
- Dependency security updates: hono 4.13.28, js-yaml 4.3.3, minimatch 11.0.31
  (npm audit clean; resolves open Dependabot advisories)
- Sensor-side direct hash-chain: private SQLite sensor ledger (`chain.db`)
  chaining digest-only manifests of redacted record-stream records (`scan
  --spool`) and metadata-only enforcement decisions (`enforce` recorder hook +
  optional background shipping); sensor-owned ML-DSA-65 chain keygen and
  `sensor-<fingerprint>-<machinehash>` namespace; signed v2 checkpoints;
  direct collector shipping CLI (`aperture-sensor chain status|verify|checkpoint|ship`)
  with pinned collector receipt verification, durable delivery/backoff state,
  and crash-safe idempotent replay; collector multi-signer support with pinned
  sensor public keys and a separate sensor write token (server/sensor token and
  namespace isolation, `verify --sensor-public-key`); Compose/e2e coverage,
  docs, and Go/TS tests including cross-language protocol vectors
- External audit sinks + S3 Object Lock collector + end-to-end verification:
  server checkpoint publication to S3 Object Lock (`IfNoneMatch: "*"` conditional
  writes, Object Lock retention, AES256, no DeleteObject, deterministic keys)
  and write-once directory sinks with deterministic anchor receipts; collector
  S3 Object Lock store and `verify --s3`; offline `audit verify-export` now
  verifies collector and WORM-anchor receipts, artifact digests, rollback/
  truncation/fork mismatches, and unanchored warnings (`--collector-public-key`);
  explicit `collector doctor --check-s3`; Compose profile/environment wiring
  for S3/dir sinks; live e2e retest extended with collector startup, anchoring,
  collector-head consistency, offline export verification, tamper detection,
  and collector offline verify; docs runbook covers backup/restore divergence,
  Object Lock/IAM/retention caveats, key management, and honest limits
- Server audit anchoring worker + delivery state: signed entry-batch
  streaming and checkpoint publication to the standalone collector, verified
  receipts stored in append-only delivery rows, receipt-gated cursors with
  crash replay idempotence, startup/scheduled catch-up, Postgres advisory-lock
  single-flight, exponential backoff/jitter with content-free persisted errors,
  mounted collector write-token/public-key secrets, anchor status/run APIs +
  CLI commands, enhanced audit verify/export anchor visibility, OpenAPI/SDK
  updates, Compose profile wiring, and doctor checks
- Standalone append-only audit collector (`aperture-collector`): separate
  service/container target with read/write token separation, pinned server
  ML-DSA-65 key verification, signed batch/checkpoint envelopes, ML-DSA-65
  receipts, contiguous sequence/fork/rollback/overwrite rejection, bounded
  read/export APIs (GET/POST only; 405 otherwise), private atomic directory
  storage (exclusive hardlink writes, fsync, symlink refusal), keygen/doctor/
  offline verify commands, Compose `audit-collector` profile, and shared pure
  audit/protocol modules
- Audit checkpoint v2 foundation: stable per-database `chainId`, monotonic
  checkpoint sequence and previous-checkpoint links, deterministic checkpoint
  ids, atomic head/count snapshots under the audit append lock, legacy v1
  checkpoint compatibility, additive export/verify fields, and offline
  `aperture-server audit verify-export` verification of chain, signatures,
  links, and truncation/rollback mismatches
- Zero-dependency SDK brought current with the full public API surface
- Committed OpenAPI snapshot + CI route-coverage gate; new API operations
  fail CI until wrapped in the SDK or explicitly classified as machine/
  binary-only
- Dark/light dashboard themes with system preference, manual toggle, and
  local persistence; both themes pass axe accessibility scans
- Security-assessment remediation: loopback-only demo bindings and random
  quickstart secrets, deployment preflight, viewer row-scoping across
  direct reads and fallback pages, POST-only throttled dashboard login,
  Secure cookies behind TLS, and browser security headers
- Shared, replica-consistent failed-auth throttling with independent client
  and credential-fingerprint buckets, valid-token immunity, trusted-proxy
  handling, and expired PostgreSQL bucket cleanup
- Mounted operational secret files: atomic `<NAME>_FILE` loading, Compose
  read-only secret mounts, raw-environment refusal in containers, and
  quickstart migration to mode-0600 host secret files
- Event schema v2 foundation: additive normalized event types, tool-call /
  result / permission correlation, session lineage, outcome metadata,
  source provenance, append-only migration, export allowlists, and a
  declared endpoint capability registry (schema v1 remains accepted)
- Declarative detection-rule foundation: strict YAML compiler and canonical
  JSON IR, bounded match predicates and ordered sequence windows, shared
  Go/TypeScript parity fixtures, companion rule tests, operator overrides,
  built-in starter rules, and `rules check|list|test` CLI commands
- Endpoint detection wave 1: bounded POSIX/PowerShell/cmd shell projection
  exposed as rule facts, fuzz/parity coverage, 18 additional high-signal
  built-in rules with companion tests, and observe-only local findings via
  `scan --findings`
- Live hook adapter framework: secretless `0600` local token-file auth,
  transactional atomic installs with backups and dry-run/status/uninstall,
  registry-driven paths, managed scopes for six hosts, and Cursor, Copilot
  CLI/VS Code, Windsurf, and Qwen Code adapters
- Cross-platform hook rendering: generated Python hooks ASCII-encode token
  paths/endpoints/event names to avoid Windows backslash and shell-quoting
  failures; OpenCode plugin literals use JS/JSON string escaping; loopback
  hook requests bypass ambient/system proxies
- Offline forensics: `agents` inventory, `timeline` reconstruction with
  acquired home-layout `--path` roots, and portable case bundles with
  SHA-512 manifests, ML-DSA-65 signatures/trust verification, path/symlink
  safety checks, and explicit none/redacted/raw evidence copying
- Local records and durable shipping: versioned redacted NDJSON envelopes
  (`scan_summary`, `session`, `event`, `finding`, `enforcement`), stdout and
  rotating `0600` file sinks (`scan --emit`), private bounded NDJSON spool
  (`scan --spool`), and restart-safe `ship` through existing ML-KEM sealed
  ingest with SQLite offsets, bounded batches, deterministic replay IDs,
  exponential backoff/jitter, and case-bundle input support
- Local OTLP/HTTP logs collector (`collect`): loopback-only default
  `127.0.0.1:4318`, mode-0600 per-user token-file bearer auth, 4 MiB
  compressed/decompressed and depth/count bounds, gzip, OTLP/JSON and bounded
  protobuf logs decoding, standard GenAI/tool/agent semantic mapping into v2
  sessions/actions and usage turns, and private spool output without storing
  raw log bodies or prompts
- Derived indicators: normalized/defanged domains, URLs, public IPs, emails,
  and hashes extracted from redacted action events (URL userinfo/query/fragment
  stripped, private/loopback noise suppressed, per-run cardinality and sample
  pivot caps), `scan --emit indicators` record stream support, server-derived
  `indicators` table with replay-safe counts/pivots, keyset API filters,
  viewer row-scoped export dataset, and dashboard Indicators page
- Server investigation cases: scoped case creation from session IDs or
  filters, session-tree/event/indicator/finding investigation API, viewer
  row-scoping and human-analyst mutation gates, signed metadata-only
  portable bundle export (SHA-512 + ML-DSA-65 via audit/policy key hierarchy;
  JSON and tar.gz), signed bundle import verification, React Cases page, and
  Go sensor verifier compatibility for server-signed bundles
- Signed rule catalog distribution: canonical sorted-key JSON bundles with
  SHA-512 digest + ML-DSA-65 signatures and cross-language vector pin,
  monotonic generations, server upload/validate staged bundles, observe-only
  historical preview with diff/enforcement projection, admin-only
  rollout/rollback/audit entries, React Rules page, and sensor `rules sync`
  with embedded-policy-key verification, SQLite generation/digest state,
  rollback protection, effective-catalog diagnostics, and `--bundle` support
- Coverage transparency: extended endpoint capability registry with labels
  (parser-backed/live/enforceable/trust-gated/managed/deferred/unsupported/
  unverified), per-OS verification, trust gates, parser/path mappings, and
  notes; deterministic generator for `contract/coverage.json`,
  `docs/COVERAGE.md`, and server registry types; updated capabilities/agents/
  doctor CLI output; checkin per-integration coverage telemetry (sessions,
  events, last observed timestamp, hook install state, bounded content-free
  parser diagnostics); append-only `machine_coverage` migration; analyst
  `GET /api/v1/coverage/matrix` API; and dashboard Coverage matrix +
  per-endpoint telemetry view
- Deferred-store hardening and Tier 2 surface expansion: shared
  `sqlitesafe` bounded online-backup snapshot/read-only layer for live
  SQLite/WAL stores (Cursor, Cursor CLI, OpenCode, Warp, Zed, browser
  history, OS assistant, app identity) with symlink/non-regular refusal and
  private snapshot cleanup; bounded `.zst` decompression support for JSON,
  JSONL, task-store, and session artifacts; Kilo task-store surface reusing
  the Cline/Roo family parser with its own slug/path bundle; expanded
  Windows candidate-expansion test coverage and docs
- Detection catalog depth wave 2: 34 additional monitor-only built-in rules
  reaching 54 rules across 11 categories (execution, secrets, exfiltration,
  privilege, persistence, defense evasion, tamper, reconnaissance, impact,
  injection, source control), including encoded/Windows LOLBin execution,
  reverse tunnels, keychain/credential-store/GPG/Docker secret access,
  upload/paste/cloud exfiltration, Docker socket/host namespace/capability
  escalation, authorized_keys/cron/systemd/Run-key persistence, log/security
  control tamper, port/credential/cloud discovery, disk wipe/fork bomb/mass
  kill/backup destruction, and untrusted-read/denied-then-encoded sequences;
  each with independent companion positive/negative fixtures and catalog
  depth/category coverage tests
- Historical rule dry-run and false-positive review: analyst-only
  `POST /api/v1/rules/catalog/dry-run` over bounded filtered historical action
  events (machine/tool/user/agent/session/date filters, optional rule subset
  and inline/staged bundle input) returning per-rule match/session and
  false-positive/true-positive/unreviewed counts plus redacted match metadata
  and sequence citations; append-only `rule_dryrun_reviews` migration and
  upserted `POST /api/v1/rules/catalog/reviews` labels (`false_positive` /
  `true_positive`) joined into subsequent dry-runs, `GET` review list,
  audit-chain `rules.review` entries, OpenAPI/SDK updates, and dashboard Rules
  page dry-run + inline review controls
- Retention and volume controls: configurable env retention windows
  (`APERTURE_RETENTION_*`) for actions/turns/decisions/derived indicators/
  ingest batch ledger, batched bounded deletion with per-table row caps and
  `truncatedTables` reporting instead of unbounded single-statement deletes,
  audit-logged manual/scheduled runs; sealed ingest per-batch action/turn caps
  (413 before persistence); server OTLP/JSON total-record cap (413 before DB
  writes) plus within-request actor/parent/lineage upsert aggregation;
  keyset pagination (`limit` + opaque `after` cursor) for the audit log;
  docs/VOLUME.md and env example settings
- Dashboard accessibility and RBAC coverage: browser-component test suite
  for Cases, Rules, and Indicators pages with automated accessibility
  checks across populated lists, case investigation detail, admin/analyst
  rule controls, dry-run review tables, and viewer access-required state;
  Rules now avoids fetching catalog data for viewers and shows an explicit
  access-required state, with UI role gating plus cross-surface API RBAC
  and viewer-scope tests in the web and server CI jobs
- Privacy canary coverage: end-to-end server test driving fake raw
  prompt/tool-content and secret canaries through sealed ingest (unknown
  raw fields stripped, unmasked secret/prompt evidence rejected `422`),
  OTLP log bodies, sealed capture (ciphertext-only at rest; explicit
  owner retrieval only), metadata-only case export (JSON + tar.gz), read
  APIs, every export-registry dataset, audit export, and a full
  public-schema database scan; logger now redacts raw-content-shaped field
  names (`prompt`, `transcript`, `content`, `body`, `messages`) alongside
  credential keys
- Tier 1 live hook breadth: added Cline CLI (`~/.cline/hooks/PreToolUse.sh`
  `cancel`/`errorMessage` hook), Kimi Code CLI (marked `[[hooks]]` block in
  `~/.kimi-code/config.toml` with preserved foreign TOML), Pi
  (`~/.pi/agent/extensions/aperture-decision.js` `tool_call` gate), and
  OpenClaw (`~/.openclaw/extensions/aperture-policy/` hook-only plugin
  package); 12 live hook adapters now ship. Added
  token-file-only references, loopback proxy bypass, fail-closed renderer
  tests for Python/Node hosts, Windows/unsafe-literal encoding checks,
  foreign-config refusal, docs/HOOKS host limits, and regenerated coverage
  artifacts (29 surfaces, 13 live-capable, 13 pre-action)
- Test hardening: Go fuzz targets (seed corpus in CI) for rule YAML/JSON
  compilation, companion rule-test parsing, OTLP JSON/protobuf parsing and
  bounded gzip body decoding, JSONL artifact scanning, and hook-config payload
  parsing; warm loopback hook-decision endpoint p95 latency guard (<250 ms),
  stale-policy endpoint fail-closed test, concurrent malformed-request
  fail-closed test, and a decision evaluation benchmark
- Hook degradation detection: installed adapters now report `degraded` status
  when the local auth token file is unusable, the required Python runtime is
  missing from `PATH`, or the Cline hook script is not executable; `hooks
  status`, `agents`, `doctor`, and coverage checkin diagnostics
  (`hook-status-warning`) surface the warning instead of treating a broken
  hook as healthy, without exposing token values
- End-to-end live retest (`scripts/e2e-live.py`, wired into the container CI
  job): starts a disposable Compose Postgres + server stack with generated
  mounted secret files, exercises offline acquired-root timeline, sealed
  `push` ingest, signed rule-bundle upload/rollout + sensor `rules sync`,
  server case creation + signed export verified by the offline Go `case
  verify`, and a generated Claude hook decision through the loopback
  enforcement endpoint with synced signed policy and egress-host block; cleans
  up containers/volumes/temp secrets on exit
- Codex managed hook scope: added documented system hooks.json paths
  (`/etc/codex/hooks.json` on macOS/Linux, `ProgramData\OpenAI\Codex\hooks.json`
  on Windows), bringing managed scope to seven adapters / eight managed-capable
  surfaces; user hooks still require interactive trust review, managed hooks
  are trusted by policy, and coverage registry/docs/installer tests are updated
- Performance guards: scan throughput test + benchmark over a synthetic
  2,000-action transcript (parse guard ceiling 5s; local ~50ms) and built-in
  catalog evaluation throughput test + benchmark over 2,000 actions × 54 rules
  (guard ceiling 10s; local ~130ms), completing the performance test layer
- Compose persistence fix: mounted the named PostgreSQL volume at the
  official `/var/lib/postgresql/data` path (previously a typo path meant data
  lived only in the container layer and could disappear on recreation); CI
  compose validation now asserts the volume target, and the stale Cursor
  SQLite/WAL coverage note was refreshed from the capability registry
- Prompt-secret prevention parity: added local `/scan-prompt` hooks for Codex
  (`UserPromptSubmit`), Gemini CLI (`BeforeAgent`), Cursor
  (`beforeSubmitPrompt`), Qwen Code (`UserPromptSubmit`), and Windsurf
  (`pre_user_prompt`) alongside Claude Code, with host-native block responses,
  token-file auth, foreign-hook preservation, idempotent install/uninstall,
  fail-open outage behavior, and Windows/unsafe-literal encoding coverage
- Hooks CLI JSON purity: `hooks install|uninstall|status --json` now emits only
  valid JSON on stdout (human summary lines and legacy-token migration notes
  are suppressed in JSON mode), with CLI tests covering pure JSON, migration
  note suppression, and unchanged human output
- Live Compose e2e expansion: the container CI retest now also verifies the
  installed `hooks status --json` result, blocks a credential-shaped prompt
  through the generated `UserPromptSubmit` hook without echoing the secret,
  passes a clean prompt, and confirms the enforcement log never persists the
  raw prompt
- Prompt-secret prevention completion: added local `/scan-prompt` gates for
  Kimi Code CLI (`UserPromptSubmit` TOML hook), Cline CLI
  (`UserPromptSubmit.sh`), Pi (`input` handler returning `handled` with a
  warning), and OpenClaw (`before_agent_run` block with manifest conversation
  access request); foreign-hook refusal, idempotent lifecycle, runtime
  renderer/node tests, Windows/unsafe-literal encoding, docs, and coverage
  registry notes updated
- Hook lifecycle coverage: exact per-OS managed path assertions for all seven
  managed adapters, managed-scope staging/dry-run/idempotence/foreign-preserve/
  malformed-config tests across every managed target, and a CLI
  `hooks --tool all --json` install/status/uninstall lifecycle test spanning
  all 12 adapters
- Enforcement concurrency fix: policy evaluation now holds the engine read
  lock for the full decision, including kill-switch/revocation reads, so live
  `Revoke`/`Halt`/`Update` calls cannot race in-flight decisions; added a
  concurrent evaluate + kill-switch test that fails under `-race` without the
  fix
- Tier 2 live hook adapter: Goose PreToolUse hook plugin under
  `~/.agents/plugins/aperture-policy/` (`plugin.json` + `hooks/hooks.json`),
  exit 2/stderr deny with `on_failure: block`, transactional foreign-file
  refusal, status/uninstall lifecycle, and runtime/Windows encoding tests.
  Goose `UserPromptSubmit` is observation-only in the host, so no
  prompt-secret gate is claimed; coverage registry/generated artifacts now
  report 14 live-capable and 14 pre-action surfaces (Goose live)
- Tier 2 live hook adapter: Factory Droid `~/.factory/hooks.json` with
  PreToolUse (`onFailure: block`) and UserPromptSubmit prompt-secret gates,
  shell-safe single-line base64-wrapped inline Python for POSIX sh and
  Windows cmd.exe, foreign-event/`hooksDisabled` preservation, transactional
  install/status/uninstall, malformed-config refusal, and runtime/encoding
  tests; coverage registry/generated artifacts now report 30 surfaces with
  15 live-capable and 15 pre-action surfaces
- Tier 2 live hook adapter: Kiro global hook file
  `~/.kiro/hooks/aperture-policy.json` (v1 schema) with PreToolUse and
  UserPromptSubmit/Prompt Submit shell commands, shell-safe inline Python for
  POSIX sh and Windows cmd.exe, stdin or IDE `USER_PROMPT` prompt input,
  fail-closed PreToolUse and fail-open prompt-secret outage behavior, foreign/
  malformed-file refusal, and runtime/encoding tests; Kiro coverage surface now
  live + pre-action (16 live-capable / 16 pre-action across 30 surfaces)
- Goose forensic depth: reads the SQLite `sessions.db` store through bounded
  WAL-safe snapshots with dynamic column discovery across schemas, extracting
  `toolRequest` actions/classification/tool-call IDs, token/model rollups,
  parent/sub-agent lineage, and prompt-secret evidence only from user-visible
  user text (excluding tool responses and internal messages); legacy
  per-session JSONL files already present in SQLite are skipped to avoid
  double counting, malformed rows emit content-free diagnostics, and
  rollup/action/lineage/WAL/dedupe tests validate the contract
- Tier 2 live hook adapter: OpenHands user-level `~/.openhands/hooks.json` with
  `PreToolUse` and `UserPromptSubmit` command entries, shell-safe inline
  Python for POSIX sh and Windows cmd.exe, stdin JSON (`tool_input`/`message`)
  handling, fail-closed PreToolUse and fail-open prompt-secret outage behavior,
  foreign-hook preservation across snake_case/PascalCase/Claude-wrapper layouts,
  duplicate-key/malformed-file refusal, and runtime/encoding tests; OpenHands
  surface now live + pre-action (17 live-capable / 17 pre-action across 30
  surfaces)
- Tier 2 live hook adapter: Amp TypeScript plugin at
  `~/.config/amp/plugins/aperture-policy.ts` with `tool.call` and
  `agent.start` handlers, encoded endpoint/token-file literals and token-file
  auth, `reject-and-continue` fail-closed tool blocking, prompt-secret
  scanning that cancels the turn via `ctx.thread.cancel()` and fails open on
  outage, foreign plugin preservation/refusal, and lifecycle/runtime/encoding
  tests; Amp surface now live + pre-action (18 live-capable / 18 pre-action
  across 30 surfaces)
- Tier 2 live hook adapter: Kilo Code TypeScript plugin at
  `~/.config/kilo/plugin/aperture-policy.ts` auto-loaded by Kilo CLI and the
  VS Code extension, with encoded endpoint/token-file literals and token-file
  auth, fail-closed `tool.execute.before` blocking via thrown errors, command
  and `filePath` extraction, foreign plugin preservation/refusal, and
  lifecycle/runtime/encoding tests; Kilo surface now live + pre-action
  (19 live-capable / 19 pre-action across 30 surfaces) with no prompt-secret
  gate claimed because host `chat.message` cannot reliably block prompts
- Tier 1 live hook adapter: Cline IDE extension extensionless executable hooks
  under `~/Documents/Cline/Hooks/` (`PreToolUse`, `UserPromptSubmit`), using
  the IDE's `preToolUse`/`userPromptSubmit` stdin payloads and
  `cancel`/`errorMessage` responses, executable perms, foreign-script refusal,
  dry-run/idempotent lifecycle, and runtime/encoding tests; Cline surface now
  live + pre-action (20 live-capable / 20 pre-action across 30 surfaces),
  explicitly documenting the host's Unix/macOS-only hook support and separate
  workspace `.clinerules/hooks/` location
- New live-only Tier 2 surface: Crush JSON hooks at
  `~/.config/crush/crush.json` under flat `hooks.PreToolUse` entries with
  `on_error: deny`, shell-safe inline Python command with token-file auth,
  fail-closed exit 2 denial and silent allow preserving host permission flow,
  foreign config/hook preservation, malformed-config refusal, dry-run lifecycle,
  and runtime/encoding tests; registry/docs/README updated to 31 surfaces with
  21 live-capable and 21 pre-action (no prompt-secret gate claimed; no static
  forensic parser yet)
- New live-only Tier 2 surface: Auggie nested Claude-style PreToolUse hooks in
  `~/.augment/settings.json` (matcher `.*` including MCP tools, timeout in
  milliseconds), shell-safe inline Python command with token-file auth and
  fail-closed exit 2 denial, foreign settings/hooks preservation,
  malformed-config refusal, dry-run lifecycle, and runtime/encoding tests;
  registry/docs/README updated to 32 surfaces with 22 live-capable and 22
  pre-action (host timeout/crash remains fail-open; background PromptSubmit
  cannot block so no prompt-secret gate is claimed; no static forensic parser
  yet)
- New live-only Tier 2 surface: Devin CLI nested Claude-style PreToolUse hooks
  under `hooks` in `~/.config/devin/config.json` (matcher `.*`, timeout in
  seconds), shell-safe inline Python with token-file auth and fail-closed
  `decision: block` JSON on deny/hold/unreachable, foreign config/hooks
  preservation, malformed-config refusal, dry-run lifecycle, and
  runtime/encoding tests; registry/docs/README updated to 33 surfaces with 23
  live-capable and 23 pre-action (host timeout/crash remains fail-open;
  UserPromptSubmit blocking behavior is undocumented so no prompt-secret gate
  is claimed; no static forensic parser yet)
- New live-only Tier 2 surface: Junie CLI nested Claude-style PreToolUse +
  UserPromptSubmit hooks in `~/.junie/config.json` (matcher omitted for all
  tools; timeout in seconds; PreToolUse `blockOnError` + `strictJsonOutput`
  fail-closed), shell-safe inline Python with token-file auth, fail-closed
  `decision: block` JSON on tool deny/hold/unreachable, prompt-secret
  UserPromptSubmit gate with fail-open outage behavior and no prompt echo,
  foreign settings/hooks preservation, malformed-config refusal, dry-run
  lifecycle, and runtime/encoding tests; registry/docs/README updated to 34
  surfaces with 24 live-capable and 24 pre-action (no static forensic parser
  yet)
- New live-only Tier 2 surface: Grok Build dedicated hooks file
  `~/.grok/hooks/aperture-policy.json` with PreToolUse (`failClosed: true`,
  timeout 10s, camelCase stdin fields + allow/deny JSON) and UserPromptSubmit
  prompt-secret gate (decision:block without prompt echo, fail-open outage
  behavior), shell-safe inline Python with token-file auth, foreign-file
  refusal, dry-run lifecycle, and runtime/encoding tests; registry/docs/README
  updated to 35 surfaces with 25 live-capable and 25 pre-action (no static
  forensic parser yet)
- New live-only Tier 2 surface: Antigravity named `aperture-policy` group in
  `~/.gemini/config/hooks.json` with PreToolUse (allow/ask/deny JSON exit 0,
  hold maps to ask, command/file-path extraction) and PreInvocation
  prompt-secret gate (`lastUserInput` scan, termination with errorMessage step,
  fail-open outage behavior), shell-safe inline Python with token-file auth,
  foreign-group preservation/refusal, malformed-config refusal, dry-run
  lifecycle, and runtime/encoding tests; registry/docs/README updated to 36
  surfaces with 26 live-capable and 26 pre-action (host execution failures
  remain fail-open; no static forensic parser yet)
- New live-only Tier 2 surface: Muse Code nested Claude-style PreToolUse +
  UserPromptSubmit hooks in `~/.config/muse/settings.json` (requires and
  preserves `schema_version: 1`, adds it when absent, refuses invalid values;
  handler fields limited to the closed host schema), shell-safe inline Python
  with token-file auth, fail-closed `decision: block` JSON on tool
  deny/hold/unreachable, prompt-secret UserPromptSubmit gate with fail-open
  outage behavior and no prompt echo, JSON-string tool_input fallback,
  foreign settings/hooks preservation, malformed-config refusal, dry-run
  lifecycle, and runtime/encoding tests; registry/docs/README updated to 37
  surfaces with 27 live-capable and 27 pre-action (host timeout/crash remains
  fail-open; no static forensic parser yet)
- New live-only Tier 2 surface: Hermes YAML shell hooks in
  `~/.hermes/config.yaml` with `pre_tool_call` (`fail_closed: true`,
  `action: block` JSON on deny/hold/errors) and `pre_llm_call` prompt-secret
  gate (`extra.user_message`, fail-open outage behavior), shlex-compatible
  base64-wrapped inline Python with token-file auth, foreign YAML/hook
  preservation, malformed YAML/structure refusal, dry-run lifecycle, and
  runtime/encoding tests; registry/docs/README updated to 38 surfaces with 28
  live-capable and 28 pre-action (per-hook first-use consent left unchanged;
  no static forensic parser yet)
- Pi forensic depth: added a per-session JSONL transcript parser under
  `~/.pi/agent/sessions/` covering session headers, model changes, user/
  assistant/toolResult/bashExecution messages, provider token usage turns,
  tool-call actions with tool-call IDs and classification, parent-session
  lineage, malformed-line/header diagnostics, and prompt-secret scanning
  limited to user text (excluding tool results/assistant thinking); Pi now
  declares parser-backed + live + pre-action coverage (38 surfaces, 26
  parser-backed forensic, 28 live-capable, 28 pre-action)
- Crush forensic depth: added a per-project SQLite `crush.db` parser
  discovered through the global `projects.json` registry
  (`CRUSH_GLOBAL_DATA`/`XDG_DATA_HOME`/`~/.local/share/crush` and
  `%LOCALAPPDATA%/crush` on Windows) via a new `crush.projects` path bundle,
  with bounded WAL-safe snapshots, project/session dedupe, and dynamic
  columns for schema drift. Emits session usage rollups, `parent_session_id`
  lineage, tool_call / tool_result / shell_command actions with tool-call
  ids, outcomes, exit codes and durations, content-free diagnostics, and
  prompt-secret scanning limited to visible user prompt text (hidden,
  context, summary, subagent, tool/result, reasoning and shell output
  excluded); Crush now declares parser-backed + live + pre-action coverage
  (38 surfaces, 27 parser-backed forensic, 28 live-capable, 28 pre-action)
- OpenClaw forensic depth: added a scanner for per-agent SQLite transcript
  stores (`openclaw-agent.sqlite`: `session_windows` metadata +
  `transcript_events` with bounded zstd payload decoding, WAL-safe snapshots,
  dynamic schema columns, `parent_session_key`/`spawned_by` lineage
  resolution) and legacy/archived JSONL transcripts (`agents/<agentId>/sessions`
  active `.jsonl` plus `.deleted`/`.reset`/`.bak` archives, optional `.zst`,
  and the older flat `sessions/` directory) via the new `openclaw.state` path
  bundle (`OPENCLAW_STATE_DIR`/`OPENCLAW_HOME`/`~/.openclaw` + legacy
  `~/.clawdbot`). Emits usage turns, `toolCall`/`toolResult`/`bashExecution`
  actions with tool-call ids, details duration/exit code/status mapping,
  content-free diagnostics, and prompt-secret scanning limited to visible
  human user prompt text (synthetic/internal/inter-session/runtime-context/
  custom/summary/reasoning/tool/shell content excluded); OpenClaw now
  declares parser-backed + live + pre-action coverage (38 surfaces, 28
  parser-backed forensic, 28 live-capable, 28 pre-action)
- Kimi Code CLI forensic depth: added a session-state/wire-journal parser under
  `~/.kimi-code` / `KIMI_CODE_HOME` via the new `kimi-code.state` path bundle.
  Reads `sessions/<workspaceId>/<sessionId>/state.json` (or legacy
  `session-meta/state.json`), per-agent `agents/<agentId>/wire.jsonl` journals
  and legacy root `wire.jsonl`/`subagents/` plus `imported_sessions/`.
  Parses `turn.prompt`/`turn.steer`, `context.append_message` (including v1.0
  nested function toolCalls), `context.append_loop_event`
  (`step.begin`/`content.part`/`tool.call`/`tool.result`/`step.end`) and
  `usage.record` fallback; emits step usage turns with provider/model/cache
  tokens, tool-call/result actions with call IDs, durations and optional exit
  codes, subagent action tagging, `forkedFrom`/`parent_session_id` lineage, and
  content-free diagnostics. Prompt-secret scanning is limited to human-origin
  main-agent prompts (injected/system/context/subagent prompts, reasoning,
  tool results, and shell output excluded); Kimi Code now declares
  parser-backed + live + pre-action coverage (38 surfaces, 29 parser-backed
  forensic, 28 live-capable, 28 pre-action)
- Factory Droid forensic depth: added a JSONL transcript + settings-usage parser
  under `~/.factory/sessions` (`FACTORY_HOME` / `FACTORY_HOME_OVERRIDE`) via the
  new `factory-droid.sessions` path bundle. Reads per-project
  `<projectKey>/<sessionId>.jsonl` and legacy flat/`btw/` files plus sibling
  `<sessionId>.settings.json`: `session_start` header lineage/subagent
  identification, `message` records with text/thinking/tool_use/tool_result
  blocks, Droid tool classification (`Execute`/`Script`, `Create`, `Read`,
  `Edit`, `LS`, etc.), paired call/result actions with call IDs and derived
  durations, cumulative `tokenUsage` rollups (input/output/cache read/cache
  write) with model/provider metadata, and content-free malformed
  JSONL/header/settings diagnostics. Prompt-secret scanning is limited to human
  user prompts (tool results, hidden `user_only`/`llm_only` messages, system
  reminders, subagent task prompts, reasoning, and tool output excluded);
  Factory Droid now declares parser-backed + live + pre-action coverage
  (38 surfaces, 30 parser-backed forensic, 28 live-capable, 28 pre-action)
- Auggie forensic depth: added an Auggie parser via new `auggie.sessions-v2`
  and `auggie.sessions` path bundles. Current 1.x Pi-format session tree JSONL
  files under `~/.augment/sessions-v2` (`AUGGIE_CODING_AGENT_DIR`/
  `AUGMENT_HOME`) reuse the Pi session parser with the `auggie` slug; legacy
  0.x `~/.augment/sessions/<id>.json` conversations parse metadata/lineage,
  `chatHistory` exchanges, `response_nodes` `tool_use`/`token_usage`,
  `request_nodes` `tool_result_node` pairing, old tool-name classification,
  per-exchange usage turns with cache tokens, derived result durations, and
  content-free malformed JSON/JSONL diagnostics. Prompt-secret scanning covers
  1.x user text and legacy `request_message`; assistant/thinking text, tool
  results, and shell output are excluded. Auggie now declares parser-backed +
  live + pre-action coverage (38 surfaces, 31 parser-backed forensic, 28
  live-capable, 28 pre-action)
- Junie forensic depth: added an event-log parser under
  `~/.junie/sessions` (`JUNIE_HOME`) via the new `junie.sessions` path bundle.
  Reads `events.jsonl` transcripts plus `sessions/index.jsonl` timestamps/parent
  metadata (with session-ID time fallback): top-level `UserPromptEvent`
  prompt-secret scanning (`presentablePrompt` preferred, assistant blocks/tool
  output/file contents excluded), nested `SessionA2uxEvent` `agentEvent`
  parsing with `LlmResponseMetadataEvent` `modelUsage` turns
  (provider/model/input/output/cache read/cache write, replay dedupe),
  stepId-coalesced block updates into actions for terminal commands/exit codes,
  viewed files, file changes, and generic tool blocks, plus content-free
  malformed JSONL/index diagnostics. Junie now declares parser-backed + live +
  pre-action coverage (38 surfaces, 32 parser-backed forensic, 28 live-capable,
  28 pre-action)
- Devin CLI forensic depth: added SQLite `sessions.db` and file-backed
  `sessions/<id>/{meta.json,log.jsonl}` session parsing via the new
  `devin.cli` path bundle (`~/.local/share/devin`, macOS Application Support,
  `%APPDATA%/devin`, Linux legacy roots, `DEVIN_DATA_DIR`/`DEVIN_SESSIONS_DIR`
  overrides). Reads `sessions`/`message_nodes`/`subagent_heads` through
  bounded WAL-safe snapshots with dynamic columns and active-chain parent
  walking from `main_chain_id` (fallback all nodes), plus file-store `node`/
  `subagent_head` records. Parses chat_message roles, message_id/request_id
  dedupe, assistant tool_calls, paired tool results with derived durations,
  metrics token usage turns, subagent child sessions with parent/SubAgentId
  lineage, and content-free malformed JSON/JSONL/row diagnostics.
  Prompt-secret scanning is limited to human-authored main-chain user messages
  (`is_user_input` not false; subagent prompts, system messages, thinking, and
  tool output excluded). Devin CLI now declares parser-backed + live +
  pre-action coverage (38 surfaces, 33 parser-backed forensic, 28 live-capable,
  28 pre-action)
- Antigravity forensic depth: added brain transcript parsing under
  `~/.gemini/{antigravity-cli,antigravity,antigravity-ide,antigravity-backup}/brain`
  via the new `antigravity.brain` path bundle. Prefers
  `transcript_full.jsonl`, then concatenated `chunks/transcript_full/*.jsonl`
  (re-joining lines cut across chunks), then `transcript.jsonl`, then
  `chunks/transcript/*.jsonl`, refusing symlinks/non-regular artifacts.
  Parses step-indexed `USER_INPUT` (visible `<USER_REQUEST>` extraction,
  `USER_EXPLICIT`-only prompt-secret scanning, last `<USER_SETTINGS_CHANGE>`
  model selection plus planner `model` overrides), `PLANNER_RESPONSE` usage
  turns (`input_tokens`/`cache_read_tokens`/`output_tokens`, inferred
  provider, tool-call counts), classified `tool_calls` with native or
  synthesized call IDs, sequential tool-result pairing with derived durations
  and exit codes (named result types and unknown `MODEL` results), timestamp
  range with mtime fallback, and content-free malformed JSONL/tool_calls/usage/
  step-header/truncated-field diagnostics. Assistant content/thinking, system
  metadata, tool output, and `USER_IMPLICIT` prompts are excluded. Antigravity
  now declares parser-backed + live + pre-action coverage (38 surfaces,
  34 parser-backed forensic, 28 live-capable, 28 pre-action)
- Grok Build forensic depth: added native `~/.grok` (or `GROK_HOME`)
  `sessions/<encoded-cwd>/<session-id>/` parsing via the new `grok.sessions`
  path bundle and unified `agent-host/sessions/<uuid>/` SQLite parsing via
  `grok.agent-host`. Native parsing reads `summary.json` (timestamps, model,
  git branch/remotes, parent lineage), compact `chat_history.jsonl`
  transcripts, `usage.json` per-turn token counters (cached read/write split
  from full prompt tokens), and parent-owned `subagents/<child-id>/meta.json`
  links for child `ParentSessionId`/`SubAgentId` lineage. Transcript records
  map genuine user prompts (prompt-indexed or legacy `<user_query>`; synthetic
  and subagent prompts excluded), assistant `tool_calls` (JSON-string/object
  args), correlated `tool_result` actions, and server-side
  `backend_tool_call` records, while system/reasoning/assistant/tool output
  stays unemitted. Unified SQLite stores use bounded WAL-safe snapshots with
  ItemTable manifest/listing/turnModel and cursorDiskKV message blobs ordered
  by a bounded protobuf root, skipping injected/system messages and taking
  precedence over duplicate native IDs. Malformed JSONL/meta/usage/root/message
  data produces content-free diagnostics. Grok Build now declares
  parser-backed + live + pre-action coverage (38 surfaces, 35 parser-backed
  forensic, 28 live-capable, 28 pre-action)
- Muse Code forensic depth: added event-log parsing under
  `~/.local/share/muse/sessions` (`XDG_DATA_HOME` / `MUSE_SESSIONS_DIR`
  override) via the new `muse.sessions` path bundle, walking
  `YYYY/MM/DD/<session-id>/session.jsonl` and nested
  `subagent/<child-id>/session.jsonl` logs. Parses retained frames/markers
  (skipped), microsecond timestamps, metadata/run-model configuration,
  workspace branch metadata, top-level `started` and `user_steer` prompts
  (subagent/scheduled prompts excluded from prompt-secret scanning),
  `model_completed` and approval `automated_review_completed` per-turn usage
  with cache subsets split from full prompt input and reasoning kept inside
  output, assistant tool calls (JSON-string/object args) classified into
  actions with call IDs, tool result batches/legacy results with exit codes
  and effect-derived durations, nested subagent parent/`SubAgentId` lineage,
  and content-free malformed JSONL/tool/usage/header diagnostics. System
  prompts, reasoning, assistant text, and tool output are never scanned or
  emitted. Muse Code now declares parser-backed + live + pre-action coverage
  (38 surfaces, 36 parser-backed forensic, 28 live-capable, 28 pre-action)
- Windsurf forensic depth: added JSONL transcript parsing under
  `~/.windsurf/transcripts` (`~/.codeium/windsurf/transcripts` fallback) via
  the new `windsurf.transcripts` path bundle for transcripts written by the
  `post_cascade_response_with_transcript` Cascade hook. Parses typed steps:
  `user_input` prompts for prompt-secret scanning (rules/planner/code/tool
  payloads excluded and never emitted), `code_action` path writes,
  `planner_response` `tool_calls` arrays, generic command/file/search/web/MCP/
  tool step variants into classified actions with call IDs, paired
  `tool_result` actions with exit codes and derived durations, optional step
  timestamps with mtime fallback, model metadata + rollup turn with
  tool-call count, and content-free malformed JSONL/untyped diagnostics.
  Encrypted `~/.codeium/windsurf/cascade/*.pb` trajectories and `state.vscdb`
  are intentionally not decoded; transcript output requires the transcript
  hook. Windsurf now declares parser-backed + live + pre-action + managed
  coverage (38 surfaces, 37 parser-backed forensic, 28 live-capable, 28
  pre-action)
- Hermes Agent forensic depth: added state/session parsing via the new
  `hermes.home` path bundle (`~/.hermes`, `%LOCALAPPDATA%/hermes`,
  `HERMES_HOME`, `HERMES_DATA_DIR_SUFFIX`, and `profiles/*/`). Reads
  `state.db` SQLite through bounded WAL-safe snapshots with dynamic
  `sessions`/`messages`/`session_model_usage` columns: session lineage/branch/
  model/provider, OpenAI message content (`\x00json:` text parts), assistant
  `tool_calls` JSON into classified actions with call IDs, paired tool results
  with exit codes/decisions and derived durations, and per-model usage turns
  (Hermes canonical uncached input, cache read/write, output including
  reasoning). Legacy `sessions/*.json` snapshots and
  `sessions/<id>.jsonl` diverts are fallbacks when `state.db` lacks the ID;
  snapshots/backups are not read. Prompt-secret scanning is limited to human
  user rows in scan-eligible sessions (cron/subagent/synthetic/display_kind
  marker prompts, system prompts, reasoning, assistant text, and tool output
  excluded). Content-free malformed JSON/JSONL/tool-call/SQLite diagnostics.
  Hermes now declares parser-backed + live + pre-action coverage (38 surfaces,
  38 parser-backed forensic, 28 live-capable, 28 pre-action)
- Cursor CLI live depth: the existing Cursor hook adapter now covers Cursor
  CLI (`cursor-agent`) through the shared `~/.cursor/hooks.json` user hooks
  file (and project `.cursor/hooks.json`), with `preToolUse` tool gating and
  native `permission: deny` responses; `hooks status`/checkin coverage
  telemetry report the installed hook for both Cursor surfaces. Cursor CLI now
  declares live + pre-action coverage (38 surfaces, 38 parser-backed forensic,
  29 live-capable, 29 pre-action); headless `-p` runs skip
  `beforeSubmitPrompt`, so prompt-secret prevention is not claimed there
- ZCode endpoint depth: added ZCode forensic parser and live hook adapter.
  Reads `~/.zcode/cli/db/db.sqlite` (`ZCODE_SESSION_DB_PATH`/
  `ZCODE_SESSION_DB` override or absolute `storage.sessionDbPath` in
  `~/.zcode/cli/config.json`) through bounded WAL-safe snapshots with
  dynamic `session`/`message`/`part`/`tool_usage`/`turn_usage`/`model_usage`
  columns: session lineage/child task types, visible human user text prompts
  for prompt-secret scanning (synthetic/hidden/reminder/subagent/reasoning/
  assistant/tool output excluded), assistant tool parts into classified
  call/result actions with call IDs, state/usage durations, exit codes and
  allow/deny/ask approval decisions, and usage turns from `model_usage`
  (fallback `turn_usage` or assistant message tokens). Live `PreToolUse` +
  `UserPromptSubmit` process hooks in `~/.zcode/cli/config.json`
  `hooks.events` (preserves foreign config, enables `hooks.enabled`,
  `PreToolUse` sets `onError: deny` and nested deny JSON; prompt hook fails
  open on outage by design). ZCode now declares parser-backed + live +
  pre-action coverage (39 surfaces, 39 parser-backed forensic, 30
  live-capable, 30 pre-action)
- Mistral Vibe endpoint depth: added Vibe forensic parser and live hook
  adapter. Reads `~/.vibe/logs/session` (`VIBE_HOME`,
  `VIBE_SESSION_LOGGING__SAVE_DIR`, or absolute `session_logging.save_dir` in
  `config.toml` override) session directories containing `meta.json` and
  `messages.jsonl`: session lineage/`child_sessions` subagent links, git
  branch, bounds, LLMMessage rows, assistant `tool_calls` into classified
  call/result actions with call IDs, `tool_result.duration` seconds-to-ms and
  structured exit codes, MCP tool normalization, and a usage rollup from
  `token_usage` (cached input split out) or legacy `stats`. Prompt-secret
  scanning is limited to human user prompts (injected/reminder, manual shell,
  system, subagent, reasoning, assistant, and tool output excluded). Live
  `pre_tool` + `pre_agent` hooks in `~/.vibe/hooks.toml` via managed marker
  block preserving foreign TOML: `pre_tool` sets `strict: true` and flat deny
  JSON on deny/hold/errors; `pre_agent` matches main, blocks credential-shaped
  prompts with flat deny JSON, and fails open on outage by design. Vibe now
  declares parser-backed + live + pre-action coverage (40 surfaces, 40
  parser-backed forensic, 31 live-capable, 31 pre-action)
- CodeBuddy Code endpoint depth: added CodeBuddy forensic parser and live hook
  adapter. Reads OpenAI Responses-style JSONL transcripts under
  `${CODEBUDDY_CONFIG_DIR:-~/.codebuddy}/projects/<mangled-cwd>/<session-id>.jsonl`
  plus nested `subagents/agent-*.jsonl` files: user/assistant message content,
  `function_call` actions with call IDs, `function_call_result` exit codes from
  structured output or `Exit Code:` text plus optional durationMs, subagent
  lineage, ignored reasoning/summary/title records, prompt-secret scanning
  limited to real human user messages (skipRun/compact/meta/compaction/summary/
  teammate/sidechain flags and injected prefixes excluded), content-free
  malformed JSONL diagnostics, symlink refusal, and a zero-token rollup turn
  with model/tool-call metadata. Live `PreToolUse` + `UserPromptSubmit` nested
  hooks in `~/.codebuddy/settings.json` (`CODEBUDDY_CONFIG_DIR` respected;
  preserves foreign config; malformed JSON refused): PreToolUse emits nested
  deny JSON on deny/hold/unreachable errors and stays silent on allow;
  UserPromptSubmit blocks credential-shaped prompts with continue:false without
  echoing and fails open on outage by design. CodeBuddy now declares
  parser-backed + live + pre-action coverage (41 surfaces, 41 parser-backed
  forensic, 32 live-capable, 32 pre-action)
- Qoder CLI endpoint depth: added Qoder forensic parser and live hook adapter.
  Reads Claude-Code-shaped per-project JSONL under
  `${QODER_CONFIG_DIR:-~/.qoder}/projects/<encoded-project>/<session-uuid>.jsonl`:
  user/assistant text and tool_use/tool_result blocks, streaming chunk dedupe
  by requestId with fullest-call semantics, per-turn usage tokens, git branch/
  bounds, tool_use actions with call IDs, paired tool_result actions with
  derived durations and text-derived Exit Code values, content-free malformed
  JSONL/header diagnostics, symlink refusal, and prompt-secret scanning limited
  to visible human user text blocks (sidechain/meta/compaction/reminder/
  assistant/tool output excluded). Live PreToolUse + UserPromptSubmit nested
  hooks in `~/.qoder/settings.json` (`QODER_CONFIG_DIR` respected; preserves
  foreign config; malformed JSON refused): PreToolUse emits nested deny JSON on
  deny/hold/unreachable errors and stays silent on allow; UserPromptSubmit
  blocks credential-shaped prompts with exit 2 + stderr reason and fails open
  on outage by design. Qoder now declares parser-backed + live + pre-action
  coverage (42 surfaces, 42 parser-backed forensic, 33 live-capable, 33
  pre-action)
- oh-my-pi (omp) endpoint depth: added omp forensic adapter reusing the Pi
  session parser with the omp slug and discovering `~/.omp/agent/sessions`
  (`PI_CODING_AGENT_DIR`), named profiles
  (`~/.omp/profiles/<name>/agent/sessions`), and XDG roots
  (`$XDG_DATA_HOME/omp[/profiles/<name>]/sessions`), refusing symlinks and
  emitting content-free malformed-header diagnostics. Live extension module at
  `<agentDir>/hooks/pre/aperture-decision.js` (default `~/.omp/agent`,
  `OMP_PROFILE`/`PI_PROFILE` and `PI_CODING_AGENT_DIR` aware) with `tool_call`
  fail-closed block/reason responses and `input` interactive/RPC prompt-secret
  consumption (`handled:true` + warning, fail-open on outage; print/ACP input
  excluded by host). omp now declares parser-backed + live + pre-action
  coverage (43 surfaces, 43 parser-backed forensic, 34 live-capable, 34
  pre-action)
- CodeWhale endpoint depth: added CodeWhale forensic parser and live hook
  adapter. Reads `{schema_version, metadata, messages}` JSON session documents
  under `${CODEWHALE_HOME:-~/.codewhale}/sessions` with a read-only
  `~/.deepseek/sessions` fallback only when `CODEWHALE_HOME` is unset:
  metadata/parent lineage, Anthropic-style text/thinking/tool_use/tool_result
  blocks, tool_use actions with call IDs, paired tool_result actions with
  trailing `Command exited with code N` shell exit codes, journal active-branch
  `created_at` stamps when alignable (else 1 ms synthetic records), zero-token
  model/tool-call rollup, prompt-secret scanning limited to human user text
  (turn_meta/runtime events/system/developer/reminder/assistant/thinking/tool
  output excluded), symlink refusal and content-free malformed diagnostics.
  Live marker-block hooks in CodeWhale `config.toml` (`CODEWHALE_HOME`/
  `CODEWHALE_CONFIG_PATH`/`DEEPSEEK_CONFIG_PATH` aware; preserves foreign TOML;
  enables `[hooks].enabled`; refuses malformed/ambiguous config): `tool_call_before`
  sets `continue_on_error = false`/`background = false` with fail-closed JSON
  decisions, and `message_submit` blocks credential-shaped prompts with
  structured reason JSON + exit 2 without echoing and fails open on outage.
  CodeWhale now declares parser-backed + live + pre-action coverage (44
  surfaces, 44 parser-backed forensic, 35 live-capable, 35 pre-action)
- Trae CLI endpoint depth: added Trae CLI (`traex`) Codex-family rollout
  parser and Codex-format live hook adapter. Reads
  `${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/sessions/YYYY/MM/DD` and
  `archived_sessions/` with live-over-archive dedupe, stable thread UUID
  filename fallback for resumed segments, session_meta/lineage/git fields,
  prompt-secret scanning limited to `event_msg` `user_message` /
  `item_completed` `UserMessage` / `history_mutation` display completions and
  provenance-marked user items (runtime response_item/raw injections,
  assistant, reasoning, and tool output excluded; legacy prompt mirrors
  deduped), history_mutation append and response_item tool calls/results with
  call_id dedupe, shell `-lc` script extraction, output flattening, trailing
  exit-code text plus item_completed outcome fallback, derived durations,
  token_count/token_usage_record usage turns (response_id dedupe), zero-token
  fallback rollup, symlink refusal and content-free malformed JSONL
  diagnostics. Live marker-identified hooks in
  `${TRAECLI_HOME:-${TRAE_HOME:-~/.trae}/cli}/hooks.json` preserve foreign
  hooks/config and refuse malformed JSON: PreToolUse sets matcher `*` +
  onFailure:block with nested deny JSON (host timeout/crash limit
  unverified), UserPromptSubmit blocks credential-shaped prompts with
  decision:block without echo and fails open on outage. Trae now declares
  parser-backed + live + pre-action coverage (45 surfaces, 45 parser-backed
  forensic, 36 live-capable, 36 pre-action)
- jcode endpoint depth: added jcode session snapshot/journal forensic parser
  and live pre_tool hook adapter. Reads
  `${JCODE_HOME:-~/.jcode}/sessions/<id>.json` plus optional
  `<id>.journal.jsonl` append entries (message-id dedupe and stale-entry
  filtering): metadata/fork parent lineage/git branch/model/provider bounds,
  text/reasoning/tool_use/tool_result content blocks, human-only prompt-secret
  scanning excluding display-role system/background notices, tool results,
  system reminders, scheduled-task prompts and legacy runtime delivery
  envelopes, classified tool calls with call IDs, paired tool results with
  trailing Exit code text and tool_duration_ms durations, raw token_usage
  counters as turns with zero-token rollup fallback, symlink refusal and
  content-free malformed snapshot/journal diagnostics. Live marker-managed
  `[hooks] pre_tool` entry in `$JCODE_HOME/config.toml` plus
  `hooks/aperture_pre_tool.py` script (preserves foreign TOML, refuses
  malformed/ambiguous config or existing foreign pre_tool): script reads
  JCODE_HOOK_TOOL_NAME/stdin tool JSON, prints nested deny JSON on
  deny/hold/unreachable (script errors fail closed; host timeout/spawn/crash
  fails open; JCODE_HOOK_PRE_TOOL env override wins), with no prompt gate
  claimed because jcode lacks a synchronous prompt-submission hook. jcode now
  declares parser-backed + live + pre-action coverage (46 surfaces, 46
  parser-backed forensic, 37 live-capable, 37 pre-action)
- MiniMax Code endpoint depth: added MiniMax Code (mcode) v2 session forensic
  parser and live PreToolUse + UserPromptSubmit hook adapter. Reads
  `${MINIMAX_DATA_DIR:-${MAVIS_DATA_DIR:-~/.minimax}}/v2/sessions` dated session
  dirs (profiles/`MINIMAX_PROFILE` and legacy `~/.mavis` fallback), canonical
  `messages.jsonl` envelopes (Pi user/assistant/toolResult/bashExecution),
  legacy `snapshot.json` + `ledger.jsonl` replay, and SQLite session metadata
  for lineage/effective model; human-only prompt scanning with
  genuineUserQueryText/wake/reminder/synthetic/task-report exclusions,
  classified tool calls, paired results with structured or trailing exit codes
  and derived durations, usage turns with zero rollup, symlink refusal and
  content-free malformed diagnostics. Live marker-identified hooks in
  `<data dir>/hooks.json` plus two Python scripts (preserves foreign
  hooks/config; refuses malformed JSON/non-regular files; enables scope only
  without foreign hooks): PreToolUse prints nested deny JSON on
  deny/hold/unreachable with script errors fail-closed; UserPromptSubmit
  blocks credential-shaped prompts with decision:block without echo and fails
  open on outage; host timeout/spawn/crash fails open by design; project
  `.minimax/hooks.json` is not modified. MiniMax Code now declares
  parser-backed + live + pre-action coverage (47 surfaces, 47 parser-backed
  forensic, 38 live-capable, 38 pre-action)
- iFlow CLI endpoint depth: added iFlow CLI session forensic parser and live
  PreToolUse + UserPromptSubmit hook adapter. Reads
  `${IFLOW_HOME:-~/.iflow}/projects/<encoded-project>/<session-id>.jsonl`
  append-only history (user prompts string/mixed text+image, assistant
  text/thinking/tool_use records with model/usage metadata, user tool_result
  records with toolUseResult metadata); human-only prompt scanning excludes
  tool results, compaction summaries, meta/sidechain/non-external user
  records, images, reasoning, assistant text, and tool output; classified
  actions dedupe repeated interactive tool-loop calls by call ID, pair results
  with structured exitCode or host exit-code text and derived durations, emit
  usage turns with cache counters and per-message tool-call counts, and fall
  back to a zero-token session_rollup for interactive sessions with 0/0 usage;
  symlinks refused and malformed JSONL diagnostics content-free. Live marker
  groups plus Python scripts in `~/.iflow/settings.json` / `<config dir>/hooks`
  preserve foreign settings/hooks and refuse malformed JSON, comments,
  non-regular files, and foreign scripts; PreToolUse prints top-level
  decision:block plus nested deny JSON because iFlow drops nested-only stdout
  JSON (script errors fail closed; host timeout/spawn/crash fails open);
  UserPromptSubmit exits 2 with a stderr reason without echo for
  credential-shaped prompts and fails open on outage; project
  `.iflow/settings.json` hooks require workspace trust and are not modified,
  and IFLOW_HOME relocates sessions while the current host hook loader reads
  `~/.iflow/settings.json`. iFlow CLI now declares parser-backed + live +
  pre-action coverage (48 surfaces, 48 parser-backed forensic, 39 live-capable,
  39 pre-action)
- Freehand endpoint depth: added Freehand session forensic parser and live
  fail-closed pre_bash hook adapter. Reads
  `${FREEHAND_HOME:-~/.freehand}/sessions/<session-id>/` metadata
  (`session.json` identity/created/worktree branch, `config.json`
  provider/model, optional headless `task.md`) plus append-only
  `log/journal.jsonl` events; human-only prompt scanning strips leading
  `<context>` blocks, skips `context_only` shared content, and never scans or
  emits assistant text, reasoning, tool args descriptions/file contents,
  tool results/output files, or summaries. Journal tool calls use synthesized
  stable call IDs paired sequentially by tool name with tool_result/
  tool_error events preserving exit codes and durations; model_call usage
  turns split cache read/write out of normalized input tokens and attach
  per-response tool-call counts, falling back to a zero-token session_rollup.
  Symlinks refused and malformed metadata/JSONL diagnostics content-free.
  Live user-only `hooks.pre_bash` entry plus Python script in
  `$FREEHAND_HOME/config.json` / `<config dir>/hooks` preserve foreign
  settings/hooks and normalize string/object/array entries; pre_bash posts
  stdin `{event,session,cwd,command}` to `/decide`, fails closed with stderr
  reason + exit 2 on deny/hold/unreachable, and stays silent on allow. Hook
  timeouts, hook crashes, missing binaries, and runner errors also fail closed
  by Freehand's design. No synchronous prompt-submit hook exists, so no prompt-secret gate
  is claimed; no project or managed config layer exists. Freehand now
  declares parser-backed + live + pre-action coverage (49 surfaces, 49
  parser-backed forensic, 40 live-capable, 40 pre-action)
- Tau endpoint depth: added Tau per-project Pi-lineage JSONL session parser
  and live Python extension hook adapter. Reads
  `${TAU_HOME:-~/.tau}/sessions/<project-dir>/<session-id>.jsonl` plus
  `<session-stem>.subagents/<id>.jsonl` child transcripts and `<id>.json`
  lineage/model/bounds sidecars (directory parent fallback when malformed);
  parses session_info, model_change, user/assistant/toolResult/bashExecution/
  custom/summary messages, legacy assistant tool_calls and role=tool results,
  compaction/branch summary usage, and ignores bookkeeping; human-only prompt
  scanning excludes subagent sessions, custom notifications, summaries,
  reasoning, assistant text, tool contents/output, and titles. Native
  toolCall IDs and toolCallId pairing preserve exit codes/durations; bash
  execution records emit paired actions; usage turns carry cache counters
  and per-message tool-call counts with zero-token rollup fallback; symlinks
  refused and malformed diagnostics content-free. Live extension
  `<TAU_HOME>/extensions/aperture-policy.py` preserves foreign files and
  refuses symlinked/non-regular paths or foreign file: `tool_call` blocks
  fail-closed on deny/hold/unreachable/errors; `input` consumes
  credential-shaped interactive prompts without echo and fails open on
  outage; extension-sourced inputs skipped, while Tau labels subagent task
  prompts interactive too. Tau now declares parser-backed + live + pre-action
  coverage (50 surfaces, 50 parser-backed forensic, 41 live-capable, 41
  pre-action)
- Open Interpreter endpoint depth: added Open Interpreter (Rust Codex-family
  fork) rollout forensic parser and live Codex-format hook adapter. Reads
  `${INTERPRETER_HOME:-~/.openinterpreter}/sessions/YYYY/MM/DD` and
  `archived_sessions/` (INTERPRETER_HOME used verbatim; CODEX_HOME ignored;
  live wins over archived duplicates; bounded `.jsonl.zst`; filename thread
  UUID fallback); parses session_meta/git branch/model_provider/subagent and
  fork lineage, turn_context model/provider, user_message/item_completed/
  token_count/agent_message/legacy exec/mcp/patch end outcomes, response_item
  calls/outputs/web searches, token_usage_record, and compacted records.
  Prompt-secret scanning is limited to event_msg user_message and
  item_completed UserMessage text with mirror dedupe; response_item runtime
  injections, assistant/agent text, reasoning, summaries, tool arguments, and
  tool output are never prompt-scanned or emitted as prompt text. Native
  call_id pairing preserves function/custom/local-shell results, exit codes,
  statuses, and durations (explicit outcome duration authoritative; text
  exit-code fallback); usage turns split cache reads and writes out of input
  and prefer deduped token_usage_record responses over token_count snapshots,
  with per-turn tool-call counts and zero-token rollup fallback; symlinks
  refused and malformed JSONL diagnostics content-free. Live
  `$INTERPRETER_HOME/hooks.json` preserves foreign hooks/config and refuses
  malformed/non-object/non-array or non-regular files: PreToolUse sets
  matcher `*` and `onFailure:block` (current main; release 0.0.71 has no host
  fail-closed switch), reduces shell `-lc` arrays, extracts path targets,
  prints nested deny JSON on deny/hold/unreachable while printing `{}` on
  allow, and exits 2 with stderr on script/endpoint errors; UserPromptSubmit
  blocks credential-shaped prompts with decision:block without echo and fails
  open on outage by design. Hooks require `/hooks` trust review; project
  `.openinterpreter` hooks require trust and are not modified; shared
  `/etc/codex` system hooks are not claimed. Open Interpreter now declares
  parser-backed + live + pre-action coverage (51 surfaces, 51 parser-backed
  forensic, 42 live-capable, 42 pre-action)
- MiMo Code endpoint depth: added MiMo Code OpenCode-lineage SQLite forensic
  parser and live TypeScript plugin adapter. Reads
  `<MIMOCODE_HOME>/data/mimocode.db` (absolute home) or
  `${XDG_DATA_HOME:-~/.local/share}/mimocode/mimocode.db` with MIMOCODE_DB
  override through WAL-safe snapshots; parses session parent lineage/bounds,
  message model/provenance/summary/fresh-input+cache usage counters, and
  text/reasoning/tool/file/step/compaction parts with content-free malformed
  row diagnostics. Prompt-secret scanning is limited to non-synthetic,
  non-ignored user text in root sessions without provenance/summary/internal
  agents; child prompts, assistant text/reasoning, tool contents/output, and
  raw DB payloads are excluded. Tool parts emit deduped classified call/result
  actions with native callIDs, bash metadata.exit, error exit 1, exit-code
  text fallback, start/end durations, websearch egress fetch mapping, actor
  agent mapping, and apply_patch path extraction; assistant token messages
  become turns with per-message tool-call counts and zero-token rollup
  fallback; child sessions carry lineage. Live user plugin
  `<config dir>/plugin/aperture-policy.ts` preserves foreign plugin files and
  refuses symlinked/non-regular/foreign files: `tool.execute.before` posts
  tool id/args to /decide and sets output.cancel plus throws fail-closed on
  deny/hold/unreachable errors (script catches all errors; external plugin
  rejection fails the call); `session.userQuery.pre` posts visible user query
  text to /scan-prompt, cancels credential-shaped prompts before the model
  step without echo, and fails open on outage by design. `--pure`/MIMOCODE_PURE
  skips external plugins; Node builds and MIMOCODE_ONLY_CONFIG_DIR_PLUGINS
  require MIMOCODE_CONFIG_DIR; project plugins are not modified and no managed
  scope is invented. MiMo Code now declares parser-backed + live + pre-action
  coverage (52 surfaces, 52 parser-backed forensic, 43 live-capable, 43
  pre-action)
- Letta Code endpoint depth: added Letta Code local-backend transcript forensic
  parser and live user settings hook adapter. Reads
  `${LETTA_LOCAL_BACKEND_DIR:-${LETTA_CONFIG_DIR:-$HOME/.letta}/lc-local-backend}/conversations/`
  (absolute LETTA_CONFIG_DIR honored; relative value rejected like host;
  LETTA_HOME ignored; Letta Cloud/API conversations and client memory-reflection
  transcripts not decoded), parsing conversation.json bounds/model/subagent
  markers, current/legacy manifest formats, and messages.jsonl user/assistant/
  toolResult messages with text/thinking/toolCall/toolResult parts and strict
  root-human prompt gating excluding compaction summaries and injected
  system-reminder/task-notification/system-alert/skill wrappers, image/audio/
  video payloads, assistant text/reasoning, tool contents/output, subagent/
  agent-free prompts, and raw JSONL. Tool calls emit classified call/result
  actions with native callIDs, bash alias normalization, web fetch/agent
  mapping, ApplyPatch path extraction, error exit 1, bash exit-code text
  fallback (foreground success 0), and derived durations; duplicate snapshots
  use latest; assistant usage turns preserve fresh input/output plus cache
  counters with per-message tool-call counts and zero-token rollup fallback;
  child conversations carry SubAgentId without guessing ParentSessionId;
  symlinks refused and malformed manifests/rows/JSONL diagnostics content-free.
  Live marker command hooks in `<config dir>/settings.json` (default
  ~/.letta/settings.json; absolute LETTA_CONFIG_DIR honored) preserve foreign
  settings/hooks and refuse malformed/non-object/non-array/symlinked artifacts:
  PreToolUse sets matcher `*`, timeout 10000 ms, quiet true, extracts commands/
  cmd/path/ApplyPatch targets, posts to /decide, exits silently on allow, and
  writes deny/hold/unreachable reasons to stderr plus exit 2 (script-level
  errors fail closed; host timeout/crash/non-2 fail open; project
  hooks.disabled:true disables hooks); UserPromptSubmit posts prompt text to
  /scan-prompt, blocks credential-shaped prompts with stderr pattern names and
  vault-push guidance without echo, and fails open on outage by design. Hooks
  are deprecated upstream but functional; Mods are not used (fail open on
  handler errors); project .letta settings require trust and are not modified;
  no managed scope is invented. Letta Code now declares parser-backed + live +
  pre-action coverage (53 surfaces, 53 parser-backed forensic, 44 live-capable,
  44 pre-action)
- Reasonix endpoint depth: added Reasonix (upstream archived/discontinued,
  final v2.61.0) final-format local session forensic parser and live user
  settings hook adapter. Reads `<state>/sessions/`, per-project
  `<state>/projects/<slug>/sessions/`, and subagent
  `<sessions>/subagents/<ref>.jsonl` + `<ref>.meta.json` sidecars under the
  state root (`REASONIX_STATE_HOME` expanded/absolute override, otherwise
  `REASONIX_HOME` expanded/absolute with Unix `~/.reasonix` and Windows
  `%APPDATA%/reasonix` / `%USERPROFILE%/AppData/Roaming/reasonix` defaults).
  Replays authoritative `<session>.events.jsonl` native replace/append
  records (schemas 1, 3, 4, 5) and legacy schema 2 message DAGs with
  selected-head patch/redaction/system/fork/rewind/select/retire
  materialization, with primary provider.Message JSONL fallback and
  content-free diagnostics for malformed/foreign logs, branch metadata,
  telemetry, and symlink/non-regular refusal. Prompt-secret scanning is
  limited to genuine human root-user text (raw_content preferred,
  host_authored/origin=host excluded, leading transient blocks, executor
  handoffs, trailing delivery-runtime/execution-policy/memory-recall blocks,
  plan-mode markers, synthetic turns, and mid-turn host notices stripped);
  subagent/compaction prompts, assistant text/reasoning, images, tool
  arguments' file contents, and tool outputs are never scanned or emitted.
  Tool calls become classified paired actions with native
  `tool_call_id` pairing, shell/web/agent normalization, structured
  `tool_execution` exit codes/durations, `tool_failure` error state,
  bash exit-code text fallback, background handling, and derived durations;
  sessions emit one aggregate `session_rollup` turn from
  `<session>.jsonl.telemetry.json` (fresh input = promptTokens −
  cacheHitTokens, cache read = cacheHitTokens, cache write = 0, output =
  completionTokens) or zero-token fallback; subagents carry SubAgentId and
  ParentSessionId from their parentSession stem. Live flat marker hooks in
  `<Reasonix home>/settings.json` preserve foreign settings/hooks, create a
  one-time backup, and refuse malformed/non-object/non-array/symlinked
  artifacts: PreToolUse sets `match: "*"` and timeout 5000 ms with
  shell-safe base64-wrapped inline Python (POSIX sh/Windows cmd), extracts
  toolName/toolArgs commands or argv (-lc reduced) and path/edits targets,
  posts to `/decide`, exits silently on allow, and writes deny/hold/
  unreachable reasons to stderr plus exit 2 (script/endpoint errors fail
  closed; Reasonix blocks exit 2 and treats timeout/spawn errors as blocking
  on gating events while other non-2 exits including shell exit 127
  warn/pass); UserPromptSubmit posts prompt text to `/scan-prompt`, blocks
  credential-shaped prompts with stderr pattern names plus vault-push
  guidance without echo, and fails open on outage by design. Project
  `.reasonix/settings.json` hooks require `reasonix trust` and are not
  modified; no managed scope is invented; Windows paths unverified. Reasonix
  now declares parser-backed + live + pre-action coverage (54 surfaces, 54
  parser-backed forensic, 45 live-capable, 45 pre-action)
- DeepSeek Harness endpoint depth: added DeepSeek Harness (`dsh`) local
  session forensic parser and live Cordis plugin hook adapter. Reads session
  logs under `<DSH_HOME>/sessions/` (`DSH_HOME` trimmed, tilde-expanded, and
  relative paths absolutized; default `~/.dsh` on every platform) in
  `<project-dir>/<encoded-session-id>/` directories, selecting the highest
  canonical generation `session.jsonl[.zstd]` / `session.vN.jsonl[.zstd]` and
  refusing future versions or symlinked/non-regular artifacts. Parses v4
  header/event envelopes (and the released v0-v3 event subset including v3
  wrapped tool-result blocks) from raw JSONL or concatenated Zstandard frames:
  `user/message`, `assistant/message` usage turns with disjoint
  input/output/cache read/cache write counters and per-message tool-call
  counts, `tool/call`/`tool/result` paired actions with `job/settled` exit
  codes/durations and `[exit code: N]` fallback, request/model metadata, and
  zero-token `session_rollup` fallback. Prompt-secret scanning is limited to
  `source.kind:"user"` text blocks in root sessions (images/files and
  `<system-reminder>` wrappers excluded), skipping subagent sessions,
  inherited fork prefixes, queued inbox splices, runtime/hook/plugin sources,
  assistant text/reasoning, tool contents/outputs, and raw payloads;
  diagnostics stay content-free. Live user-scope hooks install local Cordis ESM
  plugin `<DSH_HOME>/hooks/aperture-policy.mjs` plus a marker-managed insert
  row in `<DSH_HOME>/cordis.patch.yml` (preserves foreign YAML/comments/`!!js`
  expressions and creates one-time backups; refuses malformed/non-array YAML,
  conflicting `aperture-policy` entries, foreign plugin files, and symlinks).
  The plugin registers `tools/pre-execute` (bash/pwsh/shell command/argv
  extraction, path/edits/apply_patch targets, `/decide`, deny/hold/unreachable
  deny decisions with STEP_UP guidance; script/endpoint errors fail closed;
  host plugin load/missing-file errors may fail open) and `agent/pre-step`
  (direct `source.kind:"user"` text only via `/scan-prompt`, reject without
  echo, fail open on outage by design). Profile patches, `--patch` overlays,
  and project configs are not modified; no managed scope is invented; Windows
  paths unverified. DeepSeek Harness now declares parser-backed + live +
  pre-action coverage (55 surfaces, 55 parser-backed forensic, 46 live-capable,
  46 pre-action)

- Paseo endpoint depth: added Paseo (`paseo`) local forensic adapter and live
  directory-plugin hook adapter. Reads `<PASEO_HOME>/paseo.db` (`PASEO_HOME`
  blank counts as unset, non-blank values expand `~/` and resolve relative
  paths, default `~/.paseo` on every platform) via bounded WAL-safe snapshots
  with symlink/non-regular refusal. Parses agent records, root and
  provider-subagent timeline scopes/rows, and normalized tool-call details
  (shell/read/edit/write/search/fetch/sub_agent/worktree_setup/plan/plain_text/
  unknown and MCP identities) with native call IDs, explicit shell exit codes,
  `[exit code: N]` fallback, failed/canceled exit 1, explicit search/fetch
  durations, running call-only actions, and worktree command expansion.
  Prompt-secret scanning is limited to root human `user_message` rows (rejected
  prompts skipped, leading `<system-reminder>` wrappers stripped; subagent
  scopes, delegated child agents, agent messages projected to tool calls,
  `providerPromptText`, images, assistant/reasoning text, tool contents/outputs,
  and raw DB payloads excluded); streamed assistant/reasoning `timeline_text`
  is never decoded. Rewind-retired rows are audited as recorded. No raw token
  counters exist in Paseo's store (display metrics are ignored), so sessions
  emit one zero-token `session_rollup` with provider/model and total tool-call
  count; subagent scopes and delegated agents carry `SubAgentId`/
  `ParentSessionId`; diagnostics stay content-free. Live user-scope hooks write
  `<PASEO_HOME>/hooks/aperture-policy/` (`paseo-plugin.json` plus marker-
  identified `index.server.ts`) and a marker-managed `aperture-policy`
  directory-plugin entry in `<PASEO_HOME>/config.json` (sets `pluginsEnabled`,
  preserves foreign config/plugins, creates one-time backup, refuses malformed
  config/conflicts/foreign or symlinked artifacts; daemon restart required).
  The required plugin declares Paseo `>=0.22.4` and gates Paseo workspace/
  terminal commands (`command.run.before`, `terminal.create.before`) fail-closed
  on v0.22.4 and current main; on current main `agent.permission.before` gates
  tool/other permission requests fail-closed and `agent.message.before` scans
  direct/queued human prompts fail-open on outage by design, while v0.22.4 uses
  the legacy `agent.permission_requested` + SDK response fallback and has no
  prompt gate. Underlying agent CLI tool calls are not intercepted by Paseo
  hooks; no managed scope is invented; Windows paths unverified. Paseo now
  declares parser-backed + live + pre-action coverage (56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action)

- Continue forensic depth: replaced the shallow session rollup with the
  dedicated `continue` parser under
  `${CONTINUE_GLOBAL_DIR:-~/.continue}/sessions/<session-id>.json` (bounded
  `.json.zst`/`.json.zstd` variants plus the `sessions.json` index;
  `CONTINUE_GLOBAL_DIR` honored verbatim when non-blank). `sessions.json`
  `dateCreated` supplies the start bound and session file mtime supplies the
  end bound/event fallback timestamp because Continue stores no per-message
  timestamps or tool durations. Parses user/assistant/thinking/system/tool
  history items, assistant `toolCalls`/`toolCallStates`, legacy standalone
  `tool` results, and `sessions.json` metadata. Prompt-secret scanning is
  limited to visible human user text in lineage-free root sessions
  (compaction `conversationSummary` items, synthetic post-compaction
  `"continue"` turns, images, `contextItems`/`editorState`/`promptLogs`,
  thinking/system/assistant text, tool argument file contents/edit hunks,
  and tool outputs excluded). Tool calls become classified actions with call
  IDs for Continue's built-in tools and MCP identities; completed states pair
  call/result actions (`done`/`errored`/`canceled`, `generated`/`generating`/
  `calling` call-only), legacy `tool` messages dedupe by call ID, bash
  `Command failed with exit code N`/`Error (exit code N):` output fallback,
  foreground success exit 0, errors/canceled exit 1, and
  background/timeout output without invented exit codes. Assistant usage
  turns are preferred (fresh input plus cache read/write counters and
  per-message tool-call counts), session usage is an aggregate
  `session_rollup` fallback, and sessions without usage emit a zero-token
  `session_rollup` with model/tool-call metadata. Continue's normalized and
  Anthropic-shaped cache details stay separate from fresh prompt tokens;
  standard OpenAI `cached_tokens`-only details subtract from `prompt_tokens`.
  Symlinked/non-regular roots, index, and session artifacts are refused;
  malformed JSON/index/history items and compressed/read failures emit
  content-free diagnostics. Upstream Continue's hook subsystem exists but
  its `firePreToolUse`/`fireUserPromptSubmit` functions are not called by
  the tool/prompt paths, so Continue remains forensic-only with live capture
  unsupported and no hook adapter claimed. Coverage counts remain 56
  surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action.

- Zed forensic depth: expanded the Zed `threads.db` adapter from token-only
  rollups to full thread parsing through bounded WAL-safe SQLite snapshots
  with dynamic column discovery (`id`, `updated_at`, optional
  `created_at`/`parent_id`, `data_type`/`data`). Decodes bounded zstd or plain
  JSON blobs across current DbThread 0.3.0/SharedThread 1.0.0
  User/Agent/Resume/Compaction messages (user text/mention/image parts;
  agent text/thinking/redacted thinking/tool use and `tool_results`) and
  legacy 0.2.0/0.1.0/pre-version segments/text/tool_uses/tool_results shapes;
  unknown future versions are refused with a diagnostic. Prompt-secret
  scanning is limited to genuine human user text in root sessions: current
  user `Text` parts and legacy non-hidden text/segments only; mentions,
  images, compaction/resume items, system/thinking/assistant text, tool
  argument contents (write content, edit hunks, `spawn_agent`/`create_thread`
  prompts), tool results/outputs, draft prompts, detailed summaries, project
  snapshots, sandbox grants, and subagent child prompts are never scanned or
  emitted. Tool uses become classified actions with native call IDs for Zed
  built-ins and `mcp:` identities; scalar inputs avoid file/prompt contents,
  results pair by `tool_use_id`, and terminal exit-code fallback parses
  `failed with exit code N` / structured `exit_code` while
  timeout/user-stopped/unexpected-termination text invents no exit code.
  Request token usage maps or legacy arrays preserve fresh input plus cache
  read/creation counters with per-request tool-call counts and exact
  cumulative remainder top-up; sessions without usage emit zero-token
  `session_rollup` metadata. Child threads carry `SubAgentId`/
  `ParentSessionId` from row `parent_id` or `subagent_context`; malformed
  JSON/messages/usage/timestamps and decode failures emit content-free
  diagnostics. Coverage counts remain 56 surfaces, 56 parser-backed forensic,
  47 live-capable, 47 pre-action.

- Roo/Cline family forensic depth: replaced the shallow UI-only task-store
  parser with full shared task-directory parsing for `cline`, `roo`,
  `cline-standalone`, and `kilo` (bounded symlink/non-regular-refusing
  discovery of `api_conversation_history.json` or legacy
  `claude_messages.json`, `ui_messages.json`, and `history_item.json`,
  including `.zst`/`.zstd` variants). Parses Anthropic-style API history
  (user text blocks with `<environment_details>` stripping and
  `<user_message>` unwrapping; assistant `tool_use` blocks with object or
  JSON-string inputs; paired `tool_result` blocks by `tool_use_id`;
  `isSummary`/`isTruncationMarker`/`type:"reasoning"` exclusions) and UI
  usage/logs. Prompt-secret scanning is limited to genuine human user text
  in root tasks (no `parentTaskId`/child `rootTaskId`): API user text blocks,
  `<user_message>` inside `tool_result` only for paired
  `ask_followup_question`/`execute_command` calls, approval feedback JSON
  (`{"status":"approved"|"denied","feedback":...}`), root
  `history_item.task`, UI `say user_feedback`, and the UI's first `say text`
  only when no API history exists. Ask-followup questions, environment
  details, images, summaries/truncation markers, reasoning/thinking/
  assistant text, tool results/outputs, and subagent prompts are never
  prompt-scanned or emitted. Tool calls become classified actions with
  native call IDs and safe scalar inputs for Roo/Cline built-ins (including
  `read_file` legacy `files`, `apply_patch` header paths only, MCP
  server/tool identities without arguments, `new_task` mode without its
  subagent prompt, and all other tools without file contents, edit hunks,
  patches, or tool output); results pair by call ID with derived
  call-to-result durations when message timestamps allow. Roo terminal
  results parse `Exit code: N` fallback, foreground success 0, errored/
  denied results 1, and running/timeout/signal/undefined acknowledgements
  without invented exit codes. UI fallback actions cover `ask`/`say
  command`, `ask`/`say tool` `ClineSayTool` JSON, and `ask use_mcp_server`
  when API history has no tool actions. UI `api_req_started`/
  `api_req_finished` text JSON plus legacy direct fields produce usage
  turns with fresh input `max(0, tokensIn-cacheWrites-cacheReads)` and
  `apiProtocol` provider; sessions without usage emit a zero-token
  `session_rollup` with the tool-call count. `history_item.json`
  parent/root task lineage supplies `ParentSessionId`/`SubAgentId`; child
  task prompts are never scanned. Malformed JSON/messages/usage/history,
  compressed/read failures, symlink refusals, and parse limits emit
  content-free diagnostics. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; Roo remains
  forensic-only with live capture unsupported and no hook adapter claimed.

- Claude Desktop/Cowork forensic depth: expanded the shared `claude-desktop`
  adapter across `claude-desktop` and `claude-cowork` with bounded recursive
  manifest discovery under `claude-code-sessions` and
  `local-agent-mode-sessions` (`<account>/<org>/local_<uuid>.json` plus
  `.zst`/`.zstd` variants), symlink/non-regular refusal, and content-free
  diagnostics. Code-tab manifests emit zero-token metadata shells with
  model/branch/timestamps and are not prompt-scanned because their
  transcripts are covered by the `claude-code` adapter. Cowork manifests
  resolve working directories (`local_<uuid>` or UUID first-eight) and parse
  Claude Code-compatible `.claude/projects/<encoded-cwd>/<cliSessionId>.jsonl`
  transcripts plus sibling `subagents/agent-*.jsonl` child sessions and
  `audit.jsonl` fallback. Transcripts parse user text/tool_result blocks,
  assistant text/thinking/tool_use blocks, Anthropic usage turns deduped by
  message id/request id with fullest-call semantics, and `toolUseResult`
  envelopes (Bash code/interrupted/durationMs; Agent agentId/totalDurationMs).
  Tool calls become classified actions with native call IDs and safe scalar
  inputs only (commands, paths, patterns, URLs/queries, Task
  description/subagent type, AskUserQuestion question, MCP safe scalars; file
  contents, edit hunks, subagent prompts, and tool output never emitted).
  Results pair by `tool_use_id` with structured or derived call-to-result
  durations; Bash outcomes preserve structured `code` and exit-code text
  fallback, foreground success 0, errored/denied results 1, and
  background/timeout/signal/interrupted acknowledgements without invented
  exit codes. Audit fallback parses Agent SDK-shaped lines with
  `_audit_timestamp`, excludes synthetic/replay lines, and uses
  `result.usage` only as an aggregate `session_rollup` fallback when no
  per-message usage turns exist (never double-counted; HMAC chain not
  verified). Prompt-secret scanning is limited to genuine human user text in
  root Cowork sessions: main transcript user text blocks (complete
  `<system-reminder>`/local-command blocks stripped; command/interrupted/
  task-notification/synthetic prefixes excluded) and manifest
  `initialMessage`; images, assistant/thinking text, tool arguments' file
  contents/edit hunks/MCP arguments/subagent prompts, tool outputs,
  `toolUseResult` stdout/stderr, system/progress/file-history lines, audit
  result text, sidechain/subagent prompts, and raw JSONL payloads are never
  prompt-scanned or emitted. Sidechain lines in the main transcript are
  excluded; separate subagent files become child sessions with
  `ParentSessionId`/`SubAgentId` and action `SubAgentId`. Manifest-only and
  Code-tab metadata emit zero-token `session_rollup` shells. Coverage counts
  remain 56 surfaces, 56 parser-backed forensic, 47 live-capable, 47
  pre-action; `claude-desktop` and `claude-cowork` remain forensic-only with
  live capture unsupported.

- LM Studio forensic depth: moved LM Studio into a dedicated `lmstudio`
  adapter and expanded local conversation parsing across
  `~/.lmstudio/conversations` plus the older
  `~/.cache/lm-studio/conversations` root with bounded recursive discovery,
  `.json`/`.json.zst`/`.json.zstd` variants, symlink/non-regular refusal, and
  content-free diagnostics. Current documents select
  `messages[].versions[currentlySelected]` with legacy flat `{role,content}`
  fallback. Prompt-secret scanning is limited to genuine human user text
  blocks in the selected version; file/image references, `preprocessed`
  context copies, `systemPrompt`, chat titles, thinking steps, assistant
  text, inline structural/channel markers, and tool blocks/outputs are never
  prompt-scanned or emitted. Assistant `multiStep` `genInfo.stats`
  (`promptTokensCount`/`predictedTokensCount`) and model identifiers become
  per-assistant usage turns with model slug and per-turn tool-call counts;
  top-level `createdAt`/`userLastMessagedAt`/`assistantLastMessagedAt` bounds
  with file mtime fallback replace per-message timestamps (no durations
  invented), and sessions without usage emit a zero-token
  `session_rollup` with the total tool-call count while preserving the
  `local-model` tag. Defensive plugin/tool content blocks become classified
  actions with native/synthesized call IDs and safe scalar inputs only
  (commands, paths, URLs, queries/patterns/names; file contents, prompts, and
  tool outputs excluded), with paired results by call ID, structured exit
  codes/durations or Bash text exit-code fallback, foreground success 0,
  errors 1, and canceled/timeout/interrupted acknowledgements without
  invented exit codes. Malformed JSON/messages/usage/records,
  compressed/read failures, symlink refusals, and parse limits emit
  content-free diagnostics. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; LM Studio remains
  forensic-only with live capture unsupported and no hook adapter claimed.

- Warp forensic depth: expanded the Warp `warp.sqlite` adapter from
  legacy `conversation_data.messages` shells to the current desktop store
  layout across macOS app-group container paths
  (`~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application
  Support/dev.warp.Warp-{Stable,Preview,Dev,Local,Oss}/warp.sqlite`),
  Linux state roots, Windows data roots, and legacy fallbacks, using bounded
  WAL-safe `sqlitesafe` snapshots, dynamic columns, and symlink/non-regular
  refusal. Assembles sessions from `agent_conversations`
  (`conversation_data`/`summary`/`last_modified_at`), `ai_queries`
  (`exchange_id`, `start_ts`, `input`, `model_id`), and `blocks` linked via
  `ai_metadata.conversation_id` or `agent_view_visibility`
  `origin_conversation_id`. Parses `parent_conversation_id` lineage
  (`ParentSessionId`/`SubAgentId` and action `SubAgentId`), legacy message
  arrays, `summary.initial_query`, and `Query.text` inside the `ai_queries`
  input JSON array. Prompt-secret scanning is limited to genuine human prompt
  text in root sessions; `Query.context`/attachments,
  `server_conversation_token`, titles, command output, metadata, and child
  prompts are never scanned or emitted. Warp's per-conversation/model
  total-only token aggregates (no input/output/cache buckets) are not split or
  invented into turns; query rows emit zero-token `warp` turns with model
  slugs, with a zero-token `session_rollup` plus linked tool-call count when
  no queries exist. Linked `blocks` become bash call/result actions with
  ANSI-stripped commands, redacted scalar inputs, exit codes (background
  commands without invented exit codes), and derived start-to-completed
  durations; terminal-context blocks and the unlinked `commands` table are not
  attributed. Naive SQLite timestamps parse as UTC; malformed conversation/
  query/block JSON, symlink refusals, missing schema, and parse limits emit
  content-free diagnostics. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; Warp remains
  forensic-only with live capture unsupported and no hook adapter claimed.

- ChatGPT desktop forensic depth: added the current bundled-app conversation
  catalog (`~/.codex/sqlite/codex-dev.db` `local_thread_catalog` rows with
  `source_kind='chatgpt'`) through bounded WAL-safe `sqlitesafe` snapshots
  with dynamic columns. Catalog rows are sign-in snapshots of chatgpt.com
  conversations with conversation id and server created/updated epochs but
  no local transcript, so they become zero-token shell sessions; titles,
  host/account ids, cwd, and origin metadata are never emitted. Legacy
  conversation caches under `~/Library/Application Support/com.openai.chat`,
  `OpenAI/Atlas`, XDG config, and Windows `%APPDATA%/OpenAI/ChatGPT` plus the
  previous MSIX package path are scanned via `conversations-*` directories
  with bounded, symlink/non-regular-refusing reads. Plaintext v1 JSON
  supports tree `mapping` (active branch reconstructed from `current_node`
  parent pointers; edited branches excluded) and flat `messages` arrays.
  Visible assistant messages become zero-token turns with model slug
  metadata (ChatGPT desktop persists no local token usage); assistant
  tool-call messages (recipient `python`/`browser`/`dalle` normalized) become
  classified actions with safe empty inputs (never code/arguments/prompts)
  paired with `role=tool` `execution_output` results by call ID with derived
  call-to-result durations and no invented exit codes. Prompt-secret scanning
  is limited to visible human user text on the active branch: system primers,
  hidden/synthetic user messages, image/attachment parts, titles, assistant
  text/thoughts, tool code/output, and raw JSON are never prompt-scanned or
  emitted. Encrypted v2/v3 `conversations-v2-*`/`conversations-v3-*` `.data`
  blobs and other opaque files become presence+mtime inventory shells without
  decryption or reading. Malformed JSON/messages/catalog rows, missing schema,
  symlink refusals, and parse limits emit content-free diagnostics. Coverage
  counts remain 56 surfaces, 56 parser-backed forensic, 47 live-capable, 47
  pre-action; ChatGPT desktop remains forensic-only with live capture
  unsupported and no hook adapter claimed.

- Aider forensic depth: rewrote the analytics adapter around
  `${AIDER_ANALYTICS_LOG:-~/.aider/analytics.jsonl}` with symlink/non-regular
  refusal and content-free diagnostics. Groups events by Aider's process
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
  parse limits emit content-free diagnostics. Coverage counts remain 56
  surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action; Aider
  remains forensic-only with live capture unsupported and no hook adapter
  claimed.

- Cursor IDE forensic depth: expanded the Cursor `state.vscdb` adapter from
  Phase-1 composer metadata/turn shells to full `cursorDiskKV` conversation
  parsing. Composer `composerData:<uuid>` spines now drive keyed bubble range
  reads (`bubbleId:<composer>:<bubble>`) with SQL length bounds, safe-keyed
  scans for huge stores, symlink/non-regular refusal, and content-free
  diagnostics (missing `cursorDiskKV` schema, unreadable store, malformed
  composer/bubble rows, parse limits). `fullConversationHeadersOnly` is
  authoritative for message order; legacy inline `conversation` arrays/maps
  remain supported as fallback. `subagentInfo.parentComposerId` supplies
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`), and
  `gitWorktree.branchName`/`createdOnBranch` supplies `GitBranch`.
  Prompt-secret scanning is limited to genuine human user bubble `text` in
  root sessions; attachments/context, `richText`, images, tool/thinking
  bubbles, subagent prompts, assistant text/reasoning, and raw JSON are never
  scanned or emitted. Assistant response bubbles emit zero-cache turns with
  per-bubble/composer model provider/slug inference and `tokenCount`
  input/output counters (sparse zeros remain zero; no cache counters
  invented); thinking-only and tool-only bubbles emit actions rather than
  model turns, and sessions without turns emit a zero-token
  `session_rollup` with tool-call count. `toolFormerData` calls become
  classified actions with native call IDs and safe scalar inputs only
  (commands, paths, queries/patterns/URLs/names; file contents, edit
  hunks/diffs, patches, prompts, and tool output excluded), paired
  call/result actions by call ID with structured `exitCode`/`exitCodeV2`,
  bash foreground completed 0 / errors+rejections 1 / exit-code text
  fallback, no invented exit codes for cancelled/timeout/background
  acknowledgements, and durations derived only from explicit `timingInfo`
  bounds. Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; Cursor retains its live/pre-action hooks and
  Windows IDE globalStorage path remains unverified.

- Amp forensic depth: moved Amp out of `smalladapters` into a dedicated
  `amp` adapter reading local thread JSON documents under
  `${AMP_THREADS_DIR:-${XDG_DATA_HOME:-~/.local/share}/amp/threads}` (Windows
  localappdata/appdata roots; bounded `.json`/`.json.zst`/`.json.zstd`
  variants, symlink/non-regular refusal, content-free diagnostics). Parses
  Anthropic-style content blocks across legacy/current schema eras: user text
  blocks/string content for prompt-secret scanning only in non-tool-result
  user messages; `tool_use` blocks into classified actions with native call
  IDs and safe scalar inputs only (commands, workdirs, paths,
  patterns/queries/URLs/names; file contents, edit hunks, prompts, and tool
  output excluded); following `tool_result` blocks paired by `toolUseID` with
  structured `exitCode`/`exitCodeV2`, bash foreground completed 0 /
  error+rejected 1 / exit-code text fallback, no invented exit codes for
  cancelled/timeout/background acknowledgements, and durations derived only
  when call/result messages both carry explicit timestamps. Thinking/
  redacted-thinking/image/assistant text blocks, titles, env/raw JSON, and
  tool payloads are never prompt-scanned or emitted as prompts. Assistant
  usage preserves stored input/output/cache read/cache write counters with
  model/provider inference and per-turn tool-call counts;
  `usageLedger.events` is only an aggregate fallback when assistant messages
  carry no usage (never double-counted), and sessions without usage emit a
  zero-token `session_rollup` with tool-call count. `env.initial` repository
  `ref` supplies `GitBranch`; `relationships` handoff/fork child roles supply
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`) and child
  prompts are never scanned. Malformed JSON/messages, compressed/read
  failures, symlink refusals, and parse limits emit content-free diagnostics.
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; Amp retains its live/pre-action plugin and
  Windows paths remain unverified.

- Copilot CLI forensic depth: expanded the GitHub Copilot CLI adapter across
  `${COPILOT_HOME:-~/.copilot}/session-state` session directories
  (`events.jsonl` plus rotated `events.*.jsonl`/`.jsonl.zst` parts) and legacy
  flat `<session-id>.jsonl` logs, with symlink/non-regular refusal and
  content-free diagnostics. Parses `session.start` format version (future
  versions refused), `startTime`/context branch/repository,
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
  diagnostics. Coverage counts remain 56 surfaces, 56 parser-backed forensic,
  47 live-capable, 47 pre-action; Copilot CLI retains its live/pre-action
  hooks and Windows session files remain unprobed on a real host.

- Qwen Code forensic depth: moved Qwen Code out of `finaladapters` into a
  dedicated `qwen` adapter reading ChatRecord JSONL under
  `${QWEN_HOME:-~/.qwen}/projects/<sanitized-cwd>/chats` (including
  `archive/` and `subagents/<parentSessionId>/agent-<agentId>.jsonl`) plus
  legacy `tmp/*/chats` roots, excluding `*.ledger.jsonl` sidecars,
  refusing symlinked/non-regular artifacts, and emitting content-free
  diagnostics. Parses ChatRecord fields
  (`uuid`/`parentUuid`/`sessionId`/`timestamp`/`type`/`subtype`/`gitBranch`/
  `message`/`usageMetadata`/`model`/`toolCallResult`), tolerating unknown
  future subtypes and ignoring system telemetry/compression/snapshot records.
  Prompt-secret scanning is limited to visible non-thought text parts of
  root `user` records; thought/inlineData/fileData parts, `tool_result`
  functionResponse records, assistant text, tool arguments, tool outputs,
  system compression/telemetry records, and subagent prompts are never
  scanned or emitted. Assistant `usageMetadata` emits turns preserving
  Gemini/Qwen semantics (fresh input = `promptTokenCount -
  cachedContentTokenCount` clamped; output = `candidatesTokenCount +
  thoughtsTokenCount`; cache read preserved; no invented cache writes) with
  model/provider inference and per-record `functionCall` counts.
  `functionCall` parts become classified actions with native call IDs and
  safe scalar inputs only (commands, paths, URLs, queries/patterns/names;
  file contents, edit hunks, patches, prompts, and output excluded), paired
  with `tool_result` `functionResponse` parts by `toolCallResult.callId`,
  functionResponse id, or tool-name/order fallback, parsing structured exit
  codes and shell/prefix exit-code text fallback in memory, foreground
  success 0, error/failed/denied results 1, no invented exit codes for
  cancelled/background/timeout acknowledgements, preserving explicit
  `durationMs`, and deriving durations only from explicit call/result record
  timestamps. Subagent transcript files become child sessions with
  `ParentSessionId`/`SubAgentId` lineage (child action `SubAgentId`) and
  child prompts are never scanned. Sessions without usage emit a zero-token
  `session_rollup` with tool-call count. Malformed JSONL/records, read
  failures, symlink refusals, and parse limits emit content-free diagnostics.
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; Qwen Code retains its live hooks and managed
  staging.

- OpenHands forensic depth: moved OpenHands out of `finaladapters` into a
  dedicated `openhands` adapter reading event-sourced conversation
  directories under `~/.openhands/conversations/<id>/events/*.json(.zst)` in
  filename sequence order, with bounded event reads, naive-UTC/RFC3339
  timestamp normalization, symlink/non-regular refusal, and content-free
  diagnostics. Parses `MessageEvent` prompt text only for genuine human
  `source=user` content (agent/environment/synthetic framework messages,
  images/attachments, system prompts, condensation summaries,
  thoughts/reasoning, and raw JSON are never prompt-scanned or emitted);
  `ActionEvent` tool calls become classified actions with native call IDs
  and safe scalar inputs only (`TerminalAction` commands -> bash,
  `FileEditorAction` read/write/edit path without `file_text`/`old_str`/
  `new_str`, `MCPToolAction` safe server/tool names, `DelegateAction` ->
  agent; `ThinkAction`/`FinishAction`/`TaskTrackerAction` skipped).
  `ObservationEvent`/`UserRejectObservation`/`AgentErrorEvent` pair by
  `tool_call_id`/`action_id`/`tool_name` with structured
  observation/metadata/extras exit codes, in-memory exit-code text fallback,
  foreground shell success 0, errors/denials/rejections 1, timeout/cancelled
  acknowledgements without invented exit codes, and durations derived only
  from explicit action/observation timestamps; observation outputs are never
  emitted. `ConversationStateUpdateEvent` `usage_to_metrics.<component>`
  `token_usages` (or latest event `llm_metrics` snapshot, else
  `accumulated_token_usage` rollup) become turns preserving
  prompt/completion/cache read/cache write counters with fresh input =
  `prompt_tokens - cache_read_tokens - cache_write_tokens` clamped and
  `reasoning_tokens` never double-added; sessions without metrics emit a
  zero-token `session_rollup` with tool-call count. Coverage counts remain
  56 surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action;
  OpenHands retains its live/pre-action hooks.

- Kiro IDE forensic depth: moved Kiro out of `finaladapters` into a dedicated
  `kiro` adapter reading `workspace-sessions/<base64-workspace>/` session
  JSON documents and sibling `sessions.json` indexes (`dateCreated`
  epoch-ms string/`workspaceDirectory`), plus execution documents under
  sibling `kiro.kiroagent/<profile>/<dir>/<execution-hash>`
  (`executionId`/`chatSessionId`/`startTime`/`endTime`/`status`/`actions`),
  with bounded traversal, Linux `.kiro-server` remote path candidate,
  symlink/non-regular refusal, and content-free diagnostics. Parses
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
  content-free diagnostics. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; Kiro retains its
  live/pre-action hooks and Windows GUI paths remain unverified.

- Claude Code forensic depth: reads `${CLAUDE_CONFIG_DIR:-~/.claude}/projects`
  per-project transcripts (`<project>/<session>.jsonl`, `.jsonl.zst`/
  `.jsonl.zstd`) with `.orphaned-*`/`.superseded-*` skipping and recursive
  `<project>/<session>/subagents/**/agent-<agentId>.jsonl` discovery
  (including `workflows/<workflow>/`, excluding `tool-results/`,
  `mcp-tasks/`, metadata/journal files) using bounded traversal,
  symlink/non-regular refusal, and content-free diagnostics. Anthropic
  usage preserves fresh `input_tokens` with cache read/write counters;
  streaming re-emissions dedupe by `requestId`/`uuid` with unique native
  call-ID union and fullest-chunk replacement for ID-less calls; Bedrock
  `msg_bdrk_*` detection is retained. Prompt-secret scanning is limited to
  visible human user text in root sessions (string or `text` blocks, with
  complete `<system-reminder>`/local-command blocks stripped and
  task-notification/system prefixes excluded); `tool_result` carriers,
  `toolUseResult`, `sourceToolAssistantUUID`/`sourceToolUseID`, `isMeta`,
  `isCompactSummary`/`isVisibleInTranscriptOnly`, task notifications,
  non-human origins, non `typed`/`queued` `promptSource`, sidechain lines,
  subagent prompts, images, assistant text/thinking, tool arguments, and
  tool outputs are never prompt-scanned or emitted. Tool calls become
  classified actions with native call IDs and safe scalar inputs only
  (`Bash` command, `Read`/`Write`/`Edit`/`MultiEdit`/`NotebookEdit` paths,
  `Glob`/`Grep` patterns, `WebFetch` URL, `WebSearch` query,
  `Task`/`Agent` description or subagent type without prompt,
  `AskUserQuestion` question, `Skill` name, MCP safe scalars; never file
  contents, edit hunks, patches, subagent prompts, or output). Results pair
  by `tool_use_id` with structured `toolUseResult`
  `exit_code`/`exitCode`/`interrupted`/`durationMs`/`totalDurationMs`/
  status metadata and in-memory exit-code text fallback; explicit durations
  win over call-to-result timestamp deltas, Bash foreground success 0,
  errored/denied/rejected 1, interrupted/timeout/background acknowledgements
  invent no exit code, and results never emit output. Subagent files become
  child sessions with `ParentSessionId`/`SubAgentId` lineage (child actions
  carry `SubAgentId`) and their prompts are never scanned; sidechain lines
  in the main transcript are excluded. Sessions without usage turns emit a
  zero-token `session_rollup` with tool-call count. Coverage counts remain
  56 surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action;
  Claude Code retains its live/pre-action hooks and Windows CLI paths remain
  unverified.

- Codex CLI/Desktop forensic depth: reads rollout JSONL under
  `${CODEX_HOME:-~/.codex}/sessions/YYYY/MM/DD` and `archived_sessions/`
  (live copies win over archived duplicates; `.jsonl.zst`/`.jsonl.zstd`
  supported; filename fallback uses the stable thread UUID before resumed
  suffix), with bounded traversal, symlink/non-regular refusal, and
  content-free diagnostics. Parses `session_meta` (id/session id, git
  branch, model provider, subagent/thread_spawn and `forked_from_id`
  lineage), `turn_context`/`thread_settings_applied` model/provider updates,
  `event_msg` (`user_message`, `item_completed`, `token_count`,
  `agent_message`, `task_complete`/`turn_aborted`, legacy
  `exec_command_end`/`mcp_tool_call_begin`/`mcp_tool_call_end`/
  `patch_apply_end` outcomes), `response_item` (`message`, `function_call`/
  `custom_tool_call`/`local_shell_call` and matching `*_output` items,
  `web_search_call`, `reasoning`), `token_usage_record`, `compacted`, and
  legacy flat usage lines. Prompt-secret scanning is limited to genuine
  human prompts in root sessions: `event_msg user_message` and
  `item_completed UserMessage` text (deduped by text + turn id or five-second
  mirror window); `response_item` role=`user` runtime/environment
  injections, system/developer/assistant messages, agent messages/narration,
  reasoning, compaction summaries, tool arguments/outputs,
  subagent/guardian-review prompts, and raw JSONL content are never
  prompt-scanned or emitted. Tool calls become classified actions with native
  call IDs and safe scalar inputs only (`shell`/`exec`/`exec_command`/
  `local_shell` commands with `shell -lc` arrays reduced, `apply_patch`
  header path only, `write_stdin` session ids, web search queries,
  collaboration task names/targets without messages, MCP safe scalars; never
  file contents, patches, prompts/messages, or outputs). Results pair by
  `call_id` with structured output metadata (`exit_code`/`exitCode`/
  `duration_seconds`/`duration_ms`), status/exit outcomes from
  `exec_command_end`/`mcp_tool_call_end`/`patch_apply_end`/`item_completed`,
  in-memory exit-code text fallback, explicit-duration precedence over
  timestamp deltas, and never emit output. Usage preserves input/output/cache
  read/cache write counters with fresh input = `input_tokens - cached -
  cache_write` clamped; `token_usage_record` response ids are deduped and
  preferred over `token_count` snapshots when both exist, with per-record
  model/provider overrides; sessions without usage emit a zero-token
  `session_rollup` with model/tool-call metadata. Subagent/fork lineage
  supplies `ParentSessionId`/`SubAgentId` (child actions carry `SubAgentId`).
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; Codex retains its live/pre-action hooks and
  Windows CLI paths remain partially verified.

- OpenCode forensic depth: reads the SQLite store under
  `${XDG_DATA_HOME:-~/.local/share}/opencode` (honoring `OPENCODE_DB`
  absolute/relative/`:memory:` and channel database names) plus legacy
  `storage/` JSON trees (`session/<project>/<id>.json`,
  `message/<session>/<id>.json`, `part/<message>/<id>.json`; database
  sessions win over legacy duplicates) through bounded WAL-safe snapshots,
  bounded traversal, symlink/non-regular refusal, and content-free
  diagnostics. Supports v1 `session`/`message`/`part` and v2
  `session_v2`/`session_message` tables (v2 preferred when populated, with
  dynamic column projections). Prompt-secret scanning is limited to genuine
  human user text parts in root sessions: non-summary/non-internal-agent
  user messages and non-synthetic/non-ignored text parts (v2 user message
  text); synthetic/ignored/system/skill text, files/attachments, internal
  agents, compaction summaries, assistant text/reasoning, subtask prompts,
  tool arguments/outputs, child-session prompts, and raw DB/JSON payloads are
  never prompt-scanned or emitted. Assistant message token counters emit
  usage turns preserving OpenCode's disjoint counters (fresh input, output +
  reasoning folded into output, cache read/write) with per-message tool-call
  counts and step-finish token fallback; sessions without usage emit a
  zero-token `session_rollup` using session aggregate counters when no
  per-message turns exist. Tool parts become classified actions with native
  call IDs and safe scalar inputs only (commands, paths, patterns,
  URLs/queries, task description/subagent type, question text, skill names,
  safe MCP scalars; `apply_patch` header path only; never prompts, file
  contents, edit hunks/patches, messages, or outputs), paired call/results
  for completed/error states with metadata exit codes, status-error exit 1,
  shell output exit-code text fallback, and state start/end durations
  (pending/running call-only). Parent/child sessions emit with
  `ParentSessionId`/`SubAgentId` lineage and child actions carry `SubAgentId`.
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; OpenCode retains its live/pre-action plugin
  support and Windows SQLite paths remain unprobed.

- Gemini CLI forensic depth: reads chat recordings under
  `${GEMINI_CLI_HOME:-~/.gemini}/tmp/<project>/chats` and sandbox
  `~/.cache/.gemini/tmp` (nested subagent transcripts, `.jsonl.zst`/
  `.jsonl.zstd`, legacy `.json`/`.json.zst`/`.json.zstd`; JSONL preferred over
  duplicate legacy JSON), with symlink/non-regular refusal and content-free
  diagnostics. Accumulates repeated message records by id (latest line wins,
  first position preserved) and handles `$rewindTo`, `$patch` content/toolCalls/
  removeIds/orderIds, `$set` metadata/messages, repeated header metadata, and
  legacy `message_update` token backfill. Prompt-secret scanning is limited to
  genuine human user text in root sessions: visible text parts on user messages
  without `functionResponse` carriers; thought parts, `displayContent`,
  `/`/`?` and `<session_context>`/`<hook_context>` harness messages, assistant
  content/thoughts, tool arguments/outputs, subagent prompts, and raw JSONL/
  JSON are never prompt-scanned or emitted. Token summaries fold tool-use
  prompt tokens into input and thoughts into output (fresh input =
  `input + tool - cached` clamped; cached read preserved) with provider
  inference and per-message tool-call counts; sessions without usage emit a
  zero-token `session_rollup` with tool-call count. Tool calls from
  `functionCall` parts and `toolCalls` metadata merge/dedupe by id with
  native/synthetic call IDs and safe scalar inputs only (commands, paths,
  patterns, URLs/queries, questions, skill names, safe MCP scalars;
  `apply_patch` header path only; never prompts, file contents, edit hunks/
  patches, or outputs), paired with `functionResponse` parts and
  `toolCalls.result`/status/timestamp. Results preserve structured exit codes,
  status-error/denied/rejected 1, shell foreground success 0, in-memory
  exit-code text fallback, cancelled/timeout/background acknowledgements
  without invented exits, explicit durations over timestamp deltas, and never
  emit output. Subagent metadata/path lineage supplies `ParentSessionId`/
  `SubAgentId` (child actions carry `SubAgentId`). Coverage counts remain 56
  surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action; Gemini
  CLI retains its live/pre-action hooks and Windows home dotdir verification.

- VS Code/Copilot Chat forensic depth: reads VS Code-family chat storage
  under `workspaceStorage` roots (Code, Code - Insiders, VSCodium,
  remote/server data roots) plus sibling `globalStorage/emptyWindowChatSessions`,
  `globalStorage/transferredChatSessions`, and `workspaceStorage/no-workspace`,
  honoring `VSCODE_APPDATA`, `VSCODE_AGENT_FOLDER`, and Linux
  `XDG_CONFIG_HOME` (Win32 avoids XDG environment overrides), with bounded
  recursive discovery, `.json`/`.jsonl`/`.json.zst`/`.json.zstd`/
  `.jsonl.zst`/`.jsonl.zstd` variants (JSONL preferred over duplicate legacy
  JSON per base), symlink/non-regular refusal, and content-free diagnostics.
  Replays append-only CRDT logs (kind 0 initial root, kind 1 set key-path,
  kind 2 push with optional `i` truncation, kind 3 delete preserving nil
  array slots) with malformed operation/line and path/type guards; parses
  legacy snapshots directly and optionally parses
  `GitHub.copilot-chat/transcripts` JSONL records (`session.start`,
  `user.message`, `assistant.message`/`toolRequests`,
  `tool.execution_start`, `tool.execution_complete`, `assistant.turn_end`)
  with chatSessions winning over duplicate transcript ids. Prompt-secret
  scanning is limited to visible human root prompt text: request `message`
  string/text (or only `parts` with `kind:"text"`) and transcript
  `user.message` content; system-initiated, hidden/request-hidden,
  request-source-tagged, confirmation, and labelled synthetic requests are
  excluded, as are variable/attachment values, thinking/assistant text, edit
  groups, tool arguments/outputs, result metadata/errors/timings, and raw
  JSON. Each request slot emits a turn with native `requestId` (fallback
  `extId:index`), ms-precision `RFC3339Nano` timestamps, bounds from
  `creationDate`/`lastMessageDate`/request/response/modelState timestamps or
  file mtime fallback, preserved `promptTokens`/`completionTokens` counters
  (fallbacks `lastCallCompletionTokens`, `modelTotals`, `latestModelCall`,
  `result.metadata`) with explicit cache read/write buckets only,
  per-request tool-call counts, and
  `result.metadata.resolvedModel`-over-`modelId` provider inference
  retaining raw slugs. Tool invocations
  (`toolInvocationSerialized`/`toolInvocation`) become classified actions
  with native `toolCallId`/raw `toolId` and safe scalar inputs only (executed
  terminal `commandLine` `userEdited`/`toolEdited`/`original`, safe
  tool-family/MCP keys, `apply_patch` header path; never invocation/past
  text, file contents, edit hunks, prompts, or output), paired with result
  actions for completed/terminal states carrying `terminalCommandState`
  exit code/duration/timestamp, `resultDetails.isError`/`resultError`, denied
  bool false/type 0 (type 5 skipped), in-memory exit-code text fallback,
  shell foreground success 0, error/denied 1, no invented exits for
  cancelled/timeout/background acknowledgements, explicit duration over
  `startedAt`/`completedAt` deltas, dedupe by `toolCallId`, and
  `subAgentInvocationId` action lineage. Transcript tools pair
  `execution_start`/`execution_complete` by `toolCallId` and never emit
  result/reasoning content. Malformed JSON/JSONL/CRDT operations/requests,
  compressed/read failures, symlink refusals, and parse limits emit
  content-free diagnostics. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; Copilot Chat
  retains its shared Copilot hook adapter and Windows globalStorage paths
  remain unverified.

- Goose forensic depth: reads the SQLite `sessions.db` store through bounded
  WAL-safe snapshots (dynamic session/message/usage_ledger columns across
  schema versions) plus legacy per-session JSONL
  (`.jsonl`/`.jsonl.zst`/`.jsonl.zstd`; database sessions win over duplicate
  legacy ids) under an absolute `GOOSE_PATH_ROOT` (`<root>/data/sessions`),
  Unix `${XDG_DATA_HOME:-~/.local/share}/goose/sessions`, and Windows
  `%APPDATA%/Block/goose/data/sessions`, with bounded discovery,
  symlink/non-regular refusal, and content-free diagnostics. Parses session
  metadata (provider/model config, parent lineage, `sub_agent` type,
  created/updated bounds, accumulated token columns), content blocks (`text`,
  `toolRequest`/`toolCall`, `toolResponse`/`toolResult`,
  `thinking`/`redactedThinking`, images/documents, system notifications/
  errors, ignored confirmation/actionRequired blocks), and legacy message
  shapes. Prompt-secret scanning is limited to visible human user text in root
  sessions: user text blocks with `userVisible`/`agentVisible` not false,
  without `turnContext`/`compactionSummary` flags and with user audience
  allowed; child prompts, hidden/agent-only text, compaction summaries,
  turn-context events, assistant text, thinking, images/documents,
  confirmation/actionRequired payloads, tool arguments/outputs, and raw
  JSON/SQLite payloads are never prompt-scanned or emitted. Tool calls
  preserve native ids and raw tool names with safe scalar inputs only
  (commands, paths, URLs/queries, `apply_patch` header path, MCP safe scalars;
  never file contents, edit before/after, patch bodies, prompts, or outputs);
  tool responses pair by id with structured exit codes/`timed_out`/durations,
  wrapper errors/`isError`, in-memory exit-code text fallback, declined/denied
  exit 1, shell foreground success 0, errors 1, no invented exits for
  cancelled/background/timeout, explicit durations over message timestamp
  deltas, duplicate response dedupe, and child-action `SubAgentId`. Usage
  prefers `usage_ledger` per-provider-call rows (per-row model, fresh input =
  `input_tokens - cache_read_tokens - cache_write_tokens` clamped, cache
  read/write preserved, output preserved), falling back to assistant
  `metadata_json.usage` with inference provider/resolved model and
  per-message tool-call counts, then session aggregate columns as a
  `session_rollup`; sessions with messages but no usage emit a zero-token
  `session_rollup` with tool-call count. Child/subagent sessions carry
  `ParentSessionId`/`SubAgentId` lineage and child prompts are never scanned.
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action; Goose retains its live PreToolUse hook plugin
  (host UserPromptSubmit remains observation-only) and Windows desktop paths
  remain unverified.

- Cursor CLI/background-agent forensic depth: reads content-addressed SQLite
  chat stores at `chats/<workspace-md5>/<chat-id>/store.db` and
  `acp-sessions/<session-id>/store.db` plus optional `meta.json` sidecars
  through bounded WAL-safe `sqlitesafe` snapshots. Config root honors an
  absolute `CURSOR_CONFIG_DIR`, then Unix `$XDG_CONFIG_HOME/cursor` when
  present, then `~/.cursor` (Win32 avoids XDG). `meta` key `0` hex JSON
  supplies `agentId`/`latestRootBlobId`/`createdAt`/`lastUsedModel`/
  `subagentInfo`; the blob DAG is walked from `latestRootBlobId` (field 1
  JSON prompt-message ids, field 13/11 compaction summary archives, field 8
  legacy protobuf turns) instead of dead/stale blobs, with bounded legacy
  flat-store fallback. Prompt-secret scanning is limited to visible human
  root-session text (`<user_query>` blocks or non-context legacy user text
  with injected `<user_info>`/`<rules>`/`<git_status>`/`<attached_files>`/
  `<system_reminder>` context wrappers stripped); summaries,
  `requestContextCompleteness` context messages, simulated user messages,
  system/assistant text, reasoning, tool arguments/results, child/subagent
  stores, and raw blob JSON are never prompt-scanned or emitted. Assistant
  prompt messages emit zero-token turns with model/provider inference and
  per-message tool-call counts; tool-call parts become classified actions
  with native call IDs and safe scalar inputs only (commands, paths,
  patterns/URLs/queries/descriptions, safe MCP scalars; never file contents,
  replacement strings, prompts, or outputs), paired with `role=tool`
  `tool-result` messages by `toolCallId` using structured `highLevel`
  output, exit-code text fallback, shell success 0 / errors+denials 1 /
  cancelled+timeout+background acknowledgements without invented exits,
  explicit durations, and `experimental_content` fallback text. Prompt
  `<timestamp>` values set turn/action/session bounds; subagent metadata
  supplies `ParentSessionId`/`SubAgentId` with child-action lineage. Symlink/
  non-regular artifacts are refused and missing schema, malformed meta/
  sidecar/root/blob payloads, missing references, store open failures, and
  parse limits emit content-free diagnostics. Coverage counts remain 56
  surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action;
  Cursor CLI retains its shared Cursor hook adapter and Windows paths remain
  unverified.

- Pi shared-parser forensic depth: rewrote the Pi JSONL parser reused by Pi,
  omp, and Auggie 1.x. `pi.sessions` now honors
  `PI_CODING_AGENT_SESSION_DIR` (flat directory) and `PI_CODING_AGENT_DIR`
  (agent-dir `sessions/` fallback) with symlink/non-regular refusal and
  bounded recursive discovery. Reconstructs the active branch by walking
  `id`/`parentId` from the last leaf with cycle guard (v1 linear fallback),
  rejects unsupported future versions, and parses `model_change`,
  `thinking_level_change`, message system/user/assistant/toolResult/
  bashExecution/custom records, `usage`, `compaction`, `branch_summary`,
  `context_edit`, `custom_message`, `custom`, `label`, and `session_info`
  entries while keeping timestamps/bounds with file-mtime fallback. Prompt-secret
  scanning is limited to visible human user text (string or text blocks with
  images excluded and leading runtime reminder wrappers stripped); system/
  custom/developer messages, custom_message/compaction/branch summaries,
  context-edit replacements, assistant text/thinking, tool arguments/results,
  bash output, and metadata are never scanned or emitted. Assistant,
  toolResult, `usage`, compaction, and branch-summary usage emit turns with
  provider/model inference, separate input/output/cache read/cache write
  counters, and per-message tool-call counts; sessions without usage emit a
  zero-token `session_rollup` with tool-call count. ToolCall blocks become
  classified actions with native/synthesized call IDs (duplicate IDs deduped)
  and safe scalar inputs only (commands, paths, patterns/queries/URLs,
  descriptions, safe MCP scalars, `apply_patch` header path; never file
  contents, edit old/new text, patches, prompts, or outputs), paired with
  toolResult messages by `toolCallId` using structured exit-code/duration/
  details metadata or bash exit-code text fallback, foreground success 0,
  errors/denials 1, cancelled/timeout/background acknowledgements without
  invented exits, explicit `durationMs` over call-to-result timestamp
  durations, and no output emission. `bashExecution` records emit paired bash
  call/result actions preserving explicit exitCode (unknown stays unknown,
  cancelled exit-less). Symlinked/non-regular roots/artifacts are refused and
  malformed headers/entries/JSONL, unsupported versions, compressed decode
  failures, and parse limits emit content-free diagnostics. Coverage counts
  remain 56 surfaces, 56 parser-backed forensic, 47 live-capable, 47
  pre-action; Pi retains its live extension adapter and Windows paths remain
  unverified.

- Crush forensic depth: hardened the per-project SQLite `crush.db` parser with
  symlinked/non-regular registry, data-directory, and store refusal
  (`unsafe-crush-artifact`), object or direct-array `projects.json` support,
  bounded session/message/action limits with `parse-limit-reached`, final-bounds
  since filtering, min/max session/message timestamp bounds, zero-token
  user-message rollups, negative-token/missing-time row diagnostics, and
  duplicate session/DB dedupe. `parent_session_id` now supplies
  `ParentSessionId`/`SubAgentId` lineage with child-action `SubAgentId` and
  child prompts excluded. Prompt-secret scanning remains limited to visible
  root user text parts (hidden text, summaries, shell_command/sub_agent_report
  messages, system/tool/developer content, child prompts, reasoning,
  image_url/binary payloads, finish text, tool arguments/results, metadata, and
  shell output excluded). Tool calls now carry native/synthesized deduped call
  IDs, artifact provenance, `TurnID`, and safe scalar inputs only (bash
  commands with shell `-lc` reduction, file paths, grep/glob patterns, ls and
  sourcegraph queries, fetch/download/agentic_fetch URLs without prompts,
  agent descriptions without prompts, question text, safe MCP scalars
  including `mcp_*` tools/nested arguments, `apply_patch` header path; never
  file contents, edit old/new strings/multiedits, prompts, metadata bodies, or
  outputs). Tool results pair by `tool_call_id` with structured
  denied/cancelled/interrupted outcomes, `is_error`, metadata
  exit_code/duration/start/end/background flags, bash exit-code text fallback,
  foreground success 0, errors/denials 1, cancelled/timeout/background
  acknowledgements without invented exits, explicit durations over
  call-to-result timestamp deltas, `Decision: deny` on denials, and no
  output/metadata emission; orphan and duplicate results are skipped.
  `shell_command` records emit paired bash call/result actions preserving
  explicit `exit_code` (missing stays unknown); malformed tool calls/results
  and metadata stay content-free. Coverage counts remain 56 surfaces, 56
  parser-backed forensic, 47 live-capable, 47 pre-action; Crush retains its
  live PreToolUse hook adapter and Windows paths remain unverified.

- Factory Droid forensic depth: hardened transcript/settings discovery with
  bounded recursion, symlinked/non-regular root/transcript/settings refusal
  (`unsafe-factory-artifact`), transcript/file/settings parse limits, future
  `session_start` version refusal, fractional-second timestamp preservation,
  zero-token rollup handling, and model/provider inference over settings and
  transcript models. Prompt-secret scanning is limited to genuine human user
  prompts in root sessions: visibility tags (`user_only`/`llm_only`/`both`),
  `hiddenFromUserViews`/`isUserVisible:false`, hook records, inter-agent
  `sender` messages, non-human `userMessageSource` automation/wiki/readiness
  sources, tool results, leading injected reminder/XML blocks (stripped),
  subagent prompts, assistant reasoning/text, tool arguments/results,
  metadata, and output are excluded. Tool calls now carry native/synthesized
  deduped IDs, artifact provenance, `TurnID`, child-action `SubAgentId`, and
  safe scalar inputs only (Execute/Script commands with shell `-lc` reduction,
  paths, grep patterns, LS/sourcegraph queries, WebSearch/FetchUrl
  URLs/queries, Task descriptions without prompts, AskUser questionnaires,
  `ApplyPatch` header path, safe MCP scalars including nested arguments; never
  file contents, Create content, Edit `old_str`/`new_str`, prompts, metadata
  bodies, or outputs). Tool results pair by `tool_use_id` with structured
  exit/duration/status/timing/`toolUseResult` metadata, bash exit-code text
  fallback, foreground success 0, errors/denials 1, cancelled/timeout/
  background acknowledgements without invented exits, explicit durations over
  call-to-result timestamp deltas, `Decision: deny` on denials, and no
  output/metadata emission; orphan and duplicate results are skipped.
  Malformed records/tool calls/results/settings remain content-free. Coverage
  counts remain 56 surfaces, 56 parser-backed forensic, 47 live-capable, 47
  pre-action; Factory Droid retains its live PreToolUse/UserPromptSubmit hook
  adapter and Windows paths remain unverified.

- Windsurf forensic depth: hardened transcript discovery with bounded file/
  session/action limits, symlinked/non-regular root/transcript refusal
  (`unsafe-windsurf-artifact`), fractional-second timestamp bounds with
  model/provider inference, and content-free malformed/parse-limit
  diagnostics. Payload-key drift is handled when a step's payload key differs
  from its type (`grep_search_v2` -> `grep_search`, `run_command` ->
  `command_execution`), alongside observed Cascade steps (`run_command`,
  `command_action`, `view_file`, `list_directory`, `grep_search`/`find`,
  `read_url_content`, `search_web`, `mcp_tool`/`mcp_tool_use`,
  `command_status`, `write_to_file`/`file_change`, `ask_question`, etc.).
  Prompt-secret scanning is limited to visible human `user_input` prompts in
  root sessions: `rules_applied`, visibility/hidden/synthetic flags, hidden
  views, `sender` messages, hook records, non-human automation/system
  sources, tool results, injected `<system-reminder>`/XML blocks (stripped
  anywhere), planner responses, code/file contents, command output, search
  results/summaries, and metadata are excluded. Tool calls carry
  native/synthesized deduped call IDs, artifact provenance/`TurnID`, and safe
  scalar inputs only (commands/argv with shell `-lc` reduction, paths/URIs,
  patterns/queries/URLs without prompts, descriptions, AskUser questions,
  patch header paths, safe MCP scalars including nested arguments/`tool_call`;
  never file contents, `code_content`/`new_content`/`original_content`, edit
  old/new strings, prompts, summaries, request bodies, or outputs). Step and
  paired `tool_result`/`command_status` outcomes use structured exit/duration/
  status/`user_rejected`/`acknowledgement_type` metadata, bash exit-code text/
  JSON fallback, foreground success 0, errors/denials 1, cancelled/timeout/
  background acknowledgements without invented exits, explicit durations over
  call-to-result timestamp deltas, `Decision: deny` on denials, `command_id`
  pairing between `run_command` and `command_status`, and orphan/duplicate
  result skipping. Encrypted `~/.codeium/windsurf/cascade/*.pb` trajectories
  and `state.vscdb` remain intentionally undecoded. Coverage counts remain 56
  surfaces, 56 parser-backed forensic, 47 live-capable, 47 pre-action;
  Windsurf retains its live Cascade hook adapter and Windows paths remain
  unverified.

- Remaining endpoint forensic-depth pass (27 adapters in one slice):
  Kimi Code, OpenClaw, ZCode, Antigravity, Auggie (1.x shared Pi wrapper +
  legacy 0.x JSON), Devin CLI, Junie, Grok Build, Muse Code, Hermes, Open
  Interpreter, CodeBuddy, CodeWhale, Qoder, Mistral Vibe, DeepSeek Harness,
  Paseo, Trae CLI, oh-my-pi (omp wrapper), MiniMax Code, iFlow CLI, jcode,
  Freehand, MiMo Code, Letta Code, Reasonix, and Tau. Each adapter now has
  bounded discovery/read limits with content-free parse-limit/malformed
  diagnostics and symlink/non-regular artifact refusal (`unsafe-*-artifact`
  or the adapter's established `unsafe-session-artifact`), with
  SQLite stores kept on bounded WAL-safe `sqlitesafe` snapshots and
  diagnostics capped within the 12-kind collector budget. Prompt-secret
  scanning is restricted to visible human prompts in root sessions,
  excluding hidden/visibility/synthetic/auto flags, hooks, sender/inter-agent/
  subagent records, rules/context/attachments/images, assistant/reasoning,
  tool arguments/results/metadata/output, raw JSON, and injected
  reminder/XML wrapper blocks (leading and embedded). Tool calls now carry
  native/synthesized deduped call IDs, artifact provenance (`SourceType`,
  `Confidence`, `SourceRef`), `TurnID`, `EventType`, and safe scalar-only
  inputs (shell `-lc`/argv reduction, paths/URIs, patterns/queries/URLs
  without prompts, descriptions, AskUser questions, patch header paths, and
  nested MCP safe scalars; never file contents, code/edit old-new strings,
  prompts, summaries, request bodies, metadata, or outputs). Call/result
  pairing deduplicates and skips orphan results; outcomes parse structured
  exit/duration/status/error/denial/acknowledgement metadata plus bash
  exit-code text/JSON fallback, including foreground bash success 0,
  errors/denials 1, `Decision: deny`, no invented exits for cancelled/
  timeout/background/in-progress/acknowledgements, explicit durations over
  positive timestamp deltas, and child `SubAgentId`/parent lineage where the
  format records it. Timestamps preserve `RFC3339Nano` fractional precision
  with min/max bounds and file/DB mtime fallback; usage/model/turn semantics
  and existing parser contracts remain intact. Each adapter adds a
  `forensic_depth_test.go` covering prompt gating, safe inputs/no raw secret
  leakage, structured outcomes, provenance/dedupe/lineage, symlink/limit/
  malformed diagnostics, fractional timestamps, and schema v2 validation.
  Coverage counts remain 56 surfaces, 56 parser-backed forensic, 47
  live-capable, 47 pre-action, 8 managed, 5 verified / 51 unverified, 9
  unsupported; live hooks and Windows path verification are unchanged in
  this slice.

- Verification gaps: expanded the hosted `windows-probe.yml` path probe from
  5 to 15 npm-distributed CLIs and snapshotted their home/AppData roots; the
  Dec 2026 run confirmed Auggie (`~/.augment/sessions-v2`), CodeBuddy Code
  (`~/.codebuddy/projects`), and MiMo Code (`~/.local/share/mimocode/
  mimocode.db` + WAL/SHM, config/cache/state) bundle discovery plus Amp,
  iFlow CLI, Qoder CLI, and Letta Code data directories. Their capability
  registry `osVerification.windows` values now report `partial` (location
  observed; session files unprobed), `docs/WINDOWS-PATHS.md` records the
  evidence and the headless non-observations for Qwen Code, Kimi Code, and
  Crush. Claude PreToolUse hooks now set `onFailure: block` so host hook
  failures/timeouts deny rather than silently allow (UserPromptSubmit stays
  fail-open on endpoint outage by design); `docs/HOOKS.md` and adapter notes
  reflect the limit. Added `TestAllCandidatesExpandCleanlyOnAllOS` for every
  path bundle across Darwin/Linux/Win32 and
  `TestRegistryReferencesRegisteredBundlesAndHookAdapters` to verify every
  declared path bundle, hook adapter id/agent mapping, trust gate, managed
  dependency, and unsupported-live declaration stays consistent. Overall
  coverage counts remain 56 surfaces, 56 parser-backed, 47 live-capable, 47
  pre-action, 8 managed, 5 verified / 51 unverified, 9 unsupported, with
  seven surfaces moving from Windows-unverified to Windows-partial.

- Unsupported live-capture coverage: Claude Desktop and Cowork now share the
  existing `claude` hook adapter (`PreToolUse` + `UserPromptSubmit`, with
  `onFailure: block`), with user-scope hooks applying to Claude Desktop's
  Code tab and managed `managed-settings.d/aperture.json` hooks covering
  Claude Code, Desktop tasks/chats/local Code, and local Cowork sessions;
  managed installs add `parentSettingsBehavior: "merge"` when absent so
  Claude Desktop's parent policy is merged rather than ignored once managed
  settings exist. The capability registry and `docs/HOOKS.md` document the honest limits: the
  first prompt's title-generation request bypasses hooks, full-VM-sandbox and
  remote Cowork sessions do not read device managed settings, GUI bash tool
  names use `mcp__workspace__bash`, and prompt-secret blocking remains
  fail-open on endpoint outage. Live/pre-action coverage moves to 49
  surfaces, managed coverage to 10, and unsupported live coverage down to the
  seven surfaces whose current hosts do not expose a usable local lifecycle
  hook path: Roo, Zed, Continue, LM Studio, Aider, Warp, and the legacy
  ChatGPT desktop chat/catalog surface. Their registry notes and
  `docs/FORENSICS.md` now state the verified host-capability reasons (Roo has
  no user hook file; Zed built-in agent has no hook API; Continue hook
  fire functions have no call sites; LM Studio plugins cannot intercept tool
  calls; Aider has no general hook framework; Warp factory-run hooks are not
  local ambient hooks; ChatGPT desktop lifecycle hooks belong to the Codex
  runtime covered by `codex`). Tests cover the shared Claude adapter surface
  mapping, managed paths, updated coverage counts, and remaining unsupported
  declarations.

- Unix path verification: added `.github/workflows/unix-path-probe.yml`
  (manual dispatch + Monday weekly; hosted Linux and self-hosted Apple Silicon
  macOS, never on `pull_request`) using a clean temporary HOME, best-effort
  npm CLI installs, bounded tree snapshots, sensor `paths` discovery, registry
  diffing, and artifact upload. The Dec 2026 probe confirmed Auggie
  (`~/.augment/sessions-v2`), CodeBuddy Code (`~/.codebuddy/projects`), and
  MiMo Code (`~/.local/share/mimocode/mimocode.db` plus WAL/SHM and
  config/cache/state) bundle discovery on both Linux and macOS, plus Amp,
  iFlow CLI, Qoder CLI, Letta Code, OpenCode, and Copilot CLI data roots;
  Qwen Code, Kimi Code, and Crush remained headless non-observations. Registry
  OS verification now marks Auggie, iFlow CLI, Letta Code, and MiMo Code
  `partial` on darwin/linux in addition to Windows, and `docs/UNIX-PATHS.md`
  records the evidence and probe procedure (linked from README and
  `docs/WINDOWS-PATHS.md`). Overall summary counts remain 56 surfaces, 56
  parser-backed, 49 live-capable, 49 pre-action, 10 managed, 5 verified / 51
  unverified, 7 unsupported live.

- Additional CLI path probes: expanded `windows-probe.yml` and
  `unix-path-probe.yml` with OpenClaw, Pi (`@mariozechner/pi-coding-agent`),
  MiniMax Code (`@minimax-ai/code`), Reasonix, Factory Droid (`droid`),
  Paseo (`@getpaseo/cli`), Devin CLI (`devin`), and pinned DeepSeek Harness
  (`@deepseek-ai/dsh@0.4.0-rc.1`). Dec 2026 runs discovered the Pi
  `.pi/agent/sessions` bundle and the Reasonix state root (`~/.reasonix`,
  `%APPDATA%\reasonix`) on Linux, macOS, and Windows; registry OS
  verification moved Pi and Reasonix to `partial` on all three platforms,
  with notes and `docs/UNIX-PATHS.md`/`docs/WINDOWS-PATHS.md` updated.
  OpenClaw, MiniMax Code, Factory Droid, Paseo, Devin CLI, DeepSeek Harness,
  Qwen Code, Kimi Code, and Crush remained headless non-observations.
  Overall summary counts remain unchanged.

- Headless store-init path probes: `unix-path-probe.yml` and
  `windows-probe.yml` now run `devin list` and a brief `paseo daemon run` in
  clean probe environments. Dec 2026 runs discovered `paseo.db` on Linux,
  macOS, and Windows and the `devin/cli` bundle (`sessions.db` plus WAL/SHM)
  on all three, moving Paseo and Devin CLI OS verification to `partial` on
  darwin/linux/windows. The Devin path registry now probes the XDG-style
  `~/.local/share/devin/cli` location on macOS (current CLI behavior) plus the
  legacy `~/Library/Application Support/devin/cli` fallback, and appends
  `cli/` under `DEVIN_SESSIONS_DIR` overrides. Docs, forensic notes, and
  coverage artifacts updated; remaining headless non-observations stay
  unverified.

- Additional headless store-init probes: `unix-path-probe.yml` and
  `windows-probe.yml` now also run `droid doctor` (Factory Droid),
  `kimi session list` (Kimi Code), `openclaw setup --baseline` (OpenClaw),
  `crush models` (Crush), `mcode provider list` (MiniMax Code),
  `dsh --profile headless probe-init` with model credentials cleared
  (DeepSeek Harness), and `qwen -l` (Qwen Code). Dec 2026 runs discovered the
  Factory Droid, Kimi Code, OpenClaw, and DeepSeek Harness bundles plus the
  Crush, MiniMax Code, and Qwen roots on Linux, macOS, and Windows; OS
  verification moved Factory Droid, Kimi Code, OpenClaw, DeepSeek Harness,
  Crush, and MiniMax Code to `partial` on darwin/linux/windows and Qwen Code
  to Windows `partial` (keeping darwin/linux `verified`), with notes/docs and
  coverage artifacts updated.

- Continue CLI and Hermes path probes: `unix-path-probe.yml` and
  `windows-probe.yml` now install `@continuedev/cli` and a venv-based
  `hermes-agent` (host `python3` on Unix, setup-python on Windows), then run
  `cn ls` and `hermes --help` in clean probe environments. Dec 2026 runs
  discovered the Continue `sessions` bundle on Linux, macOS, and Windows and
  the Hermes home bundle (`~/.hermes` on Unix, `%LOCALAPPDATA%/hermes` on
  Windows) on all three. Continue OS verification keeps darwin/linux
  `verified` and gains Windows `partial`; Hermes moves to `partial` on
  darwin/linux/windows. Registry notes, path docs, and coverage artifacts are
  updated.

- Claude Code, Codewhale, and Cline CLI root probes: `unix-path-probe.yml`
  and `windows-probe.yml` now install `cline`/`codewhale` and run
  `claude mcp list`, `cline history`, and `codewhale sessions` (telemetry
  suppressed for Claude Code/Codewhale). Dec 2026 runs discovered the Claude
  Code settings bundle (`~/.claude.json`), the Codewhale sessions bundle
  (`~/.codewhale/sessions`), and the Cline CLI `~/.cline` data root
  (`data/db/sessions.db`) on Linux, macOS, and Windows. Claude Code and
  Codewhale keep darwin/linux `verified` and move Windows to `partial`; Cline
  standalone keeps darwin/linux `verified` and moves Windows to `partial`.
  Windows deep-snapshot roots include `.cline`/`.codewhale`, and registry
  notes/docs/coverage artifacts are updated.

- Tau and OpenHands path probes: `unix-path-probe.yml` and
  `windows-probe.yml` now create venvs for `tau` and `openhands` alongside
  Hermes, run `tau -p probe-init` with provider keys cleared, and run
  non-TTY `openhands` in clean environments. Dec 2026 runs discovered the Tau
  sessions bundle (`~/.tau/sessions` with session JSONL + `index.jsonl`) on
  Linux, macOS, and Windows, moving Tau to `partial` on all three platforms.
  OpenHands created the `~/.openhands` root on Linux/macOS; the 1.16.0
  Windows CLI failed during startup before creating the directory, so
  OpenHands keeps darwin/linux `verified` and remains Windows `unverified`.
  Registry notes, path docs, and coverage artifacts are updated.

- oh-my-pi (omp) path probe: `unix-path-probe.yml` and `windows-probe.yml`
  now install Bun via `oven-sh/setup-bun@v2`, install
  `@oh-my-pi/pi-coding-agent`, and run `omp -p probe-init` with provider keys
  cleared. Dec 2026 runs discovered the `~/.omp/agent/sessions` bundle on
  Linux, macOS, and Windows; omp keeps darwin/linux `verified` and moves
  Windows to `partial`. Registry notes, path docs, and coverage artifacts are
  updated.

- Grok Build, Freehand, and Antigravity CLI path probes: `unix-path-probe.yml`
  and `windows-probe.yml` now install `@xai-official/grok` (npm),
  `freehand-ai` (venv), and the official Antigravity CLI installer (`agy`),
  then run `grok -p probe-init`, `freehand -p probe-init` (update check
  disabled), and `agy -p probe-init` with provider keys cleared. Dec 2026
  runs discovered the Grok `sessions` bundle (`~/.grok/sessions`), Freehand
  `sessions` bundle (`~/.freehand/sessions`), and Antigravity `brain` bundle
  (`~/.gemini/antigravity-cli/brain`) on Linux, macOS, and Windows, moving
  all three surfaces to `partial` on darwin/linux/windows. Windows probe
  timeout raised to 75 minutes; registry notes, path docs, Windows deep
  snapshot roots (`.grok`, `.freehand`), and coverage artifacts are updated.

- Muse Code and Open Interpreter path probes: `unix-path-probe.yml` and
  `windows-probe.yml` now install the official Muse Code (`muse`) and Open
  Interpreter (`interpreter`) CLIs (isolated install homes on Unix, temp
  install dirs on Windows), run `muse exec probe-init` with meta/provider
  keys cleared, and run `interpreter exec probe-init` with external network
  blocked (dead proxy + bounded timeout). Dec 2026 runs discovered the Muse
  Code sessions bundle (`~/.local/share/muse/sessions`) on Linux, macOS, and
  Windows and the Open Interpreter home root/SQLite stores on Linux and macOS
  plus its `sessions` bundle with an initial rollout JSONL on Windows, moving
  both surfaces to `partial` on darwin/linux/windows. Windows probe timeout raised to 90 minutes; Windows
  seed step ignores intentional nonzero init exit codes; registry notes,
  path docs, Windows deep snapshot roots (`.openinterpreter`, `muse`), and
  coverage artifacts are updated.

- Mistral Vibe path probe: `unix-path-probe.yml` and `windows-probe.yml` now
  install `mistral-vibe` in a venv and run `vibe -p probe-init` with provider
  keys cleared. Dec 2026 runs observed the `~/.vibe` root (`logs/`,
  `trusted_folders.toml`, `vibehistory`) on Linux, macOS, and Windows; Vibe
  keeps darwin/linux `verified` and moves Windows to `partial`. Registry
  notes, path docs, Windows deep snapshot roots (`.vibe`), and coverage
  artifacts are updated.

- Verification backlog closure: after the Dec 2026 probe waves every
  actionable headless path/bundle probe has been exercised. Remaining
  OS-unverified surfaces are documented honestly: `windsurf` (GUI-only
  Cascade transcript hook) and `junie` (auth-gated session store) on all
  platforms, plus 21 Windows-unverified GUI/extension or authenticated CLI
  surfaces (Claude Desktop/Cowork, Cursor, VS Code, Cline/Roo/Kilo extension
  stores, Zed, Kiro, LM Studio, Warp, ChatGPT Desktop, Goose, OpenHands,
  Aider, Cursor CLI, jcode, Trae, ZCode). Current OS evidence: darwin/linux
  33 `verified`, 21 `partial`, 2 `unverified`; Windows 35 `partial`, 21
  `unverified`.

## v0.13.0

- Operational readiness doctor: validates tokens, ports, keypairs, Postgres
  connectivity/migrations, and dashboard assets without printing secrets
- Dashboard loading/empty/error states and page-level crash boundary
- Sessions/actions browser filters: machine, tool, user, and UTC date range
- Authentication-failure throttling per client (default 10 failures/60s),
  configurable trusted-proxy handling, and successful-auth window reset
- Pure in-memory audit tamper tests eliminate shared-DB chain races
- Structured JSON server logging with credential redaction, `/readyz`
  DB readiness, and graceful SIGTERM/SIGINT shutdown
- Keyboard-accessible navigation, skip link, semantic login form, and
  focus-trapped evidence dialog (Escape/restore); axe scans clean across
  all 12 pages and login

## v0.12.0

- One-command Docker first run: production server image, Compose service,
  automated ML-KEM key generation, deterministic synthetic fleet, and
  human dashboard token
- Keyset pagination for sessions/actions/findings, server-side session
  timelines, evidence drawer, and bulk finding acknowledgement
- Container smoke CI validates health, non-root execution, and `/app`
  asset loading
- Go toolchain pinned to 1.27.5 (fixes four reachable stdlib findings);
  nightly audits now fail on findings and auto-close resolved issues
- Shared-DB test hardening: fixture-scoped cancellation, idempotence, and
  pure snapshot verification for audit tamper scenarios

## v0.11.0

Coverage + interop arc:

- Capability-scoped sessions: ML-DSA-65-signed per-session authority
  (classes + host patterns + expiry); capabilities only narrow — a
  grant cannot widen a signed scope
- Browser AI-chat usage metadata: allowlisted domains, visit counts,
  first/last day — never URLs/titles/content
- Supply-chain drift: content hashes for skills/hooks, binary
  provenance for MCP servers; changed-hash findings (skill/hook/
  mcp_binary drift)
- Dashboard trends + live updates: dependency-free SVG sparklines
  (actions, findings, billed spend per day), 30s polling
- macOS assistant visibility: knowledgeC.db usage metadata (Siri /
  Apple Intelligence), TCC-gated, allowlisted bundles only
- Cedar policy export for external L7 enforcement points
  (process-level interop; deterministic, forbid-wins-safe rendering)

## v0.10.0

Enforcement arc — from cooperative gates to verifiable, destination-aware
enforcement with a human circuit-breaker:

- ML-DSA-65 signed policy bundles: unsigned/forged/replayed bundles
  refused; a stolen bearer token alone cannot weaken policy
- Egress destination policy at the tool-call layer: shell network
  commands (curl/nc/ssh/…) classified, host rules (exact + wildcard,
  strictest wins), unmatched hosts hold when rules configured
- STEP_UP loop: live holds → Slack + dashboard approval → time-boxed
  agent+class grant; grants never override block/revocation/halt
- Hook coverage: Codex, Gemini CLI, OpenCode (dual v1/v2 plugin API)
  join Claude Code on the decision endpoint
- Tamper-evident audit: hash-chained append-only log + hourly ML-DSA-65
  checkpoints; offline-verifiable export

## v0.9.0

- Adapter coverage complete: 21 source surfaces (VS Code/Copilot Chat
  with CRDT log replay, Roo/Cline family, Cursor CLI, Continue, Amp,
  LM Studio, Qwen Code, Kiro, OpenHands added since v0.8.0)
- App-identity scanner: signed-in accounts per app (Cursor, Codex,
  Gemini, Qwen — identity metadata only, never tokens) +
  `personal_account` finding when an app login differs from the
  machine owner
- Dashboard wire-up: SPA grows 7 → 11 pages — sessions browser with
  action-timeline drilldown, actions class filter, governance
  (reviews attest/revoke + decoy ledger), billing (spend +
  reconciliation), findings severity filter, CSV/JSON exports

## v0.8.0

Full secrets stack:

- **Prompt-secret detection**: in-memory on-device scan (Claude Code,
  Codex, Gemini CLI, OpenCode); only masked evidence ships;
  `secret_in_prompt` CRITICAL finding with rotation guidance
- **Prompt prevention**: `UserPromptSubmit` hook + `/scan-prompt`
  endpoint — secret-shaped prompts blocked before submission
- **Vault migration**: `secrets vault-push` (Bitwarden/1Password CLI,
  value file → stdin only); **Bitwarden MCP verified as preferred path**
- Windows test-fixture portability fixes (no VM needed)
- Full live security assessment #2: NaN param crash + MCP body cap fixed

## v0.7.0

Complete API contract surfaces — the plan's interface set is fully delivered:

- **OpenAPI 3.1** at `/api/openapi.json` (44 paths, public contract)
- **MCP server** at `/mcp`: six read-only `aperture_*` tools — agents
  ask, humans decide (no mutation tools by design)
- **`@aperture/client`**: zero-dependency TypeScript SDK
- **S3-compatible capture sink** (sealed bytes only; local default
  unchanged; MinIO-class endpoints supported)
- **Provider billing connectors**: Anthropic + OpenAI admin APIs,
  billed-vs-device reconciliation (planes compared, never summed)
- Weekly Slack digest (ISO-week dedup)

## v0.6.0

Security-hardened release (live localhost assessment + privilege split):

- **Fix: unauthenticated read APIs** — global bearer gate on /api/v1/*
- **Fix: open server-rendered dashboard** — token sign-in + HttpOnly cookie
- **Fix: sensor-token privilege split** — machine credentials can never
  mint user tokens, resolve findings, lift revocations, attest reviews,
  or run retention; audit actor is the verified principal (spoofing fix)
- Migration advisory lock (parallel boots/test files safe)
- Windows path verification via hosted-runner probe (no VM): Codex,
  Gemini, Copilot, OpenCode directory locations confirmed on real Windows
- Public-ready: BSD-3-Clause license, logo lockup, README refresh,
  SECURITY.md, CONTRIBUTING.md, CHANGELOG.md

## v0.5.0

First **signed** release (ML-DSA-87 root signature over SHA256SUMS).

- Release signing: `verify-release` command, committed root public key,
  CI signing via vault-held seed
- Enforcement linkage: opt-in Claude Code hook installer (fail-closed);
  approved holds create time-boxed, agent+class-scoped grants that flow
  to sensors (never override block/revocation/halt)
- Retention job (audit-logged prunes); export registry grows to 10
  datasets (holds, access reviews, posture); doctor verifies remote
  auth end-to-end
- ChatGPT Desktop adapter (12 sources); full OIDC browser flow with
  single-use state+nonce and fragment token handoff
- Claude Desktop Code-tab/Cowork shells; Aider, Warp, Zed adapters
- Nightly security-audit workflow (npm audit + govulncheck + PQC audit)
- React dashboard (token-gated SPA at /app)
- Security fixes: zod v4 (memory-exhaustion advisory), esbuild override,
  request body limits

## v0.4.0

- Governance: approval holds (TTL, audit-logged decisions), decoy
  credentials (fingerprint-only), access reviews (frozen scope
  snapshots), sealed transcript capture (ciphertext-only storage)
- Enforcement: loopback decision endpoint, kill switch (mid-flight
  revocation), MCP stdio proxy with sensitive-field result redaction,
  server-side revocation sync
- Credential-posture analytics (deterministic A–F machine grades)
- Release cycle automation (every 5 commits)

## v0.3.0

- Agent identity graph + Agent 360; findings engine (trifecta,
  injection-sequence, destructive calls, config/credential rules)
- Observe-mode policy engine + projection reports
- RBAC (viewer/analyst/admin), hashed user tokens, OIDC JIT, export
  registry; Slack alerts with episode dedup
- Copilot CLI + Goose adapters

## v0.2.0

- Sensor MVP: OpenCode adapter, discovery scanners (MCP, credentials,
  inventory, hooks, skills), lossless sealed push, background collector
  (launchd/systemd/Scheduled Task), fleet health
- Top-5 adapters (Claude Code, Codex, Cursor, OpenCode, Gemini CLI)
- Postgres persistence with dedup-by-design upserts, append-only
  migrations

## v0.1.0

- Foundations: Go sensor + strict-TS server scaffold, PQC-only crypto
  (ML-KEM-1024 + AES-256-GCM seal, ML-DSA signatures), cross-language
  contract fixtures + vectors, CI gates
