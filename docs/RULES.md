# Detection rules

Aperture detection rules use a strict declarative YAML format compiled into a
canonical JSON intermediate representation. The same canonical rule is
evaluated by the Go sensor and TypeScript server; shared fixtures in
`contract/rules/parity.json` keep the semantics aligned.

Rules are observation/detection definitions. `enforce: false` is the default;
an enforce-enabled rule only becomes a blocking input when a signed policy and
a supported synchronous pre-action hook select it.

## Rule file

One file contains one YAML document:

```yaml
id: acme.protected_path_write
version: "1.0"
title: Protected path write
description: A write to a protected account file was requested.
severity: high
tags: [persistence]
enabled: true
enforce: false
match:
  all:
    - field: eventType
      op: eq
      value: file.write
    - field: targetPath
      op: endsWith
      value: /etc/sudoers
```

Required fields:

- `id` — lowercase dot-separated segments (`acme.protected_path_write`)
- `version` — `1..32` characters from `[A-Za-z0-9._-]`; bump when logic changes
- `title`, `severity` (`info|low|medium|high|critical`)
- exactly one of `match` or `sequence`

Optional fields:

- `description` (max 1000 characters)
- `tags` (max 20)
- `enabled` (default `true`; disabled rules are still validated)
- `enforce` (default `false`)
- `denyMessage` — optional single control-free line, max 512 bytes

Unknown fields, duplicate IDs, invalid operators/types, unknown event fields,
invalid regexes, and unbounded sequences fail validation.

## Match conditions

A condition is exactly one of:

- `all: [condition, ...]`
- `any: [condition, ...]`
- `not: condition`
- leaf `{ field, op, value }`

Limits: nesting depth 8, 128 nodes per condition tree, and 32 children per
`all`/`any`.

### Fields

Rule-visible event fields:

`eventId`, `sessionId`, `turnId`, `seq`, `ts`, `toolName`, `kind`,
`toolClass`, `input`, `targetHost`, `targetPath`, `riskSignals`, `eventType`,
`toolCallId`, `subAgentId`, `sourceType`, `sourceRef.sourcePath`,
`sourceRef.recordIndex`, `sourceRef.recordSha256`, `confidence`,
`commandDialect`, `decision`, `exitCode`, `durationMs`, `diffSha256`,
`diffBytes`, `machineId`, `agentId`, `userEmail`.

### Shell-derived fields

The evaluator statically projects `input` (using `commandDialect`, or
`toolName` when dialect is absent) into bounded, non-executing facts:

`shell.parsed`, `shell.parseFailed`, `shell.commandNames`, `shell.pipePairs`
(values such as `curl>sh`), `shell.redirectTargets`,
`shell.redirectWriteTargets`, `shell.wrapperNames` (`sudo`, `doas`, `pkexec`,
`env`, `command`, `nohup`, `time`, `timeout`),
`shell.hasCommandSubstitution`, and `shell.hasBackground`.

The projector handles common POSIX, PowerShell, and cmd separators, quotes,
pipelines, wrappers, redirections, command substitutions, and comments. It
does not expand variables, execute scripts, evaluate dynamic command names,
or parse here-docs; malformed or unsupported inputs set `shell.parseFailed`
and expose no partial shell facts. Rules should require
`shell.parseFailed == false` (or use a `hasAny` test on projected arrays,
which naturally fails when empty) before drawing conclusions.

Missing and null fields behave the same: `exists` is false, and other
operators do not match.

### Operators

| Operator | Value | Behavior |
|---|---|---|
| `eq`, `ne` | matching scalar | scalar equality; missing field never matches |
| `in` | 1–64 matching scalars | field equals any listed value |
| `contains` | string | substring for string fields; membership for string arrays |
| `startsWith`, `endsWith` | non-empty string | string field prefix/suffix |
| `matches` | regex string | RE2/JavaScript shared subset; leading `(?i)` and non-capturing `(?:...)` are supported; lookaround, backreferences, other inline flags, and possessive quantifiers are rejected |
| `hasAny` | 1–64 strings | string-array field intersects listed values |
| `exists` | boolean | field is present and non-null, or absent |
| `gt`, `gte`, `lt`, `lte` | number | numeric field comparison |

## Sequences

A sequence rule declares 2–8 ordered steps:

```yaml
id: acme.read_then_upload
version: "1.0"
title: Credential read followed by data-bearing network action
severity: critical
tags: [exfiltration, sequence]
enabled: true
enforce: false
sequence:
  withinEvents: 64
  within: 10m
  maxMatches: 1
  steps:
    - field: eventType
      op: eq
      value: file.read
    - field: targetHost
      op: exists
      value: true
```

- Set `withinEvents`, `within` (such as `30s`, `10m`, `2h`), or both.
- `withinEvents` includes the first matching event and must be at least the
  number of steps (maximum 4096).
- Steps match only in order within one supplied event stream/partition.
- `maxMatches` defaults to 1 and is capped at 16.
- Findings cite the ordered event indexes. Enforcement, when supported later,
  can apply only to the final step.

## Companion tests

Place `<rule>_tests.yaml` next to a rule file:

```yaml
ruleId: acme.protected_path_write
cases:
  - name: match-etc-sudoers
    expect: match
    events:
      - eventType: file.write
        targetPath: /etc/sudoers
  - name: ignore-readme
    expect: no_match
    events:
      - eventType: file.read
        targetPath: /etc/sudoers
```

`rules check` loads embedded and operator rules/tests, validates everything,
and runs every companion suite. Operator rules with the same ID as a built-in
replace the built-in and its companion test completely.

## Built-in catalog

All 54 built-ins are monitor-only (`enforce: false`) across 11 primary
categories. Each has an adjacent companion test file with at least positive
and negative cases:

- **Execution:** `exec.certutil_download`, `exec.download_pipe_shell`,
  `exec.encoded_payload_shell`, `exec.powershell_encoded_command`,
  `exec.reverse_shell`, `exec.reverse_tunnel`, `exec.runtime_sandbox_bypass`
- **Secrets:** `secrets.agent_read_env`, `secrets.browser_session_store_read`,
  `secrets.cloud_secret_manager_read`,
  `secrets.docker_config_credentials_read`, `secrets.gpg_private_key_read`,
  `secrets.macos_keychain_read`, `secrets.read_private_key`,
  `secrets.windows_credential_store_read`
- **Exfiltration:** `chain.credential_read_then_egress`,
  `exfil.cloud_storage_upload`, `exfil.curl_upload_file`,
  `exfil.public_paste_host`, `exfil.secret_read_then_upload`
- **Privilege:** `priv.capability_or_setuid_change`,
  `priv.container_host_escape`, `priv.docker_socket_access`,
  `priv.elevated_shell`, `priv.host_namespace_mount`,
  `priv.privilege_discovery`, `priv.sudoers_write`
- **Persistence:** `persistence.authorized_keys_write`,
  `persistence.cron_or_systemd_write`, `persistence.git_hook_write`,
  `persistence.shell_profile_append`, `persistence.shell_profile_write`,
  `persistence.windows_run_key_write`
- **Defense evasion:** `defense.execution_policy_override`,
  `defense.log_tamper`, `defense.security_tool_disable`
- **Tamper:** `tamper.git_config_security_override`,
  `tamper.hosts_file_write`, `tamper.shell_history`
- **Reconnaissance:** `recon.cloud_identity_discovery`,
  `recon.cloud_metadata`, `recon.credential_file_enumeration`,
  `recon.network_port_sweep`
- **Impact:** `core.destructive_call`, `exec.destructive_recursive_delete`,
  `impact.backup_destruction`, `impact.disk_wipe`, `impact.fork_bomb`,
  `impact.mass_process_kill`
- **Injection:** `core.injection_sequence`,
  `chain.denied_then_encoded_exec`, `chain.untrusted_then_private_read`
- **Source control:** `integrity.git_hooks_bypass`,
  `source.git_remote_tamper`

Detection rules are observation inputs; severity never enables blocking by
itself. Shell rules rely on bounded static input regexes and projection
facts only where listed in the rule; malformed shell inputs do not execute
and unknown fields fail compilation.

## Local observe findings

```bash
aperture-sensor scan --findings
aperture-sensor scan --findings --json
aperture-sensor scan --findings --rules-dir ./team-rules
```

`--findings` evaluates the effective catalog over collected action events
and prints observe-only local findings with rule severity/ID, session ID,
and cited event IDs. It never copies event inputs into findings. Without
`--findings`, `--json` continues to emit the batch payload exactly as before;
with `--findings --json`, output is `{ "batch": ..., "findings": [...] }`.
For versioned NDJSON output instead of batch JSON, use `scan --emit findings`
or `scan --emit all`; see `docs/RECORDS.md`.

## CLI

```bash
# Validate built-ins and operator directories; run companion tests
aperture-sensor rules check
aperture-sensor rules check --rules-dir ./team-rules --json

# List effective enabled rules
aperture-sensor rules list
aperture-sensor rules list --rules-dir ./team-rules --json

# Replay an NDJSON event fixture against the effective catalog
aperture-sensor rules test \
  --fixture events.ndjson \
  --expect acme.protected_path_write

aperture-sensor rules test \
  --fixture benign.ndjson \
  --expect-none
```

`--rules-dir` is repeatable. Directories are walked recursively in path
order; hidden paths and symlinks are skipped. Duplicate rule IDs across
different operator files fail loading. `--no-builtin-rules` evaluates only
operator rules and requires at least one `--rules-dir`.

## Signed catalog distribution

Aperture can distribute the effective catalog as a signed, monotonically
versioned ML-DSA-65 bundle. The server signs with the operational policy
key hierarchy (`APERTURE_POLICY_SIGNING_SEED`, falling back to
`APERTURE_AUDIT_SIGNING_SEED`); the sensor verifies against the embedded
`contract/policy-signing.pub` key (or `APERTURE_POLICY_SIGNING_PUBLIC` /
`--public-key FILE`) and fails closed on unsigned, tampered, stale, or
rollback bundles.

### Bundle format

```json
{
  "format": "aperture-rule-bundle-v1",
  "generation": 3,
  "createdAt": "2026-12-20T10:00:00Z",
  "rules": [ /* canonical rule IR, sorted by id when server-built */ ],
  "digest": "<128-char lowercase hex SHA-512 of canonical payload>",
  "signature": "<base64 ML-DSA-65 signature over canonical payload>"
}
```

- Canonical payload bytes are compact JSON with recursively sorted object
  keys for `{format, generation, createdAt, rules}`. The Go sensor and
  TypeScript server share the cross-language pin in
  `contract/rules/bundle-vector.json`.
- `generation` starts at 1 and strictly increases. A sensor persists the
  applied generation/digest in local state and rejects lower generations
  (rollback) or same-generation digest conflicts; same generation + digest
  is an idempotent no-op.
- Rule IR is validated strictly (schema, bounds, regex parity, unique IDs)
  before upload, preview, storage, and verification.
- Local `--rules-dir` operator rules overlay the effective catalog for
  local detection only; enforcement eligibility remains gated by signed
  bundles/policy and a locally installed hook.

### Server catalog lifecycle

| Endpoint | Role | Behavior |
|---|---|---|
| `GET /api/v1/rules/catalog` | human analyst+ | Active bundle + generation history metadata and diagnostics |
| `GET /api/v1/rules/catalog/bundles/{id}` | human analyst+ | Bundle metadata + canonical rules |
| `GET /api/v1/rules/catalog/bundle` | sensor or analyst+ | Active signed bundle for sensor sync (404 when none) |
| `POST /api/v1/rules/catalog/validate` | human analyst+ | Validate rule IR or an externally signed bundle (no persistence) |
| `POST /api/v1/rules/catalog/preview` | human analyst+ | Observe-only diff + matches over a bounded recent action sample + enforcement projection |
| `POST /api/v1/rules/catalog/bundles` | human admin | Upload/validate signed bundle (or rules server-signed with the operational key) as the next staged generation |
| `POST /api/v1/rules/catalog/bundles/{id}/rollout` | human admin | Activate a staged generation (previous active becomes superseded) |
| `POST /api/v1/rules/catalog/rollback` | human admin | Create and activate a NEW higher-generation signed bundle copied from a previous generation |

Every upload/rollout/rollback appends an audit-chain entry
(`rules.upload`, `rules.rollout`, `rules.rollback`). Preview is read-only
and never enforces; its `enforcementProjection` reports enforce-flagged
rules and projected matches without changing execution. Upload, rollout,
and rollback fail closed with 503 when signing is not configured; uploaded
signatures are verified against the server's derived public key. The
dashboard **Rules** page exposes validate/preview/stage/rollout/rollback
and generation history.

### Historical dry-run and false-positive review

Operators can run candidate rules against filtered historical events without
activating a bundle or emitting findings:

```http
POST /api/v1/rules/catalog/dry-run
Authorization: Bearer <analyst-token>
Content-Type: application/json

{
  "bundleId": "rb_...",
  "filters": {
    "machine": "m_...",
    "tool": "Bash",
    "user": "owner@example.com",
    "agent": "claude-code:default",
    "session": "sess_...",
    "from": "2026-12-01",
    "to": "2026-12-20"
  },
  "ruleIds": ["exec.download_pipe_shell"],
  "limit": 100,
  "sampleLimit": 2000
}
```

- Supply either `bundleId` (active or staged signed bundle metadata) or
  inline `rules` (canonical rule IR). `ruleIds` optionally narrows evaluation
  to enabled rules.
- Scans a bounded sample of up to 5000 matching action events (default 2000)
  newest-first, then evaluates in per-session chronological order. Returns
  per-rule match/session counts plus `falsePositive`, `truePositive`, and
  `unreviewed` counts, and up to `limit` (max 200) match rows containing
  redacted event metadata, `eventId`/`eventIds` (sequence citation indexes),
  session/machine attribution, optional target and a bounded redacted input
  preview.
- Dry-run is observe-only: it never enforces, creates findings, or activates
  a bundle. `enforcementProjection` reports enforce-flagged rule counts and
  projected matches without changing execution.

Review labels are stored per `(ruleId, eventId)` and audit-logged:

```http
POST /api/v1/rules/catalog/dry-run
# mark a match false positive / true positive with an optional note
POST /api/v1/rules/catalog/reviews
Authorization: Bearer <analyst-token>
Content-Type: application/json

{
  "ruleId": "exec.download_pipe_shell",
  "ruleVersion": "1.0",
  "eventId": "evt_...",
  "label": "false_positive",
  "note": "expected installer fixture"
}
```

- Labels are `false_positive` or `true_positive`; updating a label upserts the
  same rule/event row and records the reviewing analyst + timestamp. The
  referenced action event must exist.
- `GET /api/v1/rules/catalog/reviews?ruleId=...&label=...&limit=...` lists
  recent labels (analyst+).
- Every label change appends a `rules.review` audit-chain entry. The
  dashboard **Rules** page includes filtered dry-run controls, per-rule match
  summaries, redacted match rows, and inline false-positive/true-positive
  labeling.

### Sensor sync and effective catalog diagnostics

```bash
# Fetch + verify the active catalog from the server, enforce rollback
# protection, and persist it under ~/.aperture/rules/catalog.json (0600)
aperture-sensor rules sync
aperture-sensor rules sync --server http://127.0.0.1:8788 --token "$APERTURE_TOKEN" --json

# Inspect the effective catalog (auto-loads a synced signed bundle when present)
aperture-sensor rules check --json
aperture-sensor rules list
aperture-sensor rules check --bundle ./catalog-bundle.json --public-key ./policy-signing.pub
```

- `rules sync` consumes `GET /api/v1/rules/catalog/bundle`. A 404 (no
  active server catalog) is a safe no-op: embedded built-ins remain
  effective. Successful sync verifies digest/signature, checks monotonic
  generation against local SQLite state, atomically writes the bundle with
  mode `0600`, and records the applied generation/digest. Tampered or
  rollback bundles are rejected without changing local state.
- `rules check|list|test`, `scan --findings`, and `scan --emit findings`
  automatically use the synced signed bundle when present; explicit
  `--bundle` selects another signed bundle. `--public-key` overrides the
  trust anchor for that command.
- `rules check --json` includes a `catalog` diagnostics object: source
  (`signed`, `embedded`, or `embedded+operator`), `signed`, `generation`,
  `digest`, operator override count, counts, and `effectiveEnforcement`.
  `aperture-sensor doctor` reports the active synced generation/digest or
  falls back to embedded built-ins, and rejects a corrupted synced bundle.
