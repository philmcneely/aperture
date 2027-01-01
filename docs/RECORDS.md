# Local records and durable sealed shipping

Aperture can emit and spool redacted, versioned NDJSON records locally for
offline analysis, pipelines, and durable shipping through the existing
ML-KEM-1024 sealed ingest endpoint. Local record output is opt-in and does
not change existing `scan` / `scan --json` / `push` behavior.

## Record envelope

Every NDJSON line is one versioned record envelope:

```json
{
  "recordType": "event",
  "schemaVersion": 1,
  "runId": "run_...",
  "recordId": "rec_...",
  "observedAt": "2026-12-20T10:00:00Z",
  "endpoint": {
    "machineId": "m_...",
    "hostname": "host",
    "userEmail": "jane@example.com",
    "os": "darwin",
    "arch": "arm64"
  },
  "redaction": {
    "status": "redacted",
    "rawContentIncluded": false
  },
  "sourceRef": {
    "sourcePath": "/path/to/session.jsonl",
    "recordIndex": 3,
    "recordSha256": "..."
  },
  "data": { "...": "record-type payload" }
}
```

- `recordType`: `scan_summary`, `session`, `event`, `finding`, `indicator`,
  or `enforcement` (metadata-only decision records; scan emits the first five,
  while enforcement conversion is available for decision data).
- `schemaVersion`: `1` (strictly validated; unknown fields and unsupported
  versions are rejected).
- `runId`: identifier shared by all records from one scan run.
- `recordId`: deterministic ID for the record identity within a run.
- `endpoint`: machine/host/user/OS metadata only — never credentials or file
  contents.
- `redaction`: must be `status: "redacted"` with
  `rawContentIncluded: false`; raw-content records are rejected.
- `sourceRef`: optional native source artifact reference for events.
- `data`: type-specific payload object:
  - `scan_summary`: counts, batch ID, bounded redacted warnings
  - `session`: attribution, turns, lineage, tags, masked prompt-secret hits
    (actions travel as separate event records)
  - `event`: one normalized `ActionEvent` with redacted bounded input
  - `finding`: local observe-only rule match metadata (identifiers only)
  - `indicator`: normalized/defanged observable (`type`, `value`, `count`,
    first/last seen, bounded sample pivots; see `docs/INDICATORS.md`)
  - `enforcement`: decision metadata (agent/tool/class/rule/host/timestamp)

Session records are emitted before their event records so a stream can be
reconstructed or sliced without losing context. Secrets are redacted on device;
prompt text and raw tool inputs are never emitted.

## Sinks

```bash
# NDJSON to stdout (pure record stream; warnings go to stderr)
aperture-sensor scan --emit events
aperture-sensor scan --emit findings
aperture-sensor scan --emit indicators
aperture-sensor scan --emit all
aperture-sensor scan --emit summary --output records.ndjson

# findings emit automatically evaluates local rules unless --findings is set
aperture-sensor scan --emit findings --rules-dir ./team-rules --output findings.ndjson
```

`--emit` accepts `events`, `findings`, `indicators`, `summary`, `enforcement`,
or `all`.
When `--emit` is provided, `--json` is rejected; without `--emit`, existing
`scan --json` and `scan --findings --json` behavior is unchanged.

- **stdout**: `--output -` or omitted with `--emit` writes only NDJSON lines
  to stdout.
- **file**: `--output PATH` appends NDJSON with mode `0600` (parent directories
  created `0700`). Before a line would exceed 16 MiB the file rotates to
  `PATH.1` … `PATH.5` (bounded backups; older backups are removed). Symlink
  output paths are refused.
- **spool**: `--spool` writes records to the private local spool
  (`~/.aperture/spool`, directory `0700`, segment files `0600`). `--spool`
  defaults to `--emit events`; `--emit events` or `--emit all` is required.

`case build --from records.ndjson` accepts these record envelopes directly
(sessions, events, and findings are extracted; summary/enforcement metadata
is ignored for the case dataset).

## Durable spool and `ship`

```bash
# Scan into the private spool (defaults to event records for shipping)
aperture-sensor scan --spool

# Or collect standard OTLP/HTTP GenAI/tool logs into the same spool
aperture-sensor collect   # loopback http://127.0.0.1:4318/v1/logs; see docs/OTLP.md

# Inspect pending spool without sending
aperture-sensor ship --dry-run
aperture-sensor ship --dry-run --json

# Drain the spool through the existing sealed ingest endpoint
export APERTURE_SERVER_URL=http://127.0.0.1:8788
export APERTURE_TOKEN=<sensor-token>
export APERTURE_INGEST_PUBLIC_KEY=<public-key>
aperture-sensor ship
```

The spool rotates immutable NDJSON segments at 8 MiB / 2000 records; a large
session spanning segments repeats its session header at the start of each
segment so it remains independently reconstructable. Pending storage is
bounded at 256 MiB / 1000 segments and fails closed rather than dropping
records. `scan --spool` never writes raw prompts or secrets.

`ship` reconstructs bounded `IngestBatch` payloads from session/event records
(default: up to 100 sessions / 8 MiB per batch), seals every batch with the
server's ML-KEM-1024 ingest key, and sends via the existing
`POST /api/v1/ingest/batch` endpoint with bearer authentication — no second
HTTP or signature scheme is introduced. Local `finding`, `indicator`, and
`scan_summary` records are not sent; the server recomputes its own detections
and indicator index from normalized events.

Reliability properties:

- **Durable checkpoint**: acknowledged byte offsets are persisted in the local
  SQLite state (`spool_state`) only after server ACK; the segment file is
  removed only after the checkpoint is durable.
- **At-least-once**: deterministic batch IDs are derived from segment name,
  byte range, and content hash, so crash/restart replay uses the same batch ID
  and the server's existing dedup acknowledges replays without double-counting.
- **Retry/backoff**: failed batches retry up to `--max-attempts` (default 3)
  with exponential backoff, capped and jittered; attempt counts and next retry
  times are persisted. `--ignore-backoff` attempts due segments immediately.
- **Restart-safe**: reopening the state database continues from the last
  acknowledged offset; an already-complete checkpoint removes the segment
  without resending.

## Sensor direct hash-chain to the collector

The sensor can maintain a private append-only hash-chain ledger of its own
redacted record-stream digests and enforcement decisions, signed with a
sensor-owned ML-DSA-65 key, and ship it **directly** to the standalone
collector (independent of Aperture Server). This is opt-in and requires a
local chain signing seed and collector configuration.

```bash
# Generate a 0600 sensor chain signing seed + raw public key (defaults under state dir)
aperture-sensor chain keygen [--seed-file PATH] [--public-key-file PATH]

# Chain digests of redacted records emitted by scan --spool (requires the seed)
aperture-sensor scan --spool

# Inspect / verify / sign a checkpoint / ship directly to the collector
aperture-sensor chain status [--json]
aperture-sensor chain verify [--public-key FILE] [--all] [--json]
aperture-sensor chain verify-records --spool [--spool-dir PATH] [--public-key FILE] [--json]
aperture-sensor chain checkpoint [--json]
aperture-sensor chain ship [--dry-run] [--max-attempts N] [--ignore-backoff] [--json]
aperture-sensor chain rotate-key [--seed-file PATH] [--public-key-file PATH] [--json]

# Scheduled cycle used by `collector install` (push when configured + chain ship when configured)
aperture-sensor sync
```

What is chained:

- `scan --spool` appends a `record.<type>` entry per selected record containing
  only a digest manifest (record type/id, run id, observedAt, redaction status,
  `dataSha256`, `envelopeSha256`). **Record content is never duplicated to the
  collector**; the hash chain proves the digest timeline and the full record
  still travels through the normal spool/server ingest path.
- `aperture-sensor enforce` appends a metadata-only `enforcement.decision`
  entry for each evaluated tool call (agent/tool/class/decision/rule/host/
  timestamp) via a recorder hook; the callback runs outside the queue lock and
  cannot change or block the fail-closed decision. Local ledger append errors
  are surfaced to stderr as warnings without altering the decision. If
  collector config is present, the enforcement process also runs a background
  direct-ship loop.
- Background schedule: `aperture-sensor collector install` now schedules
  `aperture-sensor sync`, which runs server `push` when server env is
  configured and direct `chain ship` when collector config is present (failures
  are attempted independently and surfaced). The schedule captures the same
  trusted env pointers as install (`APERTURE_SERVER_URL`/`TOKEN`/ingest key and
  chain collector env paths); secrets remain in 0600 files. Scan-only/spool
  deployments no longer need a separate cron/timer for chain shipping.
- `chain ship` creates and signs a v2 checkpoint for new entries, ships pending
  entries in signed `aperture-audit-batch-v1` batches, then ships pending
  checkpoints, verifying the collector's ML-DSA-65 receipt with the pinned
  collector public key before marking anything delivered. Delivery flags,
  bounded retry/backoff+jitter state, and content-free errors persist in the
  private `chain.db`; crash/retry replays are idempotent at the collector.
- `sync` verifies the local chain before shipping and reports a verification
  failure without changing enforcement decisions; `doctor` prints the same
  local verification status. `chain verify-records --spool` correlates each
  local spool record line (recomputed `dataSha256`/`envelopeSha256`) with its
  `record.*` digest entry and reports altered/unknown spool records or pending
  chain records missing from the spool. Delivered records no longer present in
  the drained spool are reported as counts, not errors; invalid/tampered spool
  lines and mismatched digests fail closed. It never ships or prints record
  bodies.

Configuration (values stay in 0600 files; never passed in args or logged):

- `APERTURE_SENSOR_CHAIN_SEED_FILE` — base64 32-byte ML-DSA-65 seed (default
  `<state>/chain-signing.seed`; `chain keygen` writes it)
- `APERTURE_COLLECTOR_URL` — collector base URL; HTTPS required for
  non-loopback (loopback HTTP allowed; `APERTURE_COLLECTOR_ALLOW_PLAINTEXT=1`
  permits non-loopback plaintext for controlled development)
- `APERTURE_COLLECTOR_WRITE_TOKEN_FILE` — 0600 sensor write token file
  (default `<state>/collector-write.token`); for per-sensor credentials use the
  collector's `collector_sensor_write_tokens` secret line
  `<sensor-fingerprint16>=<token>` (one line per sensor; the legacy
  `collector_sensor_write_token` value remains a fallback only when no
  per-sensor map is configured)
- `APERTURE_COLLECTOR_PUBLIC_KEY_FILE` — pinned collector receipt public-key
  set (one or more raw 1952-byte keys / base64 key lines, comments allowed;
  default `<state>/collector.pub`). Keep old and new keys pinned during a
  collector rotation window; receipts select their signer by
  `collectorKeyFingerprint`.
- `chain rotate-key` — archives the active chain under
  `<state>/chain-archive/<old-chain-id>/` (consistent `chain.db` snapshot plus
  its `chain-signing.seed`, `chain-signing.pub`, and `rotation.json`), creates
  a new seed/public keypair and `sensor-<newfp>-<machinehash>` chain, appends a
  `chain.rotate` first entry linked to the old signed head/count, and signs an
  initial new-key checkpoint. The archived namespace retains its own key so
  `chain ship` and `sync` continue draining old pending entries/checkpoints
  until they are delivered; `chain verify --all` verifies active + archived
  chains and rejects rollback/downgrade (restoring an old seed into the active
  slot is refused) and missing/broken rotation continuity. Keep both sensor
  public keys pinned on the collector until old pending entries drain and the
  retained history is past its retention horizon; if per-sensor write tokens
  are configured, add a token for the new fingerprint as well.

Collector setup: pin the sensor public key(s) via
`APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS` / `_FILE` (comma/newline-separated
base64 ML-DSA-65 public keys), set `APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN` /
`_FILE`, and verify offline with
`aperture-collector verify --dir PATH --server-public-key SERVER.pub
--sensor-public-key SENSOR.pub --collector-public-key COLLECTOR.pub` (or
`--s3`). Sensor chains are namespaced
`sensor-<sensor-key-fingerprint16>-<machine-hash12>`; the collector rejects
sensor chains signed by unknown keys, sensor signatures on server chains, and
wrong-token mutations in either direction.

Honest limits: the local `chain.db` is mutable by the local OS owner; the
hash chain + external collector copy make tampering/truncation detectable
against the collected head, not locally immutable. Private seeds/tokens remain
on the endpoint; only signatures, public keys, metadata, and digests leave.
Optional OS-level hardening: run the sensor and its state directory under a
dedicated service account with owner-only `0700`/`0600` permissions, keep the
chain signing seed in the OS keychain/vault or a separately mounted `0600`
file, restrict write access to the state directory, and ship to a collector
running under a separate OS account/host or bucket policy. A read-only mount
for verification binaries or an append-only filesystem is defense in depth,
not a local integrity proof: root/local state-owner access can still rewrite
`chain.db` and the spool. TPM/Secure Enclave-backed seed wrapping is a future
design option, not assumed here.

## Privacy and trust

- Local record files, spool directory/segments, and state checkpoints use
  owner-only permissions (`0700`/`0600`) on Unix; symlink targets in the spool
  are rejected.
- Raw secrets, prompts, and transcript bodies never enter record envelopes;
  event inputs are redacted and bounded on device.
- Shipping reuses the existing TLS (non-loopback requires HTTPS), bearer auth,
  and application-layer ML-KEM-1024 + AES-256-GCM sealed batch contract.
- No new cryptography or HMAC scheme is added; the optional sensor chain reuses ML-DSA-65 signatures and the existing audit-chain SHA-256 hash convention (digests/metadata only, never record content).
