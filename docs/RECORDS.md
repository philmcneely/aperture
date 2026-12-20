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

## Privacy and trust

- Local record files, spool directory/segments, and state checkpoints use
  owner-only permissions (`0700`/`0600`) on Unix; symlink targets in the spool
  are rejected.
- Raw secrets, prompts, and transcript bodies never enter record envelopes;
  event inputs are redacted and bounded on device.
- Shipping reuses the existing TLS (non-loopback requires HTTPS), bearer auth,
  and application-layer ML-KEM-1024 + AES-256-GCM sealed batch contract.
- No new cryptography or HMAC scheme is added.
