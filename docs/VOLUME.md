# Retention and volume controls

Aperture bounds storage growth and high-volume ingest/read paths at every
layer. Controls are non-secret configuration; evidence tables (findings,
audit log, sessions, governance records) are retained, while transient raw
event/telemetry planes age out or reject oversized requests fail-closed.

## Retention job

The server runs a daily bounded prune (`runRetention`) and exposes an
admin-only manual trigger:

```http
POST /api/v1/retention/run
Authorization: Bearer <admin-token>
```

| Table | Default age | Override |
|---|---|---|
| `action_events` (raw redacted action trail) | 90 days | `APERTURE_RETENTION_ACTION_DAYS` |
| `turns` (token rollups) | 90 days | `APERTURE_RETENTION_TURN_DAYS` |
| `policy_decisions` (observe projection) | 30 days | `APERTURE_RETENTION_DECISION_DAYS` |
| `indicators` (derived/rebuildable) | 90 days | `APERTURE_RETENTION_INDICATOR_DAYS` |
| `ingest_batches` (replay-dedup ledger) | 180 days | `APERTURE_RETENTION_BATCH_DAYS` |

- Age values are clamped to `1..3650` days; invalid values fall back to the
  default.
- Deletion is batched: `APERTURE_RETENTION_BATCH_SIZE` (default 500, max 5000)
  rows per statement, capped at `APERTURE_RETENTION_MAX_ROWS_PER_TABLE`
  (default 50,000, max 1,000,000) rows per table per invocation. The response
  includes `actionsPruned`, `turnsPruned`, `decisionsPruned`,
  `indicatorsPruned`, `batchesPruned`, and `truncatedTables`; a capped table
  is picked up on the next scheduled/manual run.
- Every non-empty run appends an audit-chain `retention.run` entry with the
  effective configuration, counts, and whether any table hit its cap.
- Findings, sessions, audit log, governance records, and rule review labels
  are not pruned automatically (they are evidence/configuration planes).
- Audit-anchor delivery state (`audit_anchor_cursors` and immutable
  `audit_anchor_deliveries` receipts) and external collector/WORM objects are
  retained outside the retention job; do not prune them to resolve anchoring
  conflicts (see `docs/AUDIT.md` runbook).
- Keep the ingest batch ledger window at least as long as the longest sensor
  replay window so a very old batch replay cannot be reprocessed.

## Ingest and OTLP high-volume channels

- Sealed ingest: `POST /api/v1/ingest/batch` has a 32 MiB body cap and a
  500-session schema cap. The route also enforces per-batch volume caps before
  invoking persistence: `APERTURE_INGEST_MAX_ACTIONS` (default 50,000) and
  `APERTURE_INGEST_MAX_TURNS` (default 50,000). Oversized batches return
  `413` with counts and are not acked or persisted.
- Server OTLP/JSON: `POST /api/v1/otlp/v1/logs` has a 4 MiB body cap and a
  total log-record cap (`APERTURE_OTLP_MAX_RECORDS`, default 2,000, max 5,000)
  enforced before any DB writes; oversized payloads return `413`. Repeated
  actor/parent/lineage records within one request aggregate to one agent/edge
  upsert instead of one per record.
- Local sensor OTLP collector (`aperture-sensor collect`) separately enforces
  4 MiB compressed/decompressed, resource/scope/record, attribute, array, and
  JSON/value depth bounds; raw bodies are never persisted.
- Local sensor spool rotates at 8 MiB / 2,000 records and bounds pending
  storage at 256 MiB / 1,000 segments; shipping chunks by sessions/bytes and
  checkpoints acknowledged offsets.

## Query pagination and read bounds

- Keyset pagination (`?limit=&after=`) is implemented for sessions, actions,
  findings, indicators, cases, case events, and audit log. Invalid cursors
  return `422`; cursors use timestamp + id tie-breaks so tied timestamps never
  duplicate or skip rows.
- Exports (`GET /api/v1/export/:dataset`) are bounded to 1,000 rows by default
  and 10,000 maximum via `?limit=`, with explicit column allowlists and viewer
  row scoping.
- Rule dry-runs scan at most 5,000 events per request and return at most 200
  match rows; preview/sample endpoints similarly bound their scans.
- Dashboard/read endpoints that are not keyset-paginated use explicit finite
  limits (typically 50–2,000 rows); derived analytics scans are capped rather
  than unbounded.
- Retention keeps storage bounded under sustained high-volume endpoint
  activity; combine shorter action/indicator windows with the batch ledger
  window appropriate for your replay policy.
