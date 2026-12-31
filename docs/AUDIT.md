# Audit chain and checkpoint verification

Aperture's server-side audit log is **tamper-evident**, not immutable storage.
Every mutation of governance, authentication, policy, retention, and case state
appends a row through `appendAudit`, which links it to the previous row with a
SHA-256 hash (`prev_hash` → `entry_hash`). Postgres serializes appends through
an advisory lock so concurrent requests and replicas cannot fork the chain.

## Checkpoints

When `APERTURE_AUDIT_SIGNING_SEED` (or the policy-signing seed fallback) is
configured, the server periodically signs the chain head with ML-DSA-65. A
checkpoint records:

- the stable database `chainId` (`audit_chain_meta`);
- monotonic `checkpointSeq` and deterministic `checkpointId`;
- signed `headHash`, `headSeq`, and chained `rowCount`;
- links to the previous checkpoint (`previousCheckpointId`,
  `previousHeadHash`, `previousRowCount`);
- the signing-key fingerprint.

The head and count are captured under the same Postgres advisory lock as
`appendAudit`, so a checkpoint cannot race a concurrent append into an
inconsistent snapshot. Legacy v1 checkpoints remain verifiable; the first v2
checkpoint links to the latest v1 checkpoint when one exists.

## Export and offline verification

`GET /api/v1/audit/export` (analyst+) returns the hash-linked entries, latest
checkpoint, full checkpoint history, and `chainId`. Verify an export offline
without trusting the server or its database:

```bash
aperture-server audit verify-export audit-export.json \
  --server-public-key audit-public-key.bin \
  --expected-chain-id <chain-id>
```

The public-key file may be a raw 1952-byte ML-DSA-65 key or its base64 text.
Verification checks chain continuity from genesis, every checkpoint signature
and key fingerprint, checkpoint sequence/previous-link continuity, and that the
latest checkpoint matches the recomputed head and row count. It fails on
edited/deleted/reordered rows, checkpoint gaps or rollbacks, a missing
checkpoint for a non-empty chain, or a chain-id mismatch. Verification output
contains hashes, counts, and status only.

## Honest limits

- Checkpoints and `audit_log` live in the same Postgres database by default. A
  database owner who deletes or rewrites both the rows and checkpoints, or
  restores an older backup, can make the local database self-consistent.
- Checksum/hash links detect edits and truncation against an independently
  held head; they are not database write-once enforcement.
- A server process that holds the audit signing seed can sign future entries
  from the current head. Preventing that requires a separate signing boundary.
- External checkpoint anchoring and an append-only collector add an
  independent copy and head to detect database rollback/tampering; see the
  deployment configuration in later sections as those services are enabled.

## Standalone append-only collector (directory backend)

The `aperture-collector` process is a separate service (own container image
target, no Postgres/dashboard dependency) that receives signed audit batches
and checkpoints from Aperture Server, verifies ML-DSA-65 signatures and chain
continuity, writes them once, and returns ML-DSA-65-signed receipts.

### Trust boundary

- Collector pins the server's audit public key (`APERTURE_COLLECTOR_SERVER_PUBLIC_KEY`).
  Batches/checkpoints with a bad signature, wrong key fingerprint, sequence
  gap, fork, rollback, overwrite, or checkpoint whose entries were not
  collected are rejected (`422`/`409`).
- Server and collector have separate signing keys. Use
  `aperture-collector keygen [--seed-file PATH] [--public-key-file PATH]`
  to generate an ML-DSA-65 receipt key (seed stays in the collector; public
  key is pinned by the server/auditors).
- Write and read bearer tokens are distinct, required, file-backed in
  Compose, and compared in constant time. `GET` requires the read token;
  `POST` requires the write token.
- Only `GET` and `POST` are accepted under `/v1/*`; `PUT`, `PATCH`, `DELETE`,
  and unknown `DELETE`-style methods return `405`. No delete, retention, or
  overwrite API exists.
- Directory store: root/chain directories are mode `0700`, files mode `0600`,
  written via temp file + `fsync` + exclusive hardlink + directory `fsync`.
  Existing final paths are never modified; symlinks/non-regular paths are
  refused. A directory on the same host/account is **not** an independent
  trust boundary; mount it on separate/WORM-controlled storage for a real
  boundary. The collector process is a single-writer per directory; run one
  replica per store (HA/object-storage backend is a separate deployment mode).

### Wire API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | none | liveness |
| `GET` | `/v1/info` | read | collector id, key fingerprints, storage backend, formats |
| `POST` | `/v1/chains/:chainId/entries` | write | verify + append signed `aperture-audit-batch-v1` |
| `POST` | `/v1/chains/:chainId/checkpoints` | write | verify + append signed v2 checkpoint |
| `GET` | `/v1/chains/:chainId/head` | read | latest stored head + receipts + latest checkpoint |
| `GET` | `/v1/chains/:chainId/entries?afterSeq=&limit=` | read | bounded entry pagination |
| `GET` | `/v1/chains/:chainId/checkpoints?afterSeq=&limit=` | read | bounded checkpoint pagination |
| `GET` | `/v1/chains/:chainId/export` | read | bounded chain/checkpoint/receipt export |

Configuration (non-secret unless noted):

- `APERTURE_COLLECTOR_LISTEN` (default `127.0.0.1:8789`)
- `APERTURE_COLLECTOR_CHAIN_ID` optional pinned namespace
- `APERTURE_COLLECTOR_STORE=dir` (default), `APERTURE_COLLECTOR_DIR`
- `APERTURE_COLLECTOR_SERVER_PUBLIC_KEY_FILE`, `APERTURE_COLLECTOR_SIGNING_SEED_FILE`,
  `APERTURE_COLLECTOR_WRITE_TOKEN_FILE`, `APERTURE_COLLECTOR_READ_TOKEN_FILE`
- `APERTURE_COLLECTOR_MAX_BATCH_ROWS` (default 1000, max 2000),
  `APERTURE_COLLECTOR_MAX_BODY_BYTES` (default 8 MiB),
  `APERTURE_COLLECTOR_READ_LIMIT` (default 1000, max 5000),
  `APERTURE_COLLECTOR_EXPORT_MAX_ROWS` (default 50,000, max 200,000)
- Non-loopback listeners require `APERTURE_COLLECTOR_TLS_TERMINATED=1`
  behind a TLS proxy or an explicit `APERTURE_COLLECTOR_ALLOW_PLAINTEXT=1`
  for controlled development.

Readiness and offline verification:

```bash
# with the collector secret env/pointers configured
aperture-collector doctor
aperture-collector verify --dir /var/lib/aperture-collector \
  --server-public-key server-audit-public.bin \
  --collector-public-key collector-public.bin
```

`verify` checks entry hashes/sequence continuity, checkpoint signatures and
links, checkpoint prefix consistency against stored entries, and signed
receipts for every stored batch/checkpoint when public keys are supplied.
Output is content-free (counts/hashes/status only); nonzero exit on failure.

### Compose profile

`docker-compose.yml` includes an optional `collector` service under the
`audit-collector` profile with its own `aperture-collector-data` volume and
mounted secret files (`collector_server_public_key`, `collector_signing_seed`,
`collector_write_token`, `collector_read_token`). Generate the secrets first
and start with `docker compose --profile audit-collector up -d collector`.
The profile defaults to internal-network plaintext for local/dev; terminate
TLS at a trusted proxy for non-local use.

## Server anchor worker and collector delivery state

The server runs an audit-anchor worker (replacing the old hourly checkpoint-only
timer) when an audit signing seed is configured. It:

1. creates a v2 checkpoint if the chain head advanced (atomic snapshot under the
   audit append advisory lock);
2. streams chained `audit_log` rows in bounded signed
   `aperture-audit-batch-v1` batches (`seq > cursor.last_collected_seq`);
3. publishes pending v2 checkpoints once their entry prefix is collected;
4. verifies the collector's ML-DSA-65 receipt with the pinned
   `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY` before recording an immutable receipt
   in `audit_anchor_deliveries` and advancing `audit_anchor_cursors`.

Ordering and failure behavior:

- Cursors advance only after a verified receipt is stored; replay after a crash
  is idempotent because the collector accepts exact retries and returns the
  existing signed receipt.
- Checkpoints wait until entries up to their `head_seq` are collected; the
  collector verifies the checkpoint against the collected entry prefix.
- Collector unavailability never blocks audit writes or server startup.
  Delivery failures persist a content-free `last_error`, increment
  `consecutive_failures`, and set an exponential backoff+jitter
  `next_attempt_at`; startup and scheduled ticks catch up automatically.
- `405`/`409`/`422` collector conflicts are surfaced as hard delivery errors
  requiring operator attention; the worker never rewinds the collector.
- Replicas coordinate through Postgres advisory lock `7241902`; only one worker
  cycle runs at a time.

### Server configuration

Non-secret settings:

- `APERTURE_AUDIT_ANCHOR_SINKS=collector` (empty/unset disables external
  anchoring; local hourly checkpoints still run when a signing seed exists)
- `APERTURE_AUDIT_CHECKPOINT_INTERVAL_SECONDS` (default 3600)
- `APERTURE_AUDIT_COLLECTOR_SYNC_SECONDS` (default 60)
- `APERTURE_AUDIT_COLLECTOR_BATCH_ROWS` (default 500, max 2000)
- `APERTURE_AUDIT_COLLECTOR_TIMEOUT_SECONDS` (default 10, max 120)
- `APERTURE_AUDIT_COLLECTOR_URL` (HTTPS required for non-loopback; HTTP is
  allowed for loopback or with explicit `APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT=1`
  for controlled development/internal Compose networking)
- `APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT=1` (dev/internal only)

Mounted secret files (`_FILE`; values never printed/logged):

- `APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN_FILE` (collector write token)
- `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY_FILE` (collector receipt public key,
  base64 ML-DSA-65)

The server client rejects URL credentials/queries, redirects, oversized
responses, malformed JSON, and bad/mismatched receipts.

### APIs and CLI

- `GET /api/v1/audit/anchors` (analyst+) — configured/recorded sink cursor
  status, failure/backoff state, latest delivery summaries, and bounded recent
  receipts (no tokens/secrets).
- `POST /api/v1/audit/anchors/run` (human admin) — create a checkpoint and run
  delivery immediately (force retry); `503` when no sinks/signing seed are
  configured.
- `GET /api/v1/audit/verify` now also returns `headHash`, `headSeq`,
  `rowCount`, `latestCheckpoint`, and an `anchored.sinks` summary.
- `GET /api/v1/audit/export` keeps `aperture-audit-chain-v1` and adds bounded
  `anchors` delivery/receipt records for offline verification.

CLI (DB URL and audit seed from mounted env/files):

```bash
aperture-server audit checkpoint [--json]
aperture-server audit anchors [--json]
aperture-server audit anchor run [--json]
```

### Compose wiring

The server routes through the optional `audit-collector` profile when
`APERTURE_AUDIT_ANCHOR_SINKS=collector` is set:

- shared mounted secrets: `collector_write_token` (server + collector) and
  `collector_public_key` (server); collector also mounts
  `collector_server_public_key`, `collector_signing_seed`, and
  `collector_read_token`.
- `APERTURE_AUDIT_COLLECTOR_URL=http://collector:8789` defaults to explicit
  internal-network plaintext (`APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT=1`);
  use an HTTPS endpoint or TLS-terminating proxy for production.
- Generate the collector keypair with
  `aperture-collector keygen --seed-file .secrets/collector_signing_seed --public-key-file .secrets/collector_public_key`
  and populate `collector_write_token` with a 32+ character random value (same
  value mounted to server and collector), plus `collector_read_token` for
  auditors. Keep the server audit signing seed separate from the collector
  receipt seed.
