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
  --collector-public-key collector-public-key.bin \
  --expected-chain-id <chain-id> \
  --collector-export collector-export.json
```

The public-key file may be a raw 1952-byte ML-DSA-65 key or its base64 text.
Verification checks chain continuity from genesis, every checkpoint signature
and key fingerprint, checkpoint sequence/previous-link continuity, and that the
latest checkpoint matches the recomputed head and row count. It fails on
edited/deleted/reordered rows, checkpoint gaps or rollbacks, a missing
checkpoint for a non-empty chain, or a chain-id mismatch. Verification output
contains hashes, counts, and status only.

With `--collector-export FILE` (the read-only collector
`GET /v1/chains/:chainId/export` response), the verifier independently checks
the collector export's chain, checkpoint history, and signed receipts, then
cross-checks chain id, head/row-count, and checkpoint history against the
server export. An older/self-consistent server prefix is reported as
`ROLLBACK_OR_TRUNCATION`; a diverged head/prefix or checkpoint is reported as
`FORK`. A server ahead of the last collected head is accepted only when the
shared prefix matches (with a warning). Single-export mode is unchanged.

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

## Standalone append-only collector (directory and S3 Object Lock backends)

The `aperture-collector` process is a separate service (own container image
target, no Postgres/dashboard dependency) that receives signed audit batches
and checkpoints from Aperture Server, verifies ML-DSA-65 signatures and chain
continuity, writes them once, and returns ML-DSA-65-signed receipts.

### Trust boundary

- Collector pins the server's audit public key set
  (`APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS` / legacy
  `APERTURE_COLLECTOR_SERVER_PUBLIC_KEY`); each batch/checkpoint selects its
  signer by fingerprint, and key rotation checkpoints must link the previous
  signed head without returning to a retired key. Batches/checkpoints with a
  bad signature, wrong/unpinned key fingerprint, sequence gap, fork, rollback,
  downgrade, overwrite, or checkpoint whose entries were not collected are
  rejected (`422`/`409`).
- Optional sensor chains are namespaced
  `sensor-<sensor-key-fingerprint16>-<machine-hash12>`. Their signer must be a
  pinned `APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS` (`_FILE`) key matching the
  fingerprint in the chain id, and POST mutations require that sensor's write
  token. Per-sensor tokens are configured as `fingerprint16=token` entries in
  `APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS` (`_FILE`); a token for sensor A
  cannot mutate sensor B's chain. The legacy single
  `APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN` (`_FILE`) is supported only when no
  per-sensor token map is configured. Sensor tokens/keys cannot mutate server
  chains and vice versa. See `docs/RECORDS.md` for the sensor ledger and
  direct-shipping CLI.
- Server and collector have separate signing keys. Use
  `aperture-collector keygen [--seed-file PATH] [--public-key-file PATH]`
  to generate an ML-DSA-65 receipt key (seed stays in the collector; public
  key is pinned by the server/auditors).
- Write and read bearer tokens are distinct, required, file-backed in
  Compose, and compared in constant time. `GET` requires the read token;
  `POST` requires the write token (or the separate sensor write token for
  `sensor-*` chains when configured).
- Only `GET` and `POST` are accepted under `/v1/*`; `PUT`, `PATCH`, `DELETE`,
  and unknown `DELETE`-style methods return `405`. No delete, retention, or
  overwrite API exists.
- Directory store: root/chain directories are mode `0700`, files mode `0600`,
  written via temp file + `fsync` + exclusive hardlink + directory `fsync`.
  Existing final paths are never modified; symlinks/non-regular paths are
  refused. A directory on the same host/account is **not** an independent
  trust boundary; mount it on separate/WORM-controlled storage for a real
  boundary. The collector process is a single-writer per directory; run one
  replica per store (use the S3 backend for HA/object storage).
- S3 Object Lock store: uses the same key layout under the configured bucket/
  prefix, conditional PutObject (`IfNoneMatch: "*"`), bucket Versioning +
  Object Lock (`GOVERNANCE` or `COMPLIANCE`), and per-object retention from
  `APERTURE_COLLECTOR_S3_RETENTION_DAYS`. Existing objects are verified but
  never overwritten; no DeleteObject command is imported or called. IAM
  credentials should allow only `s3:PutObject` (with Object Lock headers),
  `s3:GetObject`, and `s3:ListBucket` on the configured bucket/prefix.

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
- `APERTURE_COLLECTOR_STORE=dir|s3` (default `dir`), `APERTURE_COLLECTOR_DIR`
- S3 store: `APERTURE_COLLECTOR_S3_BUCKET`, `APERTURE_COLLECTOR_S3_PREFIX`
  (default `aperture-collector`), `APERTURE_COLLECTOR_S3_REGION`,
  `APERTURE_COLLECTOR_S3_ENDPOINT` (S3-compatible/MinIO), `_OBJECT_LOCK_MODE`
  (`governance` default / `compliance`), `_RETENTION_DAYS` (default 3650)
- `APERTURE_COLLECTOR_SERVER_PUBLIC_KEY_FILE` / `APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS_FILE`
  (rotation key set), `APERTURE_COLLECTOR_SIGNING_SEED_FILE`,
  `APERTURE_COLLECTOR_WRITE_TOKEN_FILE`, `APERTURE_COLLECTOR_READ_TOKEN_FILE`
- Optional sensor direct-chain config: `APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS` /
  `_FILE` (comma/newline-separated base64 sensor ML-DSA-65 public keys),
  `APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS` / `_FILE` (per-sensor
  `fingerprint16=token` entries), and legacy
  `APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN` / `_FILE` fallback
- Optional network preflight: `aperture-collector doctor --check-s3` (only
  explicit; default doctor stays offline) performs read-only HeadBucket,
  Versioning=Enabled, Object Lock enabled/default mode/retention compatibility,
  Public Access Block, and default-encryption checks. Missing IAM read
  permissions are reported as warnings distinct from failed invariants; it
  never deletes objects, changes retention, or mutates bucket settings.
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
  --sensor-public-key sensor-chain-public.bin \
  --collector-public-key collector-public.bin
```

`verify` checks entry hashes/sequence continuity, checkpoint signatures and
links, checkpoint prefix consistency against stored entries, and signed
receipts for every stored batch/checkpoint when public keys are supplied.
Repeat `--sensor-public-key` to verify pinned sensor chains; server chains use
`--server-public-key`.
Use `--s3` instead of `--dir` to verify the configured S3 Object Lock store
(uses the same `APERTURE_COLLECTOR_S3_*` env/credentials). Output is
content-free (counts/hashes/status only); nonzero exit on failure.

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
- `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY_FILE` (collector receipt public key or
  key set; `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS[_FILE]` also accepted for
  rotation windows; multiple keys are pinned and selected by fingerprint)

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
  `collector_server_public_key`, `collector_signing_seed`, `collector_read_token`,
  and optional sensor-chain secrets `collector_sensor_public_keys`,
  `collector_sensor_write_tokens` (per-sensor map), and
  `collector_sensor_write_token` (legacy fallback).
- `APERTURE_AUDIT_COLLECTOR_URL=http://collector:8789` defaults to explicit
  internal-network plaintext (`APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT=1`);
  use an HTTPS endpoint or TLS-terminating proxy for production.
- Generate the collector keypair with
  `aperture-collector keygen --seed-file .secrets/collector_signing_seed --public-key-file .secrets/collector_public_key`
  and populate `collector_write_token` with a 32+ character random value (same
  value mounted to server and collector), plus `collector_read_token` for
  auditors. Keep the server audit signing seed separate from the collector
  receipt seed.


## Additional external checkpoint sinks (S3 Object Lock and directory)

In addition to the standalone collector, `APERTURE_AUDIT_ANCHOR_SINKS` can
include `s3` and/or `directory` so checkpoints are independently published as
signed JSON artifacts without requiring the collector service:

- **s3**: `APERTURE_AUDIT_ANCHOR_S3_BUCKET`, `_PREFIX` (default
  `aperture-audit-anchors`), `_REGION`, `_ENDPOINT`,
  `_OBJECT_LOCK_MODE` (`governance` default / `compliance`), `_RETENTION_DAYS`
  (default 3650). Keys are deterministic
  `<prefix>/<chainId>/checkpoints/<seq>-<checkpointId>.json`; writes use
  `PutObject` with `IfNoneMatch: "*"`, Object Lock mode + `RetainUntilDate`,
  and AES256 server-side encryption. Existing objects are verified by content
  and never overwritten/deleted. AWS credentials use the standard chain
  (mounted `aws_credentials` / env / IRSA); no secrets are stored in Aperture.
- **directory**: `APERTURE_AUDIT_ANCHOR_DIR`; same deterministic layout,
  `0700` dirs / `0600` files, temp file + `fsync` + exclusive hardlink +
  directory `fsync`, symlink refusal, and existing-content verification. Use
  it only on a separately mounted, WORM-controlled volume for a real trust
  boundary.
- Delivery rows in `audit_anchor_deliveries` record deterministic anchor
  receipts (`format: aperture-audit-anchor-receipt-v1`, checkpoint fields,
  storage URI/version/etag, and `artifactSha256` over canonical checkpoint
  JSON). `GET /api/v1/audit/anchors` reports all configured/recorded sinks.
- Offline `audit verify-export --collector-public-key FILE` verifies both
  signed collector receipts and WORM-anchor artifact digests, checks entry/
  checkpoint prefix consistency, and flags `ROLLBACK_OR_TRUNCATION` / `FORK`
  mismatches and unanchored exports. Add `--collector-export FILE` to verify
  the independently fetched collector export and compare its chain/head/
  checkpoint history against the server export; this detects a restored or
  truncated server DB even when its local delivery rows are self-consistent.
  Fetch the collector export read-only without putting bearer tokens in argv:

  ```bash
  APERTURE_COLLECTOR_READ_TOKEN_FILE=/path/to/collector-read.token \
    node scripts/fetch-collector-export.mjs \
    https://collector.example <chain-id> collector-export.json
  aperture-server audit verify-export audit-export.json \
    --server-public-key audit-public-key.bin \
    --collector-public-key collector-public-key.bin \
    --collector-export collector-export.json
  ```

  The helper writes mode `0600`, refuses non-loopback plaintext unless
  `APERTURE_COLLECTOR_ALLOW_PLAINTEXT=1`, and never prints token values.

## Operations runbook

### Least-privilege Postgres role

For deployments that want database permissions to enforce append-only audit
tables even if the application process/credentials are compromised, run
migrations with an admin role and switch the server to the optional
least-privilege role from `scripts/postgres-least-privilege.sql`:

```bash
# 1. Run migrations with the admin role (normal openDb boot or deploy job).
# 2. Create/refresh the app role grants (set the password via your vault).
psql "$APERTURE_DB_ADMIN_URL" -v ON_ERROR_STOP=1 \
  -f scripts/postgres-least-privilege.sql
# 3. Point the server at the restricted role and skip boot-time DDL.
APERTURE_DB_URL="$APERTURE_APP_DB_URL" APERTURE_DB_SKIP_MIGRATIONS=1 \
  aperture-server serve
```

The role can read/write normal application tables and append/read audit rows,
but has no `UPDATE`/`DELETE`/`TRUNCATE` on `audit_log`, `audit_checkpoints`,
`audit_chain_meta`, or `audit_anchor_deliveries`. Re-run the script after
deployments that add tables; migrations/admin DDL remains on the admin role.
The retention job only prunes normal tables and appends `retention.run` audit
rows, so it works under the restricted role. This is defense in depth, not
WORM: a database superuser/table owner or OS-level database access can still
alter data or bypass grants — pair it with an external collector, WORM anchor
storage, and backups for independent detection.

### Backup, restore, and divergence

1. Keep the primary Postgres backup and the external collector/WORM copy in
   separate failure/trust domains; back up the audit signing key and collector
   receipt key separately from the database.
2. Restoring an old primary DB backup is allowed, but never delete or rewind
   the collector or Object Lock bucket to match it. On the next sync the
   collector rejects conflicting ranges/checkpoint sequences (`409`), and the
   worker records a content-free hard error in `audit_anchor_cursors` and
   `/api/v1/audit/anchors`.
3. On a rollback/fork conflict: preserve the collector/WORM evidence, compare
   `/api/v1/audit/export` and collector export/head, restore the primary from
   the latest consistent backup if available, or start a new database/chain
   namespace (new `chainId`) and retain the old collector namespace for
   investigation. Never delete collector objects or lower Object Lock
   retention to hide divergence.
4. Collector/S3 unavailability never blocks audit writes; delivery retries
   with exponential backoff and startup catch-up. Operator-triggered catch-up:
   `POST /api/v1/audit/anchors/run` or `aperture-server audit anchor run`.

### Object Lock / IAM and retention

- Bucket setup checklist: create the bucket with Versioning and Object Lock
  enabled (Object Lock cannot be enabled retroactively), configure a default
  retention rule compatible with `APERTURE_COLLECTOR_S3_OBJECT_LOCK_MODE` and
  `APERTURE_COLLECTOR_S3_RETENTION_DAYS`, enable all four Public Access Block
  flags, configure default SSE-S3/SSE-KMS encryption, and scope the collector
  identity to the append/read-only sample policy in
  [`docs/collector-s3-iam-policy.json`](collector-s3-iam-policy.json) (replace
  bucket/prefix placeholders; no delete, lifecycle-expiry, or bucket-policy
  mutation permissions). Run `aperture-collector doctor --check-s3` after
  deployment and review warnings for missing IAM read permissions.
- Enable S3 Versioning + Object Lock when creating the bucket; Object Lock
  cannot be enabled retroactively without recreating/reconfiguring the bucket.
- `COMPLIANCE` mode cannot be shortened or bypassed by any principal until
  retain-until date (including account root); choose retention days carefully.
  `GOVERNANCE` mode can be bypassed only by principals with
  `s3:BypassGovernanceRetention` — do not grant that to the server/collector
  credentials. After retention expires, immutability depends on IAM/bucket
  policy denying `s3:DeleteObject` / `s3:DeleteObjectVersion` on the prefix.
- Grant write credentials only `s3:PutObject` (Object Lock headers),
  `s3:GetObject`, and `s3:ListBucket` scoped to the configured bucket/prefix;
  audit/read credentials get only the read actions. Do not grant delete,
  lifecycle-expiry, replication-overwrite, or bucket-policy mutation rights to
  the collector/server identities.
- S3 is not a substitute for an independent account/region/credential
  boundary: an account administrator with delete/bypass rights can still
  tamper. Use separate credentials, least privilege, and version/retention
  monitoring for stronger separation.
- Server `doctor` warns when an audit directory anchor sink is on the same
  host/account (not an independent trust boundary), when a collector sink URL
  uses plaintext HTTP, and when anchor cursors lag behind the latest audit
  sequence or are in failure/backoff state (DB-backed status when available).

### Key management and rotation

- Keep the server audit signing seed (`APERTURE_AUDIT_SIGNING_SEED`) separate
  from the collector receipt signing seed (`APERTURE_COLLECTOR_SIGNING_SEED`)
  and from the collector write/read bearer tokens. Compose mounts each via
  `_FILE`; container environment entries contain only `_FILE` pointers.
- Collectors pin the server audit public key set; servers and sensors pin the
  collector receipt public key set; sensors pin each other's sensor-chain keys.
  Verification selects the signing key by the fingerprint carried in the
  envelope/checkpoint/receipt (`keyFingerprint` / `serverKeyFingerprint` /
  `collectorKeyFingerprint`) and rejects unpinned or wrong keys. Keep the old
  public key pinned until the retention horizon has passed for all historical
  checkpoints/receipts.
- Never place raw seeds, tokens, passwords, or private keys in `.env`, Compose
  environment values, logs, or git. Run `aperture-server doctor` and
  `aperture-collector doctor` after configuration changes.

#### Server audit signing key rotation (dual-key window)

1. Generate a fresh ML-DSA-65 audit seed and derive its raw/base64 public key
   using your vault/KMS tooling. Keep the old public key and add the new public
   key to every collector's pinned set:
   - `APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS` (comma/newline-separated base64
     server public keys, or its `_FILE` pointer) alongside/instead of the
     legacy single `APERTURE_COLLECTOR_SERVER_PUBLIC_KEY`; both forms may be
     combined. Unpinned server keys are rejected fail-closed.
   - Offline verifiers accept a key-set file containing one or more raw
     1952-byte keys or base64 key lines, and repeatable
     `--server-public-key FILE` flags (`aperture-server audit verify-export`
     and `aperture-collector verify --server-public-key ...`).
2. Roll the server's `APERTURE_AUDIT_SIGNING_SEED` to the new seed (optionally
   setting `APERTURE_AUDIT_SIGNING_SEED_PREVIOUS` to the old seed during the
   window so `doctor`/`rotate-key` can validate it). Run:
   ```bash
   aperture-server audit rotate-key [--json]
   ```
   This signs exactly one rotation checkpoint with the new key linked to the
   latest old-key checkpoint's id/head/rowCount (the same head is allowed for
   the key-transition checkpoint). After the seed swap, the next scheduled
   checkpoint also auto-records a rotation checkpoint if the signer fingerprint
   changed. The command validates `APERTURE_AUDIT_SIGNING_SEED_PREVIOUS`
   against the latest checkpoint when supplied.
3. Continuity rules are enforced everywhere (server, collector service, offline
   verifier): checkpoint sequence/link checks must pass, key changes must be
   linked to the previous signed head, and returning to a previously retired
   key is rejected as a rollback/downgrade. Offline verification with only the
   old or only the new public key fails for the mixed-key history.
4. Keep both public keys pinned through the anchor/checkpoint retention horizon;
   then remove the retired old public key and `*_PREVIOUS` seed. Historical
   checkpoints remain verifiable while the old key is pinned; never rewrite old
   checkpoints or anchor receipts.

#### Collector receipt key rotation

1. Generate a new collector receipt keypair without overwriting the old one:
   ```bash
   aperture-collector keygen \
     --seed-file .secrets/collector_signing_seed.new \
     --public-key-file .secrets/collector_public_key.new
   ```
   The command prints the new `collector_<fingerprint16>` id and public-key
   fingerprint.
2. Pin both old and new collector public keys before rolling the seed:
   - Server anchor client: `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS` (or a
     combined/newline-separated `APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY[_FILE]`).
   - Sensor direct shipping: append the new base64/raw public key to the
     pinned `collector.pub` key-set file (`APERTURE_COLLECTOR_PUBLIC_KEY_FILE`).
   - Offline `aperture-collector verify`: repeat `--collector-public-key FILE`
     or provide one or more keys per file.
3. Switch `APERTURE_COLLECTOR_SIGNING_SEED` to the new seed and restart the
   collector. New receipts are signed with the new key and carry its
   fingerprint; historical receipts keep the old key's fingerprint and verify
   while the old public key remains pinned. No receipt/checkpoint rewrite is
   required; receipts are matched by fingerprint, and returning to a retired
   server/sensor key in checkpoints is rejected.
4. Keep the old collector public key pinned until all receipts signed by it are
   past the retention horizon, then remove it from pin sets.

#### Sensor chain key rotation

See `docs/RECORDS.md` for `aperture-sensor chain rotate-key` (archives the old
`chain-archive/<old-chain-id>/` namespace with its seed/public key, creates a
new `sensor-<newfp>-<machinehash>` chain, links the old signed head through a
`chain.rotate` continuity entry, and keeps shipping/verifying both namespaces
until old pending entries drain). Pin both sensor public keys on the collector
(`APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS`), and if per-sensor write tokens are
used, add `APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS` for the new fingerprint too.

### Honest limits

- Aperture provides tamper-evident hash chaining + ML-DSA-65 checkpoints plus
  external append-only copies. It does **not** make Postgres itself WORM, and a
  server process holding the audit signing seed can sign future entries from
  the current head.
- A same-host collector directory or same-account S3 bucket without retention/
  least-privilege controls is not a separate trust boundary. True append-only
  guarantees depend on the chosen storage's Object Lock/versioning/IAM or
  independent WORM media and key/credential separation.
- Offline verification proves consistency with pinned public keys and the
  exported/anchored history; it cannot prove no future signed entries were
  created by a compromised server key.
