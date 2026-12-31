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
