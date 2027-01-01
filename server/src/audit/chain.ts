/**
 * Audit chain: hash-linked append-only audit log + ML-DSA-65
 * checkpoints (plan E6).
 *
 * Every audit row carries prevHash (the preceding row's entryHash) and
 * entryHash = SHA-256 over its canonical JSON. Deleting or editing any
 * row breaks the chain from that point. Periodic checkpoints sign the
 * chain head with the operational ML-DSA-65 key (same key family as
 * policy bundles; seed vault/env only), so an export can be verified
 * offline without trusting the server that produced it.
 *
 * Hashing is SHA-256 (integrity chaining, not asymmetric crypto — the
 * PQC-only rule governs signatures/key exchange, which are ML-DSA).
 *
 * Concurrency: appends serialize through a per-process mutex AND a
 * Postgres advisory lock, so replicas never fork the chain.
 */
import { randomUUID } from 'node:crypto';
import { sql, desc, eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { auditLog } from '../db/schema2.js';
import { auditCheckpoints } from '../db/schema9.js';
import { auditChainMeta } from '../db/schema18.js';
import { sign, signPublicKey } from '../crypto/sign.js';
import {
  GENESIS, entryHash, verifyEntries, auditKeyFingerprint,
  checkpointIdFor, checkpointV2Message, verifyCheckpoint,
} from './core.js';
import type {
  AuditEntry, ChainVerifyResult, CheckpointV2Fields,
} from './core.js';

export {
  GENESIS, entryHash, verifyEntries, auditKeyFingerprint, checkpointIdFor,
  checkpointV2Message, verifyCheckpoint, verifyCheckpointV2, verifyCheckpointLinks,
} from './core.js';
export type {
  AuditEntry, AuditChainRow, ChainVerifyResult, CheckpointV2Fields, AuditCheckpointV2,
  CheckpointLike, CheckpointLinkResult,
} from './core.js';

/**
 * Append one audit entry to the chain. All audit writes MUST go through
 * this — direct inserts would fork the chain.
 *
 * Serialization: a Postgres advisory lock held on a RESERVED connection
 * (postgres.js sql.reserve) around head-read + insert. Per-process
 * promises cannot order cross-process test files or replicas; the
 * database lock is the single source of ordering.
 */
export async function appendAudit(
  db: Db,
  entry: { id: string; actor: string; action: string; target: string; detail?: Record<string, unknown> | null },
): Promise<void> {
  // $client is the underlying postgres.js Sql (connection pool).
  const client = (db as unknown as { $client: { reserve: () => Promise<Reserved> } }).$client;
  const conn = await client.reserve();
  try {
    await conn`SELECT pg_advisory_lock(7241901)`;
    try {
      const headRows = await conn<{ entry_hash: string }[]>`
        SELECT entry_hash FROM audit_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1`;
      const prevHash = headRows[0]?.entry_hash ?? GENESIS;
      const ts = new Date().toISOString();
      const e: AuditEntry = {
        id: entry.id, ts, actor: entry.actor, action: entry.action,
        target: entry.target, detail: entry.detail ?? null,
      };
      const h = entryHash(prevHash, e);
      try {
        await conn`
          INSERT INTO audit_log (id, ts, actor, action, target, detail, prev_hash, entry_hash)
          VALUES (${e.id}, ${ts}, ${e.actor}, ${e.action}, ${e.target},
                  ${JSON.stringify(e.detail)}::jsonb, ${prevHash}, ${h})`;
      } catch (err) {
        // Duplicate id (double-delivery race): entry exists, chain intact.
        if ((err as { code?: string }).code === '23505') return;
        throw err;
      }
    } finally {
      await conn`SELECT pg_advisory_unlock(7241901)`;
    }
  } finally {
    conn.release();
  }
}

/** Minimal reserved-connection shape from postgres.js. */
interface Reserved {
  (strings: TemplateStringsArray, ...values: unknown[]): Promise<unknown[]> & { values?: unknown };
  <T>(strings: TemplateStringsArray, ...values: unknown[]): Promise<T>;
  release: () => void;
}

/** Recompute the chain; any edit/deletion/reorder is detected. Legacy
 * rows (pre-chain migration, null hashes) are skipped; the first chained
 * row must anchor at GENESIS. */
export async function verifyChain(db: Db, limit = 100_000): Promise<ChainVerifyResult> {
  const rows = await db.select().from(auditLog).orderBy(auditLog.seq).limit(limit);
  return verifyEntries(rows);
}

/** Stable audit chain id persisted in Postgres; creates it if a test/DB lacks the row. */
export async function getAuditChainId(db: Db): Promise<string> {
  const [row] = await db.select({ chainId: auditChainMeta.chainId })
    .from(auditChainMeta).where(eq(auditChainMeta.id, 1)).limit(1);
  if (row?.chainId) return row.chainId;
  const chainId = randomUUID();
  await db.insert(auditChainMeta).values({ id: 1, chainId }).onConflictDoNothing();
  const [again] = await db.select({ chainId: auditChainMeta.chainId })
    .from(auditChainMeta).where(eq(auditChainMeta.id, 1)).limit(1);
  if (!again?.chainId) throw new Error('audit chain metadata missing');
  return again.chainId;
}

interface CheckpointRow {
  id: string;
  head_hash: string;
  row_count: number;
  version: number;
  chain_id: string | null;
  checkpoint_seq: number | null;
  head_seq: number | null;
  previous_checkpoint_id: string | null;
  previous_head_hash: string | null;
  previous_row_count: number | null;
  key_fingerprint: string | null;
  created_at: Date | string;
  signature: string;
}

/**
 * Create and sign a checkpoint (ML-DSA-65). New checkpoints are v2 with a
 * stable chainId, monotonic checkpointSeq and previous-checkpoint links.
 * The head/row-count/previous-checkpoint snapshot is taken under the same
 * Postgres advisory lock as appendAudit so concurrent appends cannot produce
 * an inconsistent signed snapshot. Idempotent per current head.
 */
export async function checkpointChain(
  db: Db,
  signingSeed: Uint8Array,
): Promise<{
  id: string; checkpointId: string; headHash: string; rows: number; rowCount: number;
  version: 2; chainId: string; checkpointSeq: number; headSeq: number;
  previousCheckpointId: string | null; previousHeadHash: string | null; previousRowCount: number | null;
  createdAt: string; keyFingerprint: string; signature: string;
} | null> {
  const chainId = await getAuditChainId(db);
  const client = (db as unknown as { $client: { reserve: () => Promise<Reserved> } }).$client;
  const conn = await client.reserve();
  try {
    await conn`SELECT pg_advisory_lock(7241901)`;
    try {
      const heads = await conn<{ entry_hash: string; seq: number }[]>`
        SELECT entry_hash, seq FROM audit_log
        WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1`;
      const head = heads[0];
      if (!head?.entry_hash) return null;
      const counts = await conn<{ n: number }[]>`
        SELECT count(*)::int AS n FROM audit_log WHERE entry_hash IS NOT NULL`;
      const rowCount = Number(counts[0]?.n ?? 0);
      const headSeq = Number(head.seq);
      const latestRows = await conn<CheckpointRow[]>`
        SELECT id, head_hash, row_count, version, chain_id, checkpoint_seq, head_seq,
               previous_checkpoint_id, previous_head_hash, previous_row_count,
               key_fingerprint, created_at, signature
        FROM audit_checkpoints
        ORDER BY COALESCE(checkpoint_seq, 0) DESC, created_at DESC, id DESC
        LIMIT 1`;
      const latest = latestRows[0];
      const publicKey = signPublicKey(65, signingSeed);
      const keyFingerprint = auditKeyFingerprint(publicKey);
      const history = await conn<{ key_fingerprint: string | null }[]>`
        SELECT DISTINCT key_fingerprint FROM audit_checkpoints
        WHERE key_fingerprint IS NOT NULL`;
      const seenFingerprints = new Set(history.map((r) => r.key_fingerprint).filter((v): v is string => Boolean(v)));
      const keyChanged = Boolean(latest?.key_fingerprint && latest.key_fingerprint !== keyFingerprint);
      if (latest && keyChanged && seenFingerprints.has(keyFingerprint)) {
        throw new Error('audit checkpoint: signing key rollback or downgrade rejected');
      }
      let checkpointSeq = 1;
      let previousCheckpointId: string | null = null;
      let previousHeadHash: string | null = null;
      let previousRowCount: number | null = null;
      if (latest) {
        if (Number(latest.version) === 2 && latest.head_hash === head.entry_hash &&
            Number(latest.row_count) === rowCount && !keyChanged) {
          return null; // same head already checkpointed with the current key
        }
        // Link v2 from the latest v2 checkpoint, or bootstrap from latest v1.
        if (Number(latest.version) === 2 && latest.checkpoint_seq != null) {
          checkpointSeq = Number(latest.checkpoint_seq) + 1;
        }
        previousCheckpointId = latest.id;
        previousHeadHash = latest.head_hash;
        previousRowCount = Number(latest.row_count);
      }
      const createdAt = new Date().toISOString();
      const checkpointId = checkpointIdFor(chainId, checkpointSeq, head.entry_hash, rowCount);
      const fields: CheckpointV2Fields = {
        version: 2, chainId, checkpointSeq, checkpointId,
        headHash: head.entry_hash, headSeq, rowCount,
        previousCheckpointId, previousHeadHash, previousRowCount,
        createdAt, keyFingerprint, algorithm: 'ML-DSA-65',
      };
      const sig = Buffer.from(sign(65, signingSeed, new TextEncoder().encode(checkpointV2Message(fields)))).toString('base64');
      const inserted = await conn<{ id: string }[]>`
        INSERT INTO audit_checkpoints
          (id, head_hash, row_count, signature, created_at, version, chain_id,
           checkpoint_seq, head_seq, previous_checkpoint_id, previous_head_hash,
           previous_row_count, key_fingerprint)
        VALUES
          (${checkpointId}, ${head.entry_hash}, ${rowCount}, ${sig}, ${createdAt}::timestamptz, 2, ${chainId},
           ${checkpointSeq}, ${headSeq}, ${previousCheckpointId}, ${previousHeadHash},
           ${previousRowCount}, ${keyFingerprint})
        ON CONFLICT (id) DO NOTHING
        RETURNING id`;
      if (inserted.length === 0) return null;
      return {
        id: checkpointId, checkpointId, headHash: head.entry_hash, rows: rowCount, rowCount,
        version: 2, chainId, checkpointSeq, headSeq,
        previousCheckpointId, previousHeadHash, previousRowCount,
        createdAt, keyFingerprint, signature: sig,
      };
    } finally {
      await conn`SELECT pg_advisory_unlock(7241901)`;
    }
  } finally {
    conn.release();
  }
}

/**
 * Rotate the audit signing key: create one rotation checkpoint signed by the
 * new seed that links to the latest old-key checkpoint (same head is allowed),
 * and optionally validate the previous seed against the latest checkpoint.
 * Returning to a previously retired key is rejected fail-closed.
 */
export async function rotateChainKey(
  db: Db,
  signingSeed: Uint8Array,
  opts: { previousSigningSeed?: Uint8Array } = {},
): Promise<{
  id: string; checkpointId: string; headHash: string; rows: number; rowCount: number;
  version: 2; chainId: string; checkpointSeq: number; headSeq: number;
  previousCheckpointId: string | null; previousHeadHash: string | null; previousRowCount: number | null;
  createdAt: string; keyFingerprint: string; signature: string;
  rotatedFromKeyFingerprint: string;
}> {
  if (signingSeed.length !== 32) throw new Error('audit rotate-key: signing seed must be 32 bytes');
  if (opts.previousSigningSeed && opts.previousSigningSeed.length !== 32) {
    throw new Error('audit rotate-key: previous signing seed must be 32 bytes');
  }
  const latest = await latestCheckpoint(db);
  if (!latest) {
    throw new Error('audit rotate-key: no existing checkpoint to rotate from; create an initial checkpoint first');
  }
  const newPublicKey = signPublicKey(65, signingSeed);
  const newFingerprint = auditKeyFingerprint(newPublicKey);
  if (latest.keyFingerprint === newFingerprint) {
    throw new Error('audit rotate-key: new signing key matches the latest checkpoint key');
  }
  if (opts.previousSigningSeed) {
    const prevPublicKey = signPublicKey(65, opts.previousSigningSeed);
    const prevFingerprint = auditKeyFingerprint(prevPublicKey);
    if (latest.keyFingerprint && latest.keyFingerprint !== prevFingerprint) {
      throw new Error('audit rotate-key: previous signing seed does not match the latest checkpoint key');
    }
    const createdAt = latest.createdAt instanceof Date ? latest.createdAt.toISOString() : String(latest.createdAt);
    const valid = verifyCheckpoint(prevPublicKey, {
      version: latest.version ?? undefined,
      id: latest.id,
      checkpointId: latest.id,
      chainId: latest.chainId ?? undefined,
      checkpointSeq: latest.checkpointSeq ?? undefined,
      headHash: latest.headHash,
      headSeq: latest.headSeq ?? undefined,
      rowCount: latest.rowCount,
      previousCheckpointId: latest.previousCheckpointId ?? null,
      previousHeadHash: latest.previousHeadHash ?? null,
      previousRowCount: latest.previousRowCount ?? null,
      createdAt,
      keyFingerprint: latest.keyFingerprint ?? undefined,
      algorithm: 'ML-DSA-65',
      signature: latest.signature,
    });
    if (!valid) throw new Error('audit rotate-key: previous signing seed does not verify the latest checkpoint');
  }
  const created = await checkpointChain(db, signingSeed);
  if (!created) {
    throw new Error('audit rotate-key: no rotation checkpoint was created');
  }
  return {
    ...created,
    rotatedFromKeyFingerprint: latest.keyFingerprint ?? 'unknown',
  };
}

/** Latest checkpoint (v2 sequence first, then legacy creation order). */
export async function latestCheckpoint(db: Db) {
  const [row] = await db.select().from(auditCheckpoints)
    .orderBy(desc(sql`COALESCE(${auditCheckpoints.checkpointSeq}, 0)`),
      desc(auditCheckpoints.createdAt), desc(auditCheckpoints.id))
    .limit(1);
  return row ?? null;
}

/** Bounded checkpoint history for offline verification exports. */
export async function listCheckpoints(db: Db, limit = 10_000) {
  return db.select().from(auditCheckpoints)
    .orderBy(sql`COALESCE(${auditCheckpoints.checkpointSeq}, 0) ASC`,
      auditCheckpoints.createdAt, auditCheckpoints.id)
    .limit(limit);
}
