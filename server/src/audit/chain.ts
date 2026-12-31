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
import { createHash, randomUUID } from 'node:crypto';
import { sql, desc, eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { auditLog } from '../db/schema2.js';
import { auditCheckpoints } from '../db/schema9.js';
import { auditChainMeta } from '../db/schema18.js';
import { sign, signPublicKey, verify } from '../crypto/sign.js';

/** Genesis prevHash for the first row in the chain. */
export const GENESIS = '0'.repeat(64);

export interface AuditEntry {
  id: string;
  ts: string; // ISO
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
}

function sha256(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

/** Canonical JSON with recursively sorted object keys (Go-independent:
 * verification tooling lives in TS; the chain is server-side only). */
function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null';
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  const o = v as Record<string, unknown>;
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
}

/** entryHash = SHA-256(prevHash + canonical(entry fields)). */
export function entryHash(prevHash: string, e: AuditEntry): string {
  return sha256(prevHash + canonical({
    id: e.id, ts: e.ts, actor: e.actor, action: e.action, target: e.target, detail: e.detail ?? null,
  }));
}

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

export interface ChainVerifyResult {
  ok: boolean;
  checked: number;
  brokenAt?: string; // first row id where the chain breaks
  reason?: string;
}

/** Recompute the chain; any edit/deletion/reorder is detected. Legacy
 * rows (pre-chain migration, null hashes) are skipped; the first chained
 * row must anchor at GENESIS. */
export async function verifyChain(db: Db, limit = 100_000): Promise<ChainVerifyResult> {
  const rows = await db.select().from(auditLog).orderBy(auditLog.seq).limit(limit);
  return verifyEntries(rows);
}

/** One ordered row shape accepted by the pure chain verifier. */
export interface AuditChainRow {
  id: string;
  ts: Date | string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
  prevHash: string | null;
  entryHash: string | null;
}

/** Verify an already-ordered chain snapshot without mutating shared rows. */
export function verifyEntries(rows: AuditChainRow[]): ChainVerifyResult {
  let prev = GENESIS;
  let started = false;
  let checked = 0;
  for (const r of rows) {
    if (r.entryHash === null || r.prevHash === null) {
      if (started) {
        return { ok: false, checked, brokenAt: r.id, reason: 'unchained row after chain start (insertion or hash stripped)' };
      }
      continue;
    }
    started = true;
    checked++;
    if (r.prevHash !== prev) {
      return { ok: false, checked, brokenAt: r.id, reason: 'prevHash mismatch (deletion or reorder)' };
    }
    const e: AuditEntry = {
      id: r.id, ts: r.ts instanceof Date ? r.ts.toISOString() : r.ts, actor: r.actor, action: r.action,
      target: r.target, detail: r.detail ?? null,
    };
    const h = entryHash(prev, e);
    if (h !== r.entryHash) {
      return { ok: false, checked, brokenAt: r.id, reason: 'entryHash mismatch (row edited)' };
    }
    prev = h;
  }
  return { ok: true, checked };
}

export interface CheckpointV2Fields {
  version: 2;
  chainId: string;
  checkpointSeq: number;
  checkpointId: string;
  headHash: string;
  headSeq: number;
  rowCount: number;
  previousCheckpointId: string | null;
  previousHeadHash: string | null;
  previousRowCount: number | null;
  createdAt: string;
  keyFingerprint: string;
  algorithm: 'ML-DSA-65';
}

export interface AuditCheckpointV2 extends CheckpointV2Fields {
  signature: string;
}

/** First 16 hex chars of SHA-256(ML-DSA-65 public key), matching doctor. */
export function auditKeyFingerprint(publicKey: Uint8Array): string {
  return createHash('sha256').update(publicKey).digest('hex').slice(0, 16);
}

export function checkpointIdFor(chainId: string, seq: number, headHash: string, rowCount: number): string {
  return 'ckpt_' + sha256(`${chainId}|${seq}|${headHash}|${rowCount}`).slice(0, 32);
}

/** Canonical signed message for a v2 checkpoint (excluding signature). */
export function checkpointV2Message(c: CheckpointV2Fields): string {
  return 'aperture-audit-checkpoint-v2|' + canonical({
    version: c.version,
    chainId: c.chainId,
    checkpointSeq: c.checkpointSeq,
    checkpointId: c.checkpointId,
    headHash: c.headHash,
    headSeq: c.headSeq,
    rowCount: c.rowCount,
    previousCheckpointId: c.previousCheckpointId ?? null,
    previousHeadHash: c.previousHeadHash ?? null,
    previousRowCount: c.previousRowCount ?? null,
    createdAt: c.createdAt,
    keyFingerprint: c.keyFingerprint,
    algorithm: c.algorithm,
  });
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
      let checkpointSeq = 1;
      let previousCheckpointId: string | null = null;
      let previousHeadHash: string | null = null;
      let previousRowCount: number | null = null;
      if (latest) {
        if (Number(latest.version) === 2 && latest.head_hash === head.entry_hash &&
            Number(latest.row_count) === rowCount) {
          return null; // same head already checkpointed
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
      const publicKey = signPublicKey(65, signingSeed);
      const keyFingerprint = auditKeyFingerprint(publicKey);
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

export type CheckpointLike = {
  version?: number | null;
  id?: string;
  checkpointId?: string;
  chainId?: string | null;
  checkpointSeq?: number | null;
  headHash: string;
  headSeq?: number | null;
  rowCount: number;
  previousCheckpointId?: string | null;
  previousHeadHash?: string | null;
  previousRowCount?: number | null;
  createdAt?: string | Date | null;
  keyFingerprint?: string | null;
  algorithm?: string | null;
  signature: string;
};

/** Verify a v2 checkpoint's signature, key fingerprint, id derivation and shape. */
export function verifyCheckpointV2(publicKey: Uint8Array, ckpt: CheckpointLike): boolean {
  try {
    if (Number(ckpt.version) !== 2) return false;
    const id = ckpt.checkpointId ?? ckpt.id;
    if (!id || !ckpt.chainId || typeof ckpt.checkpointSeq !== 'number' ||
        typeof ckpt.headSeq !== 'number' || typeof ckpt.rowCount !== 'number' ||
        !ckpt.keyFingerprint || !ckpt.createdAt || !ckpt.headHash || !ckpt.signature) return false;
    if (ckpt.algorithm !== undefined && ckpt.algorithm !== null && ckpt.algorithm !== 'ML-DSA-65') return false;
    const createdAt = ckpt.createdAt instanceof Date ? ckpt.createdAt.toISOString() : String(ckpt.createdAt);
    const fingerprint = auditKeyFingerprint(publicKey);
    if (ckpt.keyFingerprint !== fingerprint) return false;
    if (id !== checkpointIdFor(ckpt.chainId, ckpt.checkpointSeq, ckpt.headHash, ckpt.rowCount)) return false;
    const fields: CheckpointV2Fields = {
      version: 2, chainId: ckpt.chainId, checkpointSeq: ckpt.checkpointSeq,
      checkpointId: id, headHash: ckpt.headHash, headSeq: ckpt.headSeq,
      rowCount: ckpt.rowCount,
      previousCheckpointId: ckpt.previousCheckpointId ?? null,
      previousHeadHash: ckpt.previousHeadHash ?? null,
      previousRowCount: ckpt.previousRowCount ?? null,
      createdAt, keyFingerprint: ckpt.keyFingerprint, algorithm: 'ML-DSA-65',
    };
    return verify(65, publicKey, new TextEncoder().encode(checkpointV2Message(fields)),
      Uint8Array.from(Buffer.from(ckpt.signature, 'base64')));
  } catch {
    return false;
  }
}

/** Verify a checkpoint (v1 legacy or v2) against the ML-DSA-65 public key. */
export function verifyCheckpoint(publicKey: Uint8Array, ckpt: CheckpointLike): boolean {
  if (Number(ckpt.version) === 2 || ckpt.checkpointSeq != null) {
    return verifyCheckpointV2(publicKey, ckpt);
  }
  const message = `aperture-audit-checkpoint-v1|${ckpt.headHash}|${ckpt.rowCount}`;
  try {
    return verify(65, publicKey, new TextEncoder().encode(message),
      Uint8Array.from(Buffer.from(ckpt.signature, 'base64')));
  } catch {
    return false;
  }
}

export interface CheckpointLinkResult {
  ok: boolean;
  checked: number;
  brokenAt?: string;
  reason?: string;
}

/** Verify signatures and monotonic v2 checkpoint continuity (including v1 bootstrap link). */
export function verifyCheckpointLinks(publicKey: Uint8Array, checkpoints: CheckpointLike[]): CheckpointLinkResult {
  let checked = 0;
  const seen = new Set<string>();
  for (const c of checkpoints) {
    const id = c.checkpointId ?? c.id ?? 'unknown';
    if (seen.has(id)) {
      return { ok: false, checked, brokenAt: id, reason: 'duplicate checkpoint id' };
    }
    seen.add(id);
    if (!verifyCheckpoint(publicKey, c)) {
      return { ok: false, checked, brokenAt: id, reason: 'checkpoint signature invalid' };
    }
    checked++;
  }
  const legacy = checkpoints.filter((c) => Number(c.version ?? 1) !== 2)
    .sort((a, b) => {
      const at = new Date(a.createdAt ?? 0).getTime();
      const bt = new Date(b.createdAt ?? 0).getTime();
      return at - bt || String(a.id ?? '').localeCompare(String(b.id ?? ''));
    });
  const v2 = checkpoints.filter((c) => Number(c.version) === 2)
    .sort((a, b) => Number(a.checkpointSeq) - Number(b.checkpointSeq));
  if (v2.length === 0) return { ok: true, checked };
  let prev: CheckpointLike | null = null;
  for (let i = 0; i < v2.length; i++) {
    const c = v2[i]!;
    const id = c.checkpointId ?? c.id ?? 'unknown';
    if (!c.chainId || typeof c.checkpointSeq !== 'number' || !c.headHash) {
      return { ok: false, checked, brokenAt: id, reason: 'malformed v2 checkpoint fields' };
    }
    if (i === 0) {
      if (c.checkpointSeq !== 1) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint sequence must start at 1' };
      }
      const expectedPrev = legacy.length > 0 ? legacy[legacy.length - 1]! : null;
      if (expectedPrev) {
        if (c.previousCheckpointId !== expectedPrev.id ||
            c.previousHeadHash !== expectedPrev.headHash ||
            Number(c.previousRowCount) !== Number(expectedPrev.rowCount)) {
          return { ok: false, checked, brokenAt: id, reason: 'v2 checkpoint does not link to latest legacy checkpoint' };
        }
      } else if (c.previousCheckpointId != null || c.previousHeadHash != null || c.previousRowCount != null) {
        return { ok: false, checked, brokenAt: id, reason: 'first v2 checkpoint has unexpected previous link' };
      }
    } else {
      const p = prev!;
      const pid = p.checkpointId ?? p.id ?? 'unknown';
      if (c.chainId !== p.chainId) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint chainId mismatch' };
      }
      if (c.checkpointSeq !== Number(p.checkpointSeq) + 1) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint sequence gap or reorder' };
      }
      if (c.previousCheckpointId !== pid ||
          c.previousHeadHash !== p.headHash ||
          Number(c.previousRowCount) !== Number(p.rowCount)) {
        return { ok: false, checked, brokenAt: id, reason: 'previous checkpoint link mismatch' };
      }
      if (Number(c.rowCount) < Number(p.rowCount)) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint rowCount rollback' };
      }
      if (Number(c.rowCount) === Number(p.rowCount) && c.headHash !== p.headHash) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint head changed without new rows' };
      }
      if (c.headSeq != null && p.headSeq != null && Number(c.headSeq) < Number(p.headSeq)) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint headSeq rollback' };
      }
    }
    prev = c;
  }
  return { ok: true, checked };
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
