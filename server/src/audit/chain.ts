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
import { createHash } from 'node:crypto';
import { sql, desc, eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { auditLog } from '../db/schema2.js';
import { auditCheckpoints } from '../db/schema9.js';
import { sign, verify } from '../crypto/sign.js';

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

/**
 * Sign the current chain head (ML-DSA-65). Idempotent per head: a
 * checkpoint for the same headHash is never re-created.
 */
export async function checkpointChain(
  db: Db,
  signingSeed: Uint8Array,
): Promise<{ id: string; headHash: string; rows: number } | null> {
  const [head] = await db
    .select()
    .from(auditLog)
    .where(sql`${auditLog.entryHash} IS NOT NULL`)
    .orderBy(desc(auditLog.seq))
    .limit(1);
  if (!head?.entryHash) return null;
  const [count] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(auditLog)
    .where(sql`${auditLog.entryHash} IS NOT NULL`);
  const message = `aperture-audit-checkpoint-v1|${head.entryHash}|${count?.n ?? 0}`;
  const sig = Buffer.from(sign(65, signingSeed, new TextEncoder().encode(message))).toString('base64');
  const id = 'ckpt_' + sha256(head.entryHash).slice(0, 32);
  const inserted = await db.insert(auditCheckpoints).values({
    id, headHash: head.entryHash, rowCount: count?.n ?? 0, signature: sig,
  }).onConflictDoNothing().returning({ id: auditCheckpoints.id });
  if (inserted.length === 0) return null;
  return { id, headHash: head.entryHash, rows: count?.n ?? 0 };
}

/** Verify a checkpoint's signature against the ML-DSA-65 public key. */
export function verifyCheckpoint(
  publicKey: Uint8Array,
  ckpt: { headHash: string; rowCount: number; signature: string },
): boolean {
  const message = `aperture-audit-checkpoint-v1|${ckpt.headHash}|${ckpt.rowCount}`;
  try {
    return verify(65, publicKey, new TextEncoder().encode(message), Uint8Array.from(Buffer.from(ckpt.signature, 'base64')));
  } catch {
    return false;
  }
}

/** Latest checkpoint (for export/verification endpoints). */
export async function latestCheckpoint(db: Db) {
  const [row] = await db.select().from(auditCheckpoints).orderBy(desc(auditCheckpoints.createdAt)).limit(1);
  return row ?? null;
}

void eq;
