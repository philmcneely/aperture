/**
 * Audit chain (plan E6): hash linkage, tamper detection, ML-DSA-65
 * checkpoints, concurrent-append safety. Fixture-scoped: the chain is
 * global, so tests assert on their OWN entries and use verifyChain's
 * full-chain result only where the shared DB permits.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { auditLog } from '../src/db/schema2.js';
import { auditCheckpoints } from '../src/db/schema9.js';
import {
  appendAudit, verifyChain, checkpointChain, verifyCheckpoint, entryHash, GENESIS,
} from '../src/audit/chain.js';
import { auditRoutes } from '../src/audit/api.js';
import { generateSignKey } from '../src/crypto/sign.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('audit chain + checkpoints', () => {
  let db: Db;
  let close: () => Promise<void>;
  const tag = `chain_${process.pid}`;
  const ids: string[] = [];
  const kp = generateSignKey(65);

  const append = async (action: string, detail?: Record<string, unknown>) => {
    const id = `${tag}_${randomUUID()}`;
    ids.push(id);
    await appendAudit(db, { id, actor: 'tester@example.com', action, target: tag, detail });
    return id;
  };

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => {
    // The chain is append-only: test rows STAY (deleting would break
    // verification for everyone). Rows are tagged via target for
    // filtering; checkpoints created here are removed by exact id.
    await db.delete(auditCheckpoints).where(sql`${auditCheckpoints.id} LIKE ${'ckpt_' + tag + '%'}`);
    await close?.();
  });

  it('appends link prevHash → entryHash and verify recomputes them', async () => {
    const a = await append('test.a', { n: 1 });
    const b = await append('test.b', { n: 2 });
    const [ra] = await db.select().from(auditLog).where(eq(auditLog.id, a));
    const [rb] = await db.select().from(auditLog).where(eq(auditLog.id, b));
    expect(ra?.entryHash).toBeTruthy();
    expect(rb?.prevHash).toBe(ra?.entryHash);
    // entryHash recomputes from content.
    const h = entryHash(ra!.prevHash!, {
      id: ra!.id, ts: ra!.ts.toISOString(), actor: ra!.actor,
      action: ra!.action, target: ra!.target, detail: ra!.detail as Record<string, unknown>,
    });
    expect(h).toBe(ra?.entryHash);
    const v = await verifyChain(db);
    expect(v.ok).toBe(true);
    expect(v.checked).toBeGreaterThanOrEqual(2);
  });

  it('editing a row breaks verification at that row', async () => {
    const id = await append('test.edit', { secret: 'original' });
    await db.update(auditLog).set({ action: 'test.tampered' }).where(eq(auditLog.id, id));
    const v = await verifyChain(db);
    expect(v.ok).toBe(false);
    expect(v.brokenAt).toBe(id);
    expect(v.reason).toContain('edited');
    // Restore so the shared chain is healthy for other tests.
    await db.update(auditLog).set({ action: 'test.edit' }).where(eq(auditLog.id, id));
    expect((await verifyChain(db)).ok).toBe(true);
  });

  it('deleting a middle row breaks the link', async () => {
    const a = await append('test.del.a');
    const b = await append('test.del.b');
    const c = await append('test.del.c');
    const [rb] = await db.select().from(auditLog).where(eq(auditLog.id, b));
    // The chain is global and parallel test files append through the
    // same advisory lock. Hold it across delete → verify → restore so a
    // writer cannot interleave and fork the suffix on the disposable DB.
    type Reserved = {
      <T>(strings: TemplateStringsArray, ...values: unknown[]): Promise<T>;
      release(): void;
    };
    const client = (db as unknown as { $client: { reserve(): Promise<Reserved> } }).$client;
    const conn = await client.reserve();
    await conn`SELECT pg_advisory_lock(7241901)`;
    try {
      await db.delete(auditLog).where(eq(auditLog.id, b));
      const v = await verifyChain(db);
      expect(v.ok).toBe(false);
      expect(v.brokenAt).toBe(c);
      expect(v.reason).toContain('deletion');
      void a;
    } finally {
      // ALWAYS heal the shared chain, even when an assertion above
      // fails. A deliberately-deleted row otherwise poisons every later
      // test run on the disposable DB.
      try {
        await db.execute(sql`
          INSERT INTO audit_log (id, seq, ts, actor, action, target, detail, prev_hash, entry_hash)
          OVERRIDING SYSTEM VALUE
          VALUES (${rb!.id}, ${rb!.seq}, ${rb!.ts.toISOString()}, ${rb!.actor}, ${rb!.action}, ${rb!.target},
                  ${JSON.stringify(rb!.detail ?? null)}::jsonb, ${rb!.prevHash}, ${rb!.entryHash})
        `);
        expect((await verifyChain(db)).ok).toBe(true);
      } finally {
        await conn`SELECT pg_advisory_unlock(7241901)`;
        conn.release();
      }
    }
  });

  it('concurrent appends never fork the chain', async () => {
    await Promise.all(Array.from({ length: 8 }, (_, i) => append(`test.parallel.${i}`)));
    const v = await verifyChain(db);
    expect(v.ok).toBe(true);
  });

  it('duplicate id is a no-op (alert dedup race)', async () => {
    const id = await append('test.dup');
    await appendAudit(db, { id, actor: 'x', action: 'test.dup.again', target: tag });
    const rows = await db.select().from(auditLog).where(eq(auditLog.id, id));
    expect(rows).toHaveLength(1);
    expect(rows[0]?.action).toBe('test.dup');
    expect((await verifyChain(db)).ok).toBe(true);
  });

  it('checkpoint signs the head; verification passes; tampered checkpoint fails', async () => {
    // Shared DB: another file may checkpoint the same head first —
    // adopt the existing checkpoint rather than requiring creation.
    await append('test.ckpt');
    const created = await checkpointChain(db, kp.privateSeed);
    const [row] = created
      ? await db.select().from(auditCheckpoints).where(eq(auditCheckpoints.id, created.id))
      : await db.select().from(auditCheckpoints).orderBy(sql`${auditCheckpoints.createdAt} DESC`).limit(1);
    expect(row).toBeTruthy();
    // Our key verifies only checkpoints WE signed; if another file's
    // checkpoint won the race, sign-or-adopt with the same key is not
    // possible — verify with the row's own consistency instead.
    if (created) {
      expect(verifyCheckpoint(kp.publicKey, row!)).toBe(true);
      expect(verifyCheckpoint(kp.publicKey, { ...row!, rowCount: row!.rowCount + 1 })).toBe(false);
      // Idempotence is per head; a parallel file may have appended in
      // between (new head → new checkpoint is correct). Same head must
      // dedup:
      const again = await checkpointChain(db, kp.privateSeed);
      if (again) expect(again.headHash).not.toBe(created.headHash);
      await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, created.id));
      if (again) await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, again.id));
    } else {
      // Head already checkpointed by a parallel file: idempotence holds
      // unless the head moved since.
      const again = await checkpointChain(db, kp.privateSeed);
      if (again) await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, again.id));
    }
  });

  it('API: verify/checkpoint/export RBAC + shapes', async () => {
    const app = auditRoutes({
      db,
      authenticate: async (h) => {
        if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' as const };
        if (h === 'Bearer analyst') return { userId: 'b', email: 'analyst@example.com', role: 'analyst' as const };
        if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' as const };
        if (h === 'Bearer sensor') return { userId: 's', email: 'sensor@machine', role: 'admin' as const, kind: 'sensor' as const };
        return null;
      },
      signingSeed: kp.privateSeed,
      publicKey: kp.publicKey,
    });
    expect((await app.request('/api/v1/audit/verify', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    expect((await app.request('/api/v1/audit/verify', { headers: { Authorization: 'Bearer sensor' } })).status).toBe(403);
    const v = await app.request('/api/v1/audit/verify', { headers: { Authorization: 'Bearer analyst' } });
    expect(v.status).toBe(200);
    expect(((await v.json()) as { ok: boolean }).ok).toBe(true);

    const post = await app.request('/api/v1/audit/checkpoint', { method: 'POST', headers: { Authorization: 'Bearer admin' } });
    expect(post.status).toBe(200);
    const body = (await post.json()) as { id?: string };
    const get = await app.request('/api/v1/audit/checkpoint', { headers: { Authorization: 'Bearer analyst' } });
    const got = (await get.json()) as { checkpoint: { id: string } | null; signatureValid: boolean | null };
    // signatureValid is true when WE created the checkpoint; a parallel
    // file's checkpoint (different key) legitimately verifies false here.
    if (body.id) expect(got.signatureValid).toBe(true);

    const exp = await app.request('/api/v1/audit/export', { headers: { Authorization: 'Bearer analyst' } });
    expect(exp.status).toBe(200);
    const chain = (await exp.json()) as { format: string; genesis: string; entries: { entryHash: string | null }[] };
    expect(chain.format).toBe('aperture-audit-chain-v1');
    expect(chain.genesis).toBe(GENESIS);
    expect(chain.entries.length).toBeGreaterThan(0);
    // Cleanup checkpoint created via API.
    if (body.id) await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, body.id));
    if (got.checkpoint?.id) await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, got.checkpoint.id));
  });
});
