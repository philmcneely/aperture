/**
 * Audit chain (plan E6): hash linkage, tamper detection, ML-DSA-65
 * checkpoints (v1 legacy + v2 chain), offline export verification,
 * concurrent-append safety. Fixture-scoped: the chain is global, so tests
 * assert on their OWN entries and use verifyChain's full-chain result only
 * where the shared DB permits.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql, and } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { auditLog } from '../src/db/schema2.js';
import { auditCheckpoints } from '../src/db/schema9.js';
import { auditAnchorCursors, auditAnchorDeliveries } from '../src/db/schema19.js';
import {
  appendAudit, verifyChain, verifyEntries, checkpointChain, verifyCheckpoint,
  verifyCheckpointV2, verifyCheckpointLinks, checkpointV2Message, checkpointIdFor,
  auditKeyFingerprint, latestCheckpoint, getAuditChainId, rotateChainKey,
  entryHash, GENESIS,
} from '../src/audit/chain.js';
import type { AuditCheckpointV2, CheckpointLike, CheckpointV2Fields } from '../src/audit/chain.js';
import { verifyExportBundle } from '../src/audit/verify.js';
import { AuditAnchorWorker } from '../src/audit/anchor/worker.js';
import { auditAnchorStatus } from '../src/audit/anchor/status.js';
import type { AuditAnchorConfig, CollectorSinkConfig } from '../src/audit/anchor/config.js';
import { createCollectorApp } from '../src/collector/service.js';
import { DirCollectorStore } from '../src/collector/dir-store.js';
import { verifyCollectorStore } from '../src/collector/verify.js';
import { WRITE_TOKEN, makeCollectorConfig } from './collector-helpers.js';
import { auditRoutes } from '../src/audit/api.js';
import { generateSignKey, sign, signPublicKey } from '../src/crypto/sign.js';

const url = process.env['APERTURE_TEST_DB_URL'];

function pureChain() {
  const rows = [] as {
    id: string; ts: string; actor: string; action: string; target: string;
    detail: Record<string, unknown> | null; prevHash: string; entryHash: string;
  }[];
  let prev = GENESIS;
  for (let i = 0; i < 3; i++) {
    const entry = {
      id: `pure_${i}`, ts: '2026-12-15T12:00:00.000Z', actor: 'tester@example.com',
      action: `pure.action.${i}`, target: 'pure', detail: { i },
    };
    const h = entryHash(prev, entry);
    rows.push({ ...entry, prevHash: prev, entryHash: h });
    prev = h;
  }
  return rows;
}

function legacyCheckpoint(
  seed: Uint8Array, id: string, headHash: string, rowCount: number, createdAt: string,
): CheckpointLike {
  const message = `aperture-audit-checkpoint-v1|${headHash}|${rowCount}`;
  const signature = Buffer.from(sign(65, seed, new TextEncoder().encode(message))).toString('base64');
  return { version: 1, id, headHash, rowCount, createdAt, signature };
}

function makeV2(
  seed: Uint8Array,
  chainId: string,
  checkpointSeq: number,
  headHash: string,
  headSeq: number,
  rowCount: number,
  previous: CheckpointLike | null,
  createdAt = '2026-12-30T12:00:00.000Z',
): AuditCheckpointV2 {
  const publicKey = signPublicKey(65, seed);
  const checkpointId = checkpointIdFor(chainId, checkpointSeq, headHash, rowCount);
  const fields: CheckpointV2Fields = {
    version: 2,
    chainId,
    checkpointSeq,
    checkpointId,
    headHash,
    headSeq,
    rowCount,
    previousCheckpointId: previous ? (previous.checkpointId ?? previous.id ?? null) : null,
    previousHeadHash: previous ? previous.headHash : null,
    previousRowCount: previous ? previous.rowCount : null,
    createdAt,
    keyFingerprint: auditKeyFingerprint(publicKey),
    algorithm: 'ML-DSA-65',
  };
  const signature = Buffer.from(sign(65, seed, new TextEncoder().encode(checkpointV2Message(fields)))).toString('base64');
  return { ...fields, signature };
}

describe('pure audit verifier', () => {
  it('editing a row breaks verification at that row', () => {
    const rows = pureChain();
    const v = verifyEntries(rows.map((r) => (r.id === 'pure_1' ? { ...r, action: 'tampered' } : r)));
    expect(v.ok).toBe(false);
    expect(v.brokenAt).toBe('pure_1');
    expect(v.reason).toContain('edited');
    expect(verifyEntries(rows).ok).toBe(true);
  });

  it('deleting a middle row breaks the link', () => {
    const rows = pureChain();
    const v = verifyEntries(rows.filter((r) => r.id !== 'pure_1'));
    expect(v.ok).toBe(false);
    expect(v.brokenAt).toBe('pure_2');
    expect(v.reason).toContain('deletion');
  });
});

describe('checkpoint v2 + offline export verification', () => {
  const kp = generateSignKey(65);
  const chainId = 'chain_test_v2';

  it('signs and verifies v2 checkpoints; tampering fails closed', () => {
    const rows = pureChain();
    const ckpt = makeV2(kp.privateSeed, chainId, 1, rows[2]!.entryHash, 3, 3, null);
    expect(verifyCheckpoint(kp.publicKey, ckpt)).toBe(true);
    expect(verifyCheckpointV2(kp.publicKey, ckpt)).toBe(true);
    expect(verifyCheckpoint(kp.publicKey, { ...ckpt, rowCount: 4 })).toBe(false);
    expect(verifyCheckpoint(kp.publicKey, { ...ckpt, previousCheckpointId: 'ckpt_fake' })).toBe(false);
    expect(verifyCheckpoint(generateSignKey(65).publicKey, ckpt)).toBe(false);
  });

  it('enforces checkpoint sequence, previous links, and legacy bootstrap', () => {
    const rows = pureChain();
    const legacy = legacyCheckpoint(kp.privateSeed, 'ckpt_legacy_1', rows[0]!.entryHash, 1, '2026-12-29T12:00:00.000Z');
    const first = makeV2(kp.privateSeed, chainId, 1, rows[1]!.entryHash, 2, 2, legacy);
    const second = makeV2(kp.privateSeed, chainId, 2, rows[2]!.entryHash, 3, 3, first);
    expect(verifyCheckpoint(kp.publicKey, legacy)).toBe(true);
    expect(verifyCheckpointLinks(kp.publicKey, [legacy, first, second]).ok).toBe(true);

    const wrongLink = makeV2(kp.privateSeed, chainId, 2, rows[2]!.entryHash, 3, 3, null);
    expect(verifyCheckpointV2(kp.publicKey, wrongLink)).toBe(true);
    expect(verifyCheckpointLinks(kp.publicKey, [legacy, first, wrongLink]).ok).toBe(false);

    const gap = makeV2(kp.privateSeed, chainId, 3, rows[2]!.entryHash, 3, 3, second);
    expect(verifyCheckpointLinks(kp.publicKey, [legacy, first, gap]).reason).toContain('gap');
    expect(verifyCheckpointLinks(kp.publicKey, [first]).ok).toBe(false);
    const rollback = makeV2(kp.privateSeed, chainId, 3, rows[2]!.entryHash, 3, 2, second);
    expect(verifyCheckpointLinks(kp.publicKey, [legacy, first, second, rollback]).reason).toContain('rollback');
  });

  it('verifies a complete export and detects edits, truncation, and checkpoint history breaks', () => {
    const rows = pureChain();
    const ckpt = makeV2(kp.privateSeed, chainId, 1, rows[2]!.entryHash, 3, 3, null);
    const bundle = {
      format: 'aperture-audit-chain-v1',
      genesis: GENESIS,
      chainId,
      entries: rows,
      checkpoint: ckpt,
      checkpoints: [ckpt],
    };
    const ok = verifyExportBundle(bundle, { publicKey: kp.publicKey, expectedChainId: chainId });
    expect(ok.ok).toBe(true);
    expect(ok.checked).toBe(3);
    expect(ok.checkpointVerified).toBe(true);
    expect(ok.linksVerified).toBe(true);

    expect(verifyExportBundle({ ...bundle, entries: rows.map((r) => (
      r.id === 'pure_1' ? { ...r, action: 'tampered' } : r
    )) }, { publicKey: kp.publicKey }).ok).toBe(false);
    expect(verifyExportBundle({ ...bundle, entries: rows.slice(0, 2) }, { publicKey: kp.publicKey }).ok).toBe(false);
    expect(verifyExportBundle({ ...bundle, checkpoint: null, checkpoints: [] }, { publicKey: kp.publicKey }).ok).toBe(false);
    expect(verifyExportBundle(bundle, { publicKey: generateSignKey(65).publicKey }).ok).toBe(false);
    expect(verifyExportBundle(bundle, { publicKey: kp.publicKey, expectedChainId: 'other' }).ok).toBe(false);

    const third = makeV2(kp.privateSeed, chainId, 3, rows[2]!.entryHash, 3, 3, ckpt);
    const historyBreak = verifyExportBundle({ ...bundle, checkpoint: third, checkpoints: [ckpt, third] }, {
      publicKey: kp.publicKey,
    });
    expect(historyBreak.ok).toBe(false);
    expect(historyBreak.errors.join(' ')).toContain('gap');
  });
});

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

  const deleteIfTail = async (id: string) => {
    const latest = await latestCheckpoint(db);
    if (latest?.id === id) {
      await db.delete(auditCheckpoints).where(eq(auditCheckpoints.id, id));
    }
  };

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => {
    // The chain is append-only: test rows STAY (deleting would break
    // verification for everyone). Rows are tagged via target for
    // filtering; legacy fixture checkpoints are removed by exact id.
    await db.delete(auditCheckpoints).where(sql`${auditCheckpoints.id} LIKE ${'ckpt_' + tag + '%'}`);
    await close?.();
  });

  it('appends link prevHash → entryHash and verify recomputes them', async () => {
    const a = await append('test.a', { n: 1 });
    const b = await append('test.b', { n: 2 });
    const [ra] = await db.select().from(auditLog).where(eq(auditLog.id, a));
    const [rb] = await db.select().from(auditLog).where(eq(auditLog.id, b));
    expect(ra?.entryHash).toBeTruthy();
    // Parallel test files may append between a and b; b must still point
    // to a real earlier chain entry, not necessarily a directly.
    expect(rb?.prevHash).toBeTruthy();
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

  it('checkpoint signs an atomic v2 head snapshot and links the next checkpoint', async () => {
    await append('test.ckpt');
    const before = await latestCheckpoint(db);
    const created = await checkpointChain(db, kp.privateSeed);
    expect(created).toBeTruthy();
    if (!created) return;
    try {
      const [row] = await db.select().from(auditCheckpoints).where(eq(auditCheckpoints.id, created.id));
      expect(row).toBeTruthy();
      expect(row!.version).toBe(2);
      expect(created.version).toBe(2);
      expect(created.chainId).toBe(await getAuditChainId(db));
      expect(verifyCheckpoint(kp.publicKey, row!)).toBe(true);
      expect(verifyCheckpointV2(kp.publicKey, row!)).toBe(true);
      expect(verifyCheckpoint(kp.publicKey, { ...row!, rowCount: row!.rowCount + 1 })).toBe(false);

      if (before) {
        expect(created.previousCheckpointId).toBe(before.id);
        expect(created.previousHeadHash).toBe(before.headHash);
        expect(created.previousRowCount).toBe(before.rowCount);
        expect(created.checkpointSeq).toBe(Number(before.version) === 2 ? Number(before.checkpointSeq) + 1 : 1);
      } else {
        expect(created.checkpointSeq).toBe(1);
        expect(created.previousCheckpointId).toBeNull();
      }

      // Snapshot consistency: headSeq's row hash and row count at that
      // snapshot must match the signed fields.
      const [headRow] = await db.select().from(auditLog).where(eq(auditLog.seq, created.headSeq));
      expect(headRow?.entryHash).toBe(created.headHash);
      const counted = await db.select({ n: sql<number>`count(*)::int` }).from(auditLog)
        .where(and(sql`${auditLog.seq} <= ${created.headSeq}`, sql`${auditLog.entryHash} IS NOT NULL`));
      expect(Number(counted[0]?.n)).toBe(created.rows);

      await append('test.ckpt.next');
      const second = await checkpointChain(db, kp.privateSeed);
      expect(second).toBeTruthy();
      if (second) {
        try {
          expect(second.checkpointSeq).toBe(created.checkpointSeq + 1);
          expect(second.previousCheckpointId).toBe(created.id);
          expect(second.previousHeadHash).toBe(created.headHash);
          expect(second.previousRowCount).toBe(created.rows);
          expect(second.headHash).not.toBe(created.headHash);
          expect(verifyCheckpoint(kp.publicKey, second)).toBe(true);
        } finally {
          await deleteIfTail(second.id);
        }
      }
    } finally {
      await deleteIfTail(created.id);
    }
  });

  it('external anchoring streams signed entries/checkpoints to collector, retries, and exposes RBAC APIs', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aperture-anchor-worker-'));
    const checkpointDir = mkdtempSync(join(tmpdir(), 'aperture-anchor-dir-'));
    const createdCheckpointIds: string[] = [];
    const clearAnchorRows = async () => {
      for (const sinkId of ['collector', 'directory']) {
        await db.delete(auditAnchorDeliveries).where(eq(auditAnchorDeliveries.sinkId, sinkId));
        await db.delete(auditAnchorCursors).where(eq(auditAnchorCursors.sinkId, sinkId));
      }
    };
    try {
      await clearAnchorRows();
      const collectorCfg = makeCollectorConfig(dir, {
        serverPublicKey: kp.publicKey,
        serverKeyFingerprint: auditKeyFingerprint(kp.publicKey),
      });
      const store = new DirCollectorStore(dir);
      const collectorApp = createCollectorApp({ config: collectorCfg.config, store });
      const fetchImpl = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
        const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const parsed = new URL(raw);
        const body = typeof init?.body === 'string' ? init.body : undefined;
        const req = new Request(`http://collector.test${parsed.pathname}${parsed.search}`, {
          method: init?.method ?? 'GET',
          ...(init?.headers ? { headers: init.headers } : {}),
          ...(body !== undefined ? { body } : {}),
        });
        return collectorApp.request(req);
      };
      const sink: CollectorSinkConfig = {
        kind: 'collector',
        sinkId: 'collector',
        url: 'http://collector.test',
        writeToken: WRITE_TOKEN,
        collectorPublicKey: collectorCfg.collectorPublicKey,
        collectorKeyFingerprint: auditKeyFingerprint(collectorCfg.collectorPublicKey),
        timeoutMs: 5000,
        batchRows: 1,
        allowPlaintext: true,
      };
      const anchorConfig: AuditAnchorConfig = {
        enabled: true,
        sinks: [sink, { kind: 'directory', sinkId: 'directory', dir: checkpointDir }],
        checkpointIntervalMs: 3_600_000,
        syncIntervalMs: 60_000,
      };
      let clock = Date.parse('2026-12-30T12:00:00.000Z');
      const worker = new AuditAnchorWorker({
        db, signingSeed: kp.privateSeed, config: anchorConfig, fetchImpl,
        now: () => clock, backoffBaseMs: 1000, backoffMaxMs: 4000, maxBatchesPerRun: 10_000,
      });

      await append('test.anchor.a');
      const summary = await worker.runOnce({ checkpoint: true, force: true });
      if (summary.checkpoint?.id) createdCheckpointIds.push(summary.checkpoint.id);
      expect(summary.errors).toEqual([]);
      expect(summary.checkpoint?.created).toBe(true);
      const sinkSummary = summary.sinks[0]!;
      expect(sinkSummary.errors).toEqual([]);
      expect(sinkSummary.entriesDelivered).toBeGreaterThan(0);
      expect(sinkSummary.batches).toBeGreaterThan(0);
      expect(sinkSummary.checkpointsDelivered).toBeGreaterThan(0);
      const dirSummary = summary.sinks.find((s) => s.sinkId === 'directory');
      expect(dirSummary?.errors).toEqual([]);
      expect(dirSummary?.checkpointsDelivered).toBeGreaterThan(0);

      const [cursor] = await db.select().from(auditAnchorCursors).where(eq(auditAnchorCursors.sinkId, 'collector'));
      expect(cursor).toBeTruthy();
      expect(cursor!.consecutiveFailures).toBe(0);
      expect(cursor!.lastError).toBeNull();
      const [headRow] = await db.select().from(auditLog).where(eq(auditLog.seq, cursor!.lastCollectedSeq));
      expect(headRow?.entryHash).toBe(cursor!.lastCollectedHeadHash);
      const latest = await latestCheckpoint(db);
      expect(cursor!.lastAnchorCheckpointId).toBe(latest?.id);
      const chainId = await getAuditChainId(db);
      expect(existsSync(join(checkpointDir, chainId, 'checkpoints'))).toBe(true);
      const cHead = await store.getEntriesHead(chainId);
      expect(cHead?.headHash).toBe(cursor!.lastCollectedHeadHash);
      const verified = await verifyCollectorStore({
        store, serverPublicKey: kp.publicKey, collectorPublicKey: collectorCfg.collectorPublicKey,
      });
      expect(verified.ok, JSON.stringify(verified)).toBe(true);

      // Crash replay: resetting only the collected cursor replays batches;
      // collector idempotency keeps the same delivered head and receipts.
      const beforeReplayDeliveries = await db.select().from(auditAnchorDeliveries)
        .where(eq(auditAnchorDeliveries.sinkId, 'collector'));
      await db.update(auditAnchorCursors).set({ lastCollectedSeq: 0, lastCollectedHeadHash: null })
        .where(eq(auditAnchorCursors.sinkId, 'collector'));
      const replay = await worker.runOnce({ checkpoint: false, force: true });
      expect(replay.errors).toEqual([]);
      expect(replay.sinks[0]?.entriesDelivered).toBeGreaterThan(0);
      const [afterReplayCursor] = await db.select().from(auditAnchorCursors)
        .where(eq(auditAnchorCursors.sinkId, 'collector'));
      expect(afterReplayCursor!.lastCollectedHeadHash).toBe((await store.getEntriesHead(chainId))?.headHash);
      const afterReplayDeliveries = await db.select().from(auditAnchorDeliveries)
        .where(eq(auditAnchorDeliveries.sinkId, 'collector'));
      expect(afterReplayDeliveries.length).toBeGreaterThanOrEqual(beforeReplayDeliveries.length);
      const afterReplayIds = new Set(afterReplayDeliveries.map((d) => d.id));
      for (const prior of beforeReplayDeliveries) expect(afterReplayIds.has(prior.id)).toBe(true);

      // Failure/backoff: a 503 keeps the cursor and persists a content-free error.
      const headBeforeFailure = await store.getEntriesHead(chainId);
      await append('test.anchor.fail');
      const failWorker = new AuditAnchorWorker({
        db, signingSeed: kp.privateSeed, config: anchorConfig, now: () => clock,
        backoffBaseMs: 1000, backoffMaxMs: 4000, maxBatchesPerRun: 10_000,
        fetchImpl: async () => new Response(JSON.stringify({ error: 'unavailable' }), {
          status: 503, headers: { 'content-type': 'application/json' },
        }),
      });
      const failed = await failWorker.runOnce({ checkpoint: false, force: true });
      expect(failed.sinks[0]?.entriesDelivered).toBe(0);
      expect(failed.errors.length).toBeGreaterThan(0);
      const [failedCursor] = await db.select().from(auditAnchorCursors)
        .where(eq(auditAnchorCursors.sinkId, 'collector'));
      expect(failedCursor!.consecutiveFailures).toBe(1);
      expect(failedCursor!.lastError).toContain('503');
      expect(failedCursor!.lastError).not.toContain(WRITE_TOKEN);
      expect(failedCursor!.nextAttemptAt?.getTime()).toBeGreaterThan(clock);
      expect((await store.getEntriesHead(chainId))?.headHash).toBe(headBeforeFailure?.headHash);
      expect((await failWorker.runOnce({ checkpoint: false, force: false })).sinks[0]?.skipped).toBe('backoff');

      // Manual/forced catch-up clears the failure and advances to the new head.
      const caughtUp = await worker.runOnce({ checkpoint: false, force: true });
      expect(caughtUp.errors).toEqual([]);
      expect(caughtUp.sinks[0]?.entriesDelivered).toBeGreaterThan(0);
      const [goodCursor] = await db.select().from(auditAnchorCursors)
        .where(eq(auditAnchorCursors.sinkId, 'collector'));
      expect(goodCursor!.consecutiveFailures).toBe(0);
      expect(goodCursor!.lastError).toBeNull();
      expect(goodCursor!.nextAttemptAt).toBeNull();
      expect((await store.getEntriesHead(chainId))?.headHash).toBe(goodCursor!.lastCollectedHeadHash);
      const afterCatchup = await verifyCollectorStore({
        store, serverPublicKey: kp.publicKey, collectorPublicKey: collectorCfg.collectorPublicKey,
      });
      expect(afterCatchup.ok, JSON.stringify(afterCatchup)).toBe(true);

      // API status/run RBAC + verify/export anchor visibility.
      const auth = async (h: string) => {
        if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' as const };
        if (h === 'Bearer analyst') return { userId: 'b', email: 'analyst@example.com', role: 'analyst' as const };
        if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' as const };
        return null;
      };
      const apiApp = auditRoutes({
        db, authenticate: auth, signingSeed: kp.privateSeed, publicKey: kp.publicKey,
        anchorStatus: () => auditAnchorStatus(db, ['collector', 'directory']),
        anchorRun: async () => {
          const r = await worker.runOnce({ checkpoint: true, force: true });
          if (r.checkpoint?.id) createdCheckpointIds.push(r.checkpoint.id);
          return r;
        },
      });
      expect((await apiApp.request('/api/v1/audit/anchors', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
      const anchorsRes = await apiApp.request('/api/v1/audit/anchors', { headers: { Authorization: 'Bearer analyst' } });
      expect(anchorsRes.status).toBe(200);
      const anchorsBody = await anchorsRes.json() as { sinks: { sinkId: string; lastCollectedSeq: number; lastAnchorCheckpointId: string | null }[] };
      expect(anchorsBody.sinks.map((s) => s.sinkId)).toEqual(['collector', 'directory']);
      const collectorStatus = anchorsBody.sinks.find((s) => s.sinkId === 'collector');
      const directoryStatus = anchorsBody.sinks.find((s) => s.sinkId === 'directory');
      expect(collectorStatus?.lastCollectedSeq).toBe(goodCursor!.lastCollectedSeq);
      expect(directoryStatus?.lastAnchorCheckpointId).toBeTruthy();
      expect(JSON.stringify(anchorsBody)).not.toContain(WRITE_TOKEN);
      expect((await apiApp.request('/api/v1/audit/anchors/run', {
        method: 'POST', headers: { Authorization: 'Bearer analyst' },
      })).status).toBe(403);
      const runRes = await apiApp.request('/api/v1/audit/anchors/run', {
        method: 'POST', headers: { Authorization: 'Bearer admin' },
      });
      expect(runRes.status).toBe(200);
      const runBody = await runRes.json() as { errors: string[]; checkpoint?: { id?: string } };
      expect(runBody.errors).toEqual([]);
      if (runBody.checkpoint?.id) createdCheckpointIds.push(runBody.checkpoint.id);

      const verifyRes = await apiApp.request('/api/v1/audit/verify', { headers: { Authorization: 'Bearer analyst' } });
      const verifyBody = await verifyRes.json() as {
        ok: boolean; anchored?: { sinks: unknown[] }; latestCheckpoint?: { id: string } | null; headHash?: string | null;
      };
      expect(verifyBody.ok).toBe(true);
      expect(verifyBody.anchored?.sinks).toHaveLength(2);
      expect(verifyBody.latestCheckpoint?.id).toBeTruthy();

      // Other DB test files append audit rows concurrently on the shared
      // disposable Postgres; re-checkpoint immediately before export and retry
      // if a concurrent append advanced the head between checkpoint and export.
      let exportBody: { anchors: { receipt: unknown }[]; chainId: string } | undefined;
      let exportVerify: ReturnType<typeof verifyExportBundle> | undefined;
      for (let attempt = 0; attempt < 5; attempt++) {
        const caughtUpRun = await worker.runOnce({ checkpoint: true, force: true });
        if (caughtUpRun.checkpoint?.id) createdCheckpointIds.push(caughtUpRun.checkpoint.id);
        const exportRes = await apiApp.request('/api/v1/audit/export', { headers: { Authorization: 'Bearer analyst' } });
        exportBody = await exportRes.json() as { anchors: { receipt: unknown }[]; chainId: string };
        exportVerify = verifyExportBundle(exportBody, {
          publicKey: kp.publicKey,
          collectorPublicKey: collectorCfg.collectorPublicKey,
          expectedChainId: chainId,
        });
        if (exportVerify.ok) break;
      }
      expect(exportBody?.anchors.length).toBeGreaterThan(0);
      expect(JSON.stringify(exportBody)).not.toContain(WRITE_TOKEN);
      expect(exportVerify?.ok, JSON.stringify(exportVerify)).toBe(true);
      expect(exportVerify?.anchored).toBe(true);
      expect(exportVerify?.anchorsChecked).toBeGreaterThan(0);

      const unconfigured = auditRoutes({
        db, authenticate: auth, signingSeed: kp.privateSeed, publicKey: kp.publicKey,
      });
      expect((await unconfigured.request('/api/v1/audit/anchors/run', {
        method: 'POST', headers: { Authorization: 'Bearer admin' },
      })).status).toBe(503);
    } finally {
      await clearAnchorRows();
      for (const id of [...createdCheckpointIds].reverse()) await deleteIfTail(id);
      rmSync(dir, { recursive: true, force: true });
      rmSync(checkpointDir, { recursive: true, force: true });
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
    const verifyBody = (await v.json()) as { ok: boolean; chainId?: string };
    expect(verifyBody.ok).toBe(true);
    expect(verifyBody.chainId).toBe(await getAuditChainId(db));

    await append('test.ckpt.api');
    const post = await app.request('/api/v1/audit/checkpoint', { method: 'POST', headers: { Authorization: 'Bearer admin' } });
    expect(post.status).toBe(200);
    const body = (await post.json()) as { id?: string; version?: number; chainId?: string };
    if (body.id) {
      expect(body.version).toBe(2);
      expect(body.chainId).toBe(verifyBody.chainId);
    }
    const get = await app.request('/api/v1/audit/checkpoint', { headers: { Authorization: 'Bearer analyst' } });
    const got = (await get.json()) as { checkpoint: { id: string } | null; signatureValid: boolean | null };
    // signatureValid is true when the latest checkpoint was signed by
    // this test key; a parallel file's checkpoint may legitimately verify
    // false here.
    if (body.id && got.checkpoint?.id === body.id) expect(got.signatureValid).toBe(true);

    const exp = await app.request('/api/v1/audit/export', { headers: { Authorization: 'Bearer analyst' } });
    expect(exp.status).toBe(200);
    const chain = (await exp.json()) as {
      format: string; genesis: string; chainId: string;
      entries: { entryHash: string | null }[];
      checkpoints: unknown[];
    };
    expect(chain.format).toBe('aperture-audit-chain-v1');
    expect(chain.genesis).toBe(GENESIS);
    expect(chain.chainId).toBe(verifyBody.chainId);
    expect(chain.entries.length).toBeGreaterThan(0);
    expect(Array.isArray(chain.checkpoints)).toBe(true);
    // Cleanup checkpoint created via API only when it is still the tail.
    if (body.id) await deleteIfTail(body.id);
  });

  it('rotates the audit key with continuity, validates the previous seed, and rejects downgrade', async () => {
    const oldKey = generateSignKey(65);
    const newKey = generateSignKey(65);
    const thirdKey = generateSignKey(65);
    const createdIds: string[] = [];
    try {
      await append('test.rotate');
      const base = await checkpointChain(db, oldKey.privateSeed);
      expect(base).toBeTruthy();
      if (!base) return;
      createdIds.push(base.id);
      expect(verifyCheckpoint(oldKey.publicKey, base)).toBe(true);

      const rotated = await rotateChainKey(db, newKey.privateSeed, {
        previousSigningSeed: oldKey.privateSeed,
      });
      createdIds.push(rotated.id);
      expect(rotated.rotatedFromKeyFingerprint).toBe(auditKeyFingerprint(oldKey.publicKey));
      expect(rotated.keyFingerprint).toBe(auditKeyFingerprint(newKey.publicKey));
      expect(rotated.previousCheckpointId).toBe(base.id);
      expect(rotated.previousHeadHash).toBe(base.headHash);
      expect(rotated.previousRowCount).toBe(base.rowCount);
      expect(rotated.checkpointSeq).toBe(base.checkpointSeq + 1);
      expect(verifyCheckpoint(newKey.publicKey, rotated)).toBe(true);
      expect(verifyCheckpoint(oldKey.publicKey, rotated)).toBe(false);

      await expect(rotateChainKey(db, thirdKey.privateSeed, {
        previousSigningSeed: oldKey.privateSeed,
      })).rejects.toThrow(/previous signing seed does not match/);
      await expect(rotateChainKey(db, oldKey.privateSeed)).rejects.toThrow(/rollback or downgrade/);
      expect((await latestCheckpoint(db))?.id).toBe(rotated.id);
    } finally {
      for (const id of [...createdIds].reverse()) await deleteIfTail(id);
    }
  });
});
