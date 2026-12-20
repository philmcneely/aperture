import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, sql } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { sessions, turns, actionEvents, ingestBatches } from '../src/db/schema.js';
import { auditLog } from '../src/db/schema2.js';
import { indicators } from '../src/db/schema13.js';
import {
  DEFAULT_RETENTION,
  retentionConfigFromEnv,
  retentionOptionsFromEnv,
  runRetention,
} from '../src/jobs/retention.js';
import { DATASETS, toJson } from '../src/api/export.js';

describe('retention config env', () => {
  it('defaults, overrides, clamps invalid values, and bounds execution options', () => {
    expect(retentionConfigFromEnv({})).toEqual(DEFAULT_RETENTION);
    expect(retentionOptionsFromEnv({})).toEqual({ batchSize: 500, maxRowsPerTable: 50_000 });
    const cfg = retentionConfigFromEnv({
      APERTURE_RETENTION_ACTION_DAYS: '7',
      APERTURE_RETENTION_TURN_DAYS: '99999',
      APERTURE_RETENTION_DECISION_DAYS: 'bad',
      APERTURE_RETENTION_INDICATOR_DAYS: '0',
      APERTURE_RETENTION_BATCH_DAYS: '45',
    });
    expect(cfg).toEqual({
      actionDays: 7,
      turnDays: 3650,
      decisionDays: 30,
      indicatorDays: 1,
      batchDays: 45,
    });
    expect(retentionOptionsFromEnv({
      APERTURE_RETENTION_BATCH_SIZE: '999999',
      APERTURE_RETENTION_MAX_ROWS_PER_TABLE: 'nope',
    })).toEqual({ batchSize: 5000, maxRowsPerTable: 50_000 });
    expect(retentionOptionsFromEnv({
      APERTURE_RETENTION_BATCH_SIZE: '0',
      APERTURE_RETENTION_MAX_ROWS_PER_TABLE: '99999999',
    })).toEqual({ batchSize: 1, maxRowsPerTable: 1_000_000 });
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('retention', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_ret_${process.pid}`;
  const sid = 'sess_' + String(process.pid).padStart(32, '9');
  const evt1 = 'evt_' + String(process.pid).padStart(31, 'b') + '1';
  const evt2 = 'evt_' + String(process.pid).padStart(31, 'b') + '2';
  const turn1 = 'turn_' + String(process.pid).padStart(31, 'b') + '1';
  const turn2 = 'turn_' + String(process.pid).padStart(31, 'b') + '2';
  const indOld = `ind_ret_old_${process.pid}`;
  const indFresh = `ind_ret_fresh_${process.pid}`;
  const batchOld = `batch_ret_old_${process.pid}`;
  const batchFresh = `batch_ret_fresh_${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(actionEvents).where(eq(actionEvents.sessionId, sid));
    await db.delete(turns).where(eq(turns.sessionId, sid));
    await db.delete(sessions).where(eq(sessions.id, sid));
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, batchOld));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, batchFresh));
    await db.insert(sessions).values({
      id: sid, externalSessionId: `ret-${process.pid}`, toolSlug: 'opencode', agentId: 'opencode:build',
      userEmail: 'jane@example.com', machineId: machine, hostname: 'fx',
      startedAt: new Date(),
    });
    const old = new Date(Date.now() - 120 * 86_400_000);
    const fresh = new Date();
    await db.insert(actionEvents).values([
      { id: evt1, sessionId: sid, seq: 0, ts: old, toolName: 'Bash', kind: 'bash', toolClass: 'write', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
      { id: evt2, sessionId: sid, seq: 1, ts: fresh, toolName: 'Read', kind: 'read', toolClass: 'read', userEmail: 'jane@example.com', machineId: machine, agentId: 'opencode:build' },
    ]);
    await db.insert(turns).values([
      { id: turn1, sessionId: sid, externalTurnId: 'old', ts: old },
      { id: turn2, sessionId: sid, externalTurnId: 'fresh', ts: fresh },
    ]);
    await db.insert(indicators).values([
      { id: indOld, type: 'domain', value: 'old.example', machineId: machine, ownerEmail: 'jane@example.com', count: 1, firstSeenAt: old, lastSeenAt: old, samplePivots: [] },
      { id: indFresh, type: 'domain', value: 'fresh.example', machineId: machine, ownerEmail: 'jane@example.com', count: 1, firstSeenAt: fresh, lastSeenAt: fresh, samplePivots: [] },
    ]);
    await db.insert(ingestBatches).values([
      { batchId: batchOld, machineId: machine, sessionCount: 1, receivedAt: old },
      { batchId: batchFresh, machineId: machine, sessionCount: 1, receivedAt: fresh },
    ]);
  }, 30_000);

  afterAll(async () => {
    await db.delete(indicators).where(eq(indicators.machineId, machine));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, batchOld));
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, batchFresh));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(turns).where(eq(turns.sessionId, sid));
    await db.delete(sessions).where(eq(sessions.id, sid));
    await close?.();
  });

  it('prunes aged rows, keeps fresh ones and sessions, audit-logs the run', async () => {
    const stats = await runRetention(db, {
      actionDays: 90, turnDays: 90, decisionDays: 30, indicatorDays: 90, batchDays: 30,
    });
    expect(stats.actionsPruned).toBeGreaterThanOrEqual(1);
    expect(stats.turnsPruned).toBeGreaterThanOrEqual(1);
    expect(stats.indicatorsPruned).toBeGreaterThanOrEqual(1);
    expect(stats.batchesPruned).toBeGreaterThanOrEqual(1);
    const remaining = await db.select().from(actionEvents).where(eq(actionEvents.machineId, machine));
    expect(remaining).toHaveLength(1); // fresh survives
    const sess = await db.select().from(sessions).where(eq(sessions.id, sid));
    expect(sess).toHaveLength(1); // sessions are kept
    const inds = await db.select().from(indicators).where(eq(indicators.machineId, machine));
    expect(inds.map((i) => i.id)).toEqual([indFresh]);
    const batches = await db.select().from(ingestBatches).where(eq(ingestBatches.machineId, machine));
    expect(batches.map((b) => b.batchId)).toContain(batchFresh);
    expect(batches.map((b) => b.batchId)).not.toContain(batchOld);
    const audit = await db.select().from(auditLog).where(sql`${auditLog.action} = 'retention.run'`);
    expect(audit.length).toBeGreaterThanOrEqual(1);
  });

  it('caps per-table work in bounded batches and reports truncated tables', async () => {
    const capMachine = `m_ret_cap_${process.pid}`;
    const now = Date.now();
    const old = new Date(now - 200 * 86_400_000);
    await db.delete(actionEvents).where(eq(actionEvents.machineId, capMachine));
    for (let i = 0; i < 7; i++) {
      await db.insert(actionEvents).values({
        id: `evt_ret_cap_${process.pid}_${i}`, sessionId: `sess_ret_cap_${process.pid}`,
        seq: i, ts: old, toolName: 'Bash', kind: 'bash', toolClass: 'write',
        userEmail: 'jane@example.com', machineId: capMachine, agentId: 'opencode:build',
      });
    }
    try {
      const cfg = { actionDays: 90, turnDays: 90, decisionDays: 30, indicatorDays: 90, batchDays: 180 };
      const first = await runRetention(db, cfg, { batchSize: 2, maxRowsPerTable: 4, nowMs: now });
      expect(first.actionsPruned).toBeGreaterThanOrEqual(4);
      expect(first.truncatedTables).toContain('action_events');
      const mid = await db.select().from(actionEvents).where(eq(actionEvents.machineId, capMachine));
      expect(mid).toHaveLength(3);
      const second = await runRetention(db, cfg, { batchSize: 2, maxRowsPerTable: 10, nowMs: now });
      expect(second.actionsPruned).toBeGreaterThanOrEqual(3);
      const after = await db.select().from(actionEvents).where(eq(actionEvents.machineId, capMachine));
      expect(after).toHaveLength(0);
    } finally {
      await db.delete(actionEvents).where(eq(actionEvents.machineId, capMachine));
    }
  });
});

describe('export registry additions', () => {
  it('holds/reviews/posture datasets exist with declared columns', () => {
    for (const name of ['holds', 'access_reviews', 'posture']) {
      expect(DATASETS[name]).toBeDefined();
      expect(DATASETS[name]!.columns.length).toBeGreaterThan(3);
    }
    // Posture allowlist: only declared fields leave.
    const row = { machineId: 'm', score: 42, grade: 'C', credentials: 1, worldReadable: 0, agedOver30d: 0, inlineMcpSecrets: 0, remoteScriptHooks: 0, secretExtra: 'LEAK' };
    const out = toJson(DATASETS['posture']!, [row]);
    expect(out[0]).not.toHaveProperty('secretExtra');
    expect(out[0]?.['grade']).toBe('C');
  });
});
