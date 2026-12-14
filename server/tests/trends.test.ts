/**
 * Trend aggregates (plan K): daily activity + spend series.
 * Fixture-scoped: rows tagged with a unique machine; assertions filter
 * to our days/rows where the shared DB permits.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { trendsRoutes } from '../src/api/trends.js';
import { actionEvents, sessions } from '../src/db/schema.js';
import { providerSpend } from '../src/db/schema7.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('trend aggregates', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_trend_${process.pid}`;
  const sessId = `sess_trend_${process.pid}`;
  const provider = `trendprov${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await db.delete(providerSpend).where(eq(providerSpend.provider, provider));
    await db.insert(sessions).values({
      id: sessId, externalSessionId: 'ext-trend', toolSlug: 'x', agentId: 'x',
      userEmail: 'o@corp.example.com', machineId: machine, hostname: 'fx',
      startedAt: new Date(),
    });
    // Two actions today, one 3 days ago.
    const now = new Date();
    const old = new Date(now.getTime() - 3 * 86_400_000);
    for (const [i, ts] of [now, now, old].entries()) {
      await db.insert(actionEvents).values({
        id: `evt_trend_${process.pid}_${i}`, sessionId: sessId, seq: i + 1, ts,
        toolName: 'Bash', kind: 'tool_call', toolClass: 'write',
        agentId: 'x', machineId: machine, userEmail: 'o@corp.example.com',
      });
    }
    const day = (d: Date) => d.toISOString().slice(0, 10);
    await db.insert(providerSpend).values([
      { id: `spend_trend_${process.pid}_1`, provider, day: day(now), costUsd: 1.5, model: 'm' },
      { id: `spend_trend_${process.pid}_2`, provider, day: day(old), costUsd: 2.25, model: 'm' },
    ]);
  }, 30_000);

  afterAll(async () => {
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await db.delete(providerSpend).where(eq(providerSpend.provider, provider));
    await close?.();
  });

  function app() {
    return trendsRoutes({
      db,
      authenticate: async (h) => (h === 'Bearer tok' ? { userId: 'u', email: 'u@example.com', role: 'analyst' as const } : null),
    });
  }

  it('activity series buckets actions by UTC day; auth required', async () => {
    const a = app();
    expect((await a.request('/api/v1/trends/activity')).status).toBe(401);
    const res = await a.request('/api/v1/trends/activity?days=7', { headers: { Authorization: 'Bearer tok' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { days: number; actions: { day: string; count: number }[]; newFindings: unknown[] };
    expect(body.days).toBe(7);
    const today = new Date().toISOString().slice(0, 10);
    const todayPoint = body.actions.find((p) => p.day === today);
    expect(todayPoint?.count).toBeGreaterThanOrEqual(2);
    // Days are sorted ascending.
    const days = body.actions.map((p) => p.day);
    expect([...days].sort()).toEqual(days);
  });

  it('spend series sums per day within the window', async () => {
    const res = await app().request('/api/v1/trends/spend?days=7', { headers: { Authorization: 'Bearer tok' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { spend: { day: string; costUsd: number }[] };
    const total = body.spend.reduce((n, p) => n + p.costUsd, 0);
    expect(total).toBeGreaterThanOrEqual(3.75); // our two rows at minimum
  });

  it('window is clamped (days=0 → min 1, days=999 → 90, absent → 30)', async () => {
    const a = app();
    const r0 = await a.request('/api/v1/trends/activity?days=0', { headers: { Authorization: 'Bearer tok' } });
    expect(((await r0.json()) as { days: number }).days).toBe(1);
    const r1 = await a.request('/api/v1/trends/activity', { headers: { Authorization: 'Bearer tok' } });
    expect(((await r1.json()) as { days: number }).days).toBe(30);
    const r2 = await a.request('/api/v1/trends/activity?days=999', { headers: { Authorization: 'Bearer tok' } });
    expect(((await r2.json()) as { days: number }).days).toBe(90);
  });

});
