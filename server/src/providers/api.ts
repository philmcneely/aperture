/**
 * Provider billing API: sync trigger, billed-spend reads, and
 * reconciliation against device-estimated usage (compare, never sum).
 */
import { Hono } from 'hono';
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { providerSpend, providerSyncRuns } from '../db/schema7.js';
import { turns, sessions } from '../db/schema.js';
import { syncProvider } from './billing.js';
import { intParam } from '../api/params.js';
import { requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';

export interface ProvidersApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function providersRoutes(opts: ProvidersApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.post('/api/v1/providers/sync', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'human admin required' }, 403);
    const results = await Promise.all([
      syncProvider(db, 'anthropic'),
      syncProvider(db, 'openai'),
    ]);
    return c.json({ results });
  });

  app.get('/api/v1/providers/spend', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (p.role === 'viewer') return c.json({ error: 'analyst required' }, 403);
    const days = intParam(c.req.query('days'), 30, 1, 365);
    const since = new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
    const rows = await db.select().from(providerSpend)
      .where(sql`${providerSpend.day} >= ${since}`)
      .orderBy(sql`${providerSpend.day} DESC`)
      .limit(2000);
    const byProvider: Record<string, number> = {};
    for (const r of rows) byProvider[r.provider] = (byProvider[r.provider] ?? 0) + r.costUsd;
    return c.json({ days, byProvider, rows });
  });

  app.get('/api/v1/providers/syncs', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db.select().from(providerSyncRuns)
      .orderBy(sql`${providerSyncRuns.startedAt} DESC`).limit(50);
    return c.json({ syncs: rows });
  });

  /**
   * Reconciliation: billed (provider plane) vs device-estimated token
   * totals per provider per day. The two planes are COMPARED, never
   * summed — device estimates lack pricing for many surfaces and billed
   * spend includes non-device usage.
   */
  app.get('/api/v1/providers/reconciliation', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const days = intParam(c.req.query('days'), 7, 1, 90);
    const since = new Date(Date.now() - days * 86_400_000);
    const sinceDay = since.toISOString().slice(0, 10);

    const billed = await db
      .select({
        provider: providerSpend.provider,
        day: providerSpend.day,
        costUsd: sql<number>`sum(${providerSpend.costUsd})`,
        inputTokens: sql<number>`sum(${providerSpend.inputTokens})::bigint`,
        outputTokens: sql<number>`sum(${providerSpend.outputTokens})::bigint`,
      })
      .from(providerSpend)
      .where(sql`${providerSpend.day} >= ${sinceDay}`)
      .groupBy(providerSpend.provider, providerSpend.day);

    // Device plane: turns joined to sessions for the provider attribution.
    const device = await db
      .select({
        provider: turns.modelProvider,
        day: sql<string>`to_char(${turns.ts} AT TIME ZONE 'UTC', 'YYYY-MM-DD')`,
        inputTokens: sql<number>`sum(${turns.inputTokens})::bigint`,
        outputTokens: sql<number>`sum(${turns.outputTokens})::bigint`,
      })
      .from(turns)
      .innerJoin(sessions, sql`${sessions.id} = ${turns.sessionId}`)
      .where(sql`${turns.ts} >= ${since.toISOString()}`)
      .groupBy(turns.modelProvider, sql`to_char(${turns.ts} AT TIME ZONE 'UTC', 'YYYY-MM-DD')`);

    const deviceByKey = new Map(device.map((d) => [`${d.provider}|${d.day}`, d]));
    const rows = billed.map((b) => {
      const d = deviceByKey.get(`${b.provider}|${b.day}`);
      const billedTotal = Number(b.inputTokens) + Number(b.outputTokens);
      const deviceTotal = d ? Number(d.inputTokens) + Number(d.outputTokens) : 0;
      return {
        provider: b.provider,
        day: b.day,
        billedCostUsd: Number(b.costUsd),
        billedTokens: billedTotal,
        deviceTokens: deviceTotal,
        // Coverage: how much of billed token volume the device plane saw.
        coverage: billedTotal > 0 ? Math.min(1, deviceTotal / billedTotal) : null,
      };
    });
    return c.json({ days, rows, note: 'planes are compared, never summed; device coverage < 1 is expected (server-side usage, uninstrumented surfaces)' });
  });

  return app;
}
