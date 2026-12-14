/**
 * Trend aggregates (plan K): daily series for the dashboard sparklines.
 * Two small read-only endpoints — actions/findings per day and billed
 * spend per day. Bounded windows; no new storage.
 */
import { Hono } from 'hono';
import { sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { actionEvents } from '../db/schema.js';
import { findings } from '../db/schema2.js';
import { providerSpend } from '../db/schema7.js';
import { intParam } from './params.js';
import type { Principal } from '../auth/auth.js';

export interface TrendsApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export interface DayPoint {
  day: string;
  count: number;
}

export function trendsRoutes(opts: TrendsApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  // Daily action volume + new findings (first_seen) over the window.
  app.get('/api/v1/trends/activity', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const days = intParam(c.req.query('days'), 30, 1, 90);
    const actions = await db.execute(sql`
      SELECT to_char(date_trunc('day', ts AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
             count(*)::int AS count
      FROM action_events
      WHERE ts > now() - (${days} || ' days')::interval
      GROUP BY 1 ORDER BY 1`);
    const newFindings = await db.execute(sql`
      SELECT to_char(date_trunc('day', first_seen_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
             count(*)::int AS count
      FROM findings
      WHERE first_seen_at > now() - (${days} || ' days')::interval
      GROUP BY 1 ORDER BY 1`);
    return c.json({
      days,
      actions: (actions as unknown as DayPoint[]),
      newFindings: (newFindings as unknown as DayPoint[]),
    });
  });

  // Daily billed spend (provider plane — never summed with device
  // estimates; this is the billed plane only).
  app.get('/api/v1/trends/spend', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const days = intParam(c.req.query('days'), 30, 1, 90);
    const rows = await db
      .select({
        day: providerSpend.day,
        costUsd: sql<number>`sum(${providerSpend.costUsd})`,
      })
      .from(providerSpend)
      .where(sql`${providerSpend.day} >= to_char(now() - (${days} || ' days')::interval, 'YYYY-MM-DD')`)
      .groupBy(providerSpend.day)
      .orderBy(providerSpend.day);
    return c.json({ days, spend: rows.map((r) => ({ day: r.day, costUsd: Number(r.costUsd) })) });
  });

  void actionEvents;
  void findings;
  return app;
}
