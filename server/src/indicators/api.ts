/**
 * Indicators API — read-only derived observables with bounded sample pivots.
 * Viewers are row-scoped to their own owner email; analysts/admins can
 * filter fleet-wide. Keyset pagination matches the browse surfaces.
 */
import { Hono } from 'hono';
import { and, desc, eq, gte, lt, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { indicators } from '../db/schema13.js';
import { scopedEmail } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { intParam } from '../api/params.js';
import { afterCursor, cursorIsValid, decodeCursor, parseDateRange, renderPage } from '../api/pagination.js';

const TYPES = new Set(['domain', 'url', 'ipv4', 'ipv6', 'email', 'hash']);

export interface IndicatorsApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function indicatorRoutes(opts: IndicatorsApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;

  app.get('/api/v1/indicators', async (c) => {
    const p = await opts.authenticate(c.req.header('Authorization') ?? '');
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const limit = intParam(c.req.query('limit'), 100, 1, 500);
    const rawCursor = c.req.query('after');
    if (!cursorIsValid(rawCursor)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(rawCursor);
    const type = c.req.query('type');
    if (type && !TYPES.has(type)) return c.json({ error: 'invalid indicator type' }, 422);
    const machine = c.req.query('machine');
    const value = c.req.query('value');
    const session = c.req.query('session');
    const agent = c.req.query('agent');
    const user = scopedEmail(p, c.req.query('user'));
    const range = parseDateRange(c.req.query('from'), c.req.query('to'));
    if (!range.ok) return c.json({ error: 'invalid date range' }, 422);

    let q = db.select().from(indicators).$dynamic();
    const conditions = [];
    if (type) conditions.push(eq(indicators.type, type));
    if (machine) conditions.push(eq(indicators.machineId, machine));
    if (user) conditions.push(eq(indicators.ownerEmail, user));
    if (value) {
      conditions.push(sql`position(${value.toLowerCase()} in lower(${indicators.value})) > 0`);
    }
    if (session) {
      conditions.push(sql`EXISTS (
        SELECT 1 FROM jsonb_array_elements(${indicators.samplePivots}) AS p
        WHERE p->>'sessionId' = ${session}
      )`);
    }
    if (agent) {
      conditions.push(sql`EXISTS (
        SELECT 1 FROM jsonb_array_elements(${indicators.samplePivots}) AS p
        WHERE p->>'agentId' = ${agent} OR p->>'subAgentId' = ${agent}
      )`);
    }
    if (range.from) conditions.push(gte(indicators.lastSeenAt, range.from));
    if (range.before) conditions.push(lt(indicators.lastSeenAt, range.before));
    if (cursor) conditions.push(afterCursor(indicators.lastSeenAt, indicators.id, cursor));
    if (conditions.length > 0) q = q.where(and(...conditions));
    const fetched = await q
      .orderBy(desc(indicators.lastSeenAt), desc(indicators.id))
      .limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.lastSeenAt, (r) => r.id);
    return c.json({ indicators: page.rows, nextCursor: page.nextCursor });
  });

  return app;
}
