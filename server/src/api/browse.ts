/**
 * Browsable high-volume reads: sessions and actions with opaque keyset
 * cursors, class filtering for actions. Split out of serve.ts so the
 * page contract is unit-tested rather than only exercised in docker.
 */
import { Hono } from 'hono';
import { and, desc, eq, gte, lt } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { sessions, actionEvents } from '../db/schema.js';
import { intParam } from './params.js';
import { afterCursor, cursorIsValid, decodeCursor, renderPage, parseDateRange } from './pagination.js';
import { scopedEmail } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';

export interface BrowseApiOptions {
  db: Db;
  authenticate: (header: string) => Promise<Principal | null>;
}

export function browseRoutes(opts: BrowseApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = async (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.get('/api/v1/sessions', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const limit = intParam(c.req.query('limit'), 50, 1, 200);
    const raw = c.req.query('after');
    if (!cursorIsValid(raw)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(raw);
    const machineId = c.req.query('machine');
    const tool = c.req.query('tool');
    // Viewers are pinned to their own email regardless of the query;
    // analysts/admins may filter any user, sensors see fleet telemetry.
    const user = scopedEmail(p, c.req.query('user'));
    const range = parseDateRange(c.req.query('from'), c.req.query('to'));
    if (!range.ok) return c.json({ error: 'invalid date range' }, 422);
    let q = db.select().from(sessions).$dynamic();
    const conditions = [];
    if (machineId) conditions.push(eq(sessions.machineId, machineId));
    if (tool) conditions.push(eq(sessions.toolSlug, tool));
    if (user) conditions.push(eq(sessions.userEmail, user));
    if (range.from) conditions.push(gte(sessions.startedAt, range.from));
    if (range.before) conditions.push(lt(sessions.startedAt, range.before));
    if (cursor) conditions.push(afterCursor(sessions.startedAt, sessions.id, cursor));
    if (conditions.length > 0) q = q.where(and(...conditions));
    const fetched = await q.orderBy(desc(sessions.startedAt), desc(sessions.id)).limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.startedAt, (r) => r.id);
    return c.json({ sessions: page.rows, nextCursor: page.nextCursor });
  });

  app.get('/api/v1/actions', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const limit = intParam(c.req.query('limit'), 100, 1, 500);
    const raw = c.req.query('after');
    if (!cursorIsValid(raw)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(raw);
    const cls = c.req.query('class');
    const sessionId = c.req.query('session');
    const machineId = c.req.query('machine');
    const tool = c.req.query('tool');
    // Viewers are pinned to their own email regardless of the query;
    // analysts/admins may filter any user, sensors see fleet telemetry.
    const user = scopedEmail(p, c.req.query('user'));
    const range = parseDateRange(c.req.query('from'), c.req.query('to'));
    if (!range.ok) return c.json({ error: 'invalid date range' }, 422);
    let q = db.select().from(actionEvents).$dynamic();
    const conditions = [];
    if (cls) conditions.push(eq(actionEvents.toolClass, cls));
    if (machineId) conditions.push(eq(actionEvents.machineId, machineId));
    if (sessionId) conditions.push(eq(actionEvents.sessionId, sessionId));
    if (tool) conditions.push(eq(actionEvents.toolName, tool));
    if (user) conditions.push(eq(actionEvents.userEmail, user));
    if (range.from) conditions.push(gte(actionEvents.ts, range.from));
    if (range.before) conditions.push(lt(actionEvents.ts, range.before));
    if (cursor) conditions.push(afterCursor(actionEvents.ts, actionEvents.id, cursor));
    if (conditions.length > 0) q = q.where(and(...conditions));
    const fetched = await q
      .orderBy(desc(actionEvents.ts), desc(actionEvents.id))
      .limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.ts, (r) => r.id);
    return c.json({ actions: page.rows, nextCursor: page.nextCursor });
  });

  return app;
}
