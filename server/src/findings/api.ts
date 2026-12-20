/**
 * Phase-2 API: agents / Agent 360 / findings lifecycle / graph refresh.
 *
 * Auth: bearer token (admin token for mutations). Every lifecycle action
 * is audit-logged with the actor. Findings are leads for a human — the
 * API records decisions, it never auto-resolves.
 */
import { Hono } from 'hono';
import { and, desc, eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { findings, auditLog } from '../db/schema2.js';
import { agents } from '../db/schema2.js';
import { runDetections, transitionFinding } from './engine.js';
import { rebuildIdentityGraph, agent360 } from './identity.js';
import { requireRole, scopedEmail } from '../auth/auth.js';
import { intParam } from '../api/params.js';
import { afterCursor, cursorIsValid, decodeCursor, renderPage } from '../api/pagination.js';
import type { Principal } from '../auth/auth.js';

export interface FindingsApiOptions {
  db: Db;
  tokens: Set<string>;
  /** Resolve user tokens to principals; mutations require a HUMAN
   * analyst+ (sensor tokens are machine credentials, never deciders). */
  authenticate?: (bearer: string) => Promise<Principal | null>;
}

export function findingsRoutes(opts: FindingsApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;

  const reader = async (auth: string | undefined): Promise<Principal | null> => {
    // Human dashboard tokens are first-class readers too. Machine
    // tokens still never satisfy the human mutation gate below.
    if (opts.authenticate && auth) {
      const p = await opts.authenticate(auth);
      if (p) return p;
    }
    const token = auth?.startsWith('Bearer ') ? auth.slice(7) : '';
    if (opts.tokens.has(token)) {
      return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
    }
    return null;
  };

  /** Mutation gate: human analyst+ only. Sensor tokens fail closed. */
  const humanAnalyst = async (auth: string | undefined): Promise<Principal | null> => {
    if (!opts.authenticate) return null;
    const p = await opts.authenticate(auth ?? '');
    if (!p || !requireRole(p, 'analyst')) return null;
    return p;
  };

  app.get('/api/v1/agents', async (c) => {
    const p = await reader(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const user = scopedEmail(p, c.req.query('user'));
    const rows = user
      ? await db.select().from(agents).where(eq(agents.ownerEmail, user)).orderBy(desc(agents.lastSeenAt)).limit(200)
      : await db.select().from(agents).orderBy(desc(agents.lastSeenAt)).limit(200);
    return c.json({ agents: rows });
  });

  app.get('/api/v1/agents/:id', async (c) => {
    const p = await reader(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const view = await agent360(db, c.req.param('id'));
    if (!view) return c.json({ error: 'not found' }, 404);
    if (p.role === 'viewer' && view.agent.ownerEmail !== p.email) return c.json({ error: 'not found' }, 404);
    return c.json(view);
  });

  app.get('/api/v1/findings', async (c) => {
    const p = await reader(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const limit = intParam(c.req.query('limit'), 200, 1, 500);
    const status = c.req.query('status');
    const severity = c.req.query('severity');
    const machineId = c.req.query('machine');
    const user = scopedEmail(p, c.req.query('user'));
    const rawCursor = c.req.query('after');
    if (!cursorIsValid(rawCursor)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(rawCursor);
    let q = db.select().from(findings).$dynamic();
    const conditions = [];
    if (status) conditions.push(eq(findings.status, status));
    if (severity) conditions.push(eq(findings.severity, severity));
    if (machineId) conditions.push(eq(findings.machineId, machineId));
    if (user) conditions.push(eq(findings.ownerEmail, user));
    if (cursor) conditions.push(afterCursor(findings.lastSeenAt, findings.id, cursor));
    if (conditions.length > 0) q = q.where(and(...conditions));
    const fetched = await q
      .orderBy(desc(findings.lastSeenAt), desc(findings.id))
      .limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.lastSeenAt, (r) => r.id);
    return c.json({ findings: page.rows, nextCursor: page.nextCursor });
  });

  // Bulk lifecycle actions for a selected page of findings. Same human
  // analyst gate + per-row state machine + audit chain as the single-id
  // route; partial failures are reported, never silently hidden.
  app.post('/api/v1/findings/bulk', async (c) => {
    const p = await humanAnalyst(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'human analyst required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { ids?: unknown; action?: unknown };
    if (!Array.isArray(body.ids) || body.ids.length === 0 || body.ids.length > 100 || !body.ids.every((x) => typeof x === 'string')) {
      return c.json({ error: 'ids must be 1–100 strings' }, 422);
    }
    if (!['acknowledge', 'resolve', 'ignore', 'reopen'].includes(String(body.action))) {
      return c.json({ error: 'invalid action' }, 422);
    }
    const action = String(body.action) as 'acknowledge' | 'resolve' | 'ignore' | 'reopen';
    const ids = [...new Set(body.ids as string[])];
    const failed: { id: string; error: string }[] = [];
    let processed = 0;
    for (const id of ids) {
      const result = await transitionFinding(db, id, action, p.email);
      if (result.ok) processed++;
      else failed.push({ id, error: result.error ?? 'failed' });
    }
    return c.json({ ok: failed.length === 0, processed, failed });
  });

  app.post('/api/v1/findings/:id/:action', async (c) => {
    // Lifecycle decisions are HUMAN actions: sensor tokens cannot
    // resolve their own findings. Actor is the verified principal.
    const p = await humanAnalyst(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'human analyst required' }, 403);
    const action = c.req.param('action') as 'acknowledge' | 'resolve' | 'ignore' | 'reopen';
    const result = await transitionFinding(db, c.req.param('id'), action, p.email);
    if (!result.ok) return c.json({ error: result.error }, result.error === 'not found' ? 404 : 409);
    return c.json(result);
  });

  app.post('/api/v1/graph/rebuild', async (c) => {
    const p = await humanAnalyst(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'human analyst required' }, 403);
    const identity = await rebuildIdentityGraph(db);
    const detections = await runDetections(db);
    return c.json({ identity, detections });
  });

  app.get('/api/v1/audit', async (c) => {
    const p = await humanAnalyst(c.req.header('Authorization'));
    if (!p) return c.json({ error: 'human analyst required' }, 403);
    const limit = intParam(c.req.query('limit'), 100, 1, 500);
    const rawCursor = c.req.query('after');
    if (!cursorIsValid(rawCursor)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(rawCursor);
    let q = db.select().from(auditLog).$dynamic();
    if (cursor) q = q.where(afterCursor(auditLog.ts, auditLog.id, cursor));
    const fetched = await q
      .orderBy(desc(auditLog.ts), desc(auditLog.id))
      .limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.ts, (r) => r.id);
    return c.json({ audit: page.rows, nextCursor: page.nextCursor });
  });

  return app;
}
