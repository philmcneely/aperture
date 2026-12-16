/**
 * Governance API: holds queue, decoys, access reviews.
 * Mutations require analyst+ (decisions) or admin (mint/plant);
 * every decision is audit-logged in the engine layer.
 */
import { Hono } from 'hono';
import { and, desc, eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { holds, decoys, accessReviews } from '../db/schema5.js';
import { createHolds, expireHolds, decideHold } from './holds.js';
import { mintDecoy, checkDecoyTouch } from './decoys.js';
import { openReviewCycle, attestReview } from './reviews.js';
import { requireRole, isSensor } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import type { AlertSink } from '../alerts/alerts.js';

export interface GovernanceOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  sink?: AlertSink;
}

export function governanceRoutes(opts: GovernanceOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  // ── holds ───────────────────────────────────────────────────────────
  app.get('/api/v1/holds', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const status = c.req.query('status') ?? 'pending';
    // Analysts/admins see the team queue; viewers see only holds routed
    // to their own identity. Sensor credentials retain fleet read access.
    const rows = p.role === 'viewer'
      ? await db.select().from(holds).where(and(eq(holds.status, status), eq(holds.ownerEmail, p.email))).orderBy(desc(holds.createdAt)).limit(200)
      : await db.select().from(holds).where(eq(holds.status, status)).orderBy(desc(holds.createdAt)).limit(200);
    return c.json({ holds: rows });
  });

  app.post('/api/v1/holds/refresh', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const expired = await expireHolds(db);
    const stats = await createHolds(db, opts.sink);
    return c.json({ ...stats, expired });
  });

  app.post('/api/v1/holds/:id/decide', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { decision?: string };
    if (body.decision !== 'approve' && body.decision !== 'deny') {
      return c.json({ error: 'decision must be approve|deny' }, 422);
    }
    const result = await decideHold(db, c.req.param('id'), body.decision, p.email);
    if (!result.ok) return c.json({ error: result.error }, result.error === 'not found' ? 404 : 409);
    return c.json(result);
  });

  // ── decoys ──────────────────────────────────────────────────────────
  app.post('/api/v1/decoys', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { machineId?: string; path?: string };
    if (!body.machineId || !body.path) return c.json({ error: 'machineId and path required' }, 422);
    const minted = await mintDecoy(db, body.machineId, body.path, p.email);
    // Value shown ONCE — plant it on the endpoint, never store it here.
    return c.json({ id: minted.id, value: minted.value, note: 'plant now — only the fingerprint is kept' });
  });

  app.get('/api/v1/decoys', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db
      .select({ id: decoys.id, machineId: decoys.machineId, path: decoys.path, pattern: decoys.pattern, plantedAt: decoys.plantedAt, touchedAt: decoys.touchedAt, active: decoys.active })
      .from(decoys).limit(200);
    return c.json({ decoys: rows }); // fingerprints/values never listed
  });

  app.post('/api/v1/decoys/check', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { fingerprint?: string; machineId?: string; path?: string };
    if (!body.fingerprint || !body.machineId) return c.json({ error: 'fingerprint and machineId required' }, 422);
    const result = await checkDecoyTouch(db, body.fingerprint, body.machineId, body.path ?? '');
    return c.json(result);
  });

  // ── access reviews ──────────────────────────────────────────────────
  app.get('/api/v1/reviews', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const status = c.req.query('status');
    const q = db.select().from(accessReviews).$dynamic();
    const rows = status
      ? await q.where(eq(accessReviews.status, status)).orderBy(desc(accessReviews.createdAt)).limit(200)
      : await q.orderBy(desc(accessReviews.createdAt)).limit(200);
    // Viewers see only their own reviews.
    const visible = p.role === 'viewer' ? rows.filter((r) => r.ownerEmail === p.email) : rows;
    return c.json({ reviews: visible });
  });

  app.post('/api/v1/reviews/open', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { days?: number };
    const days = Math.min(Math.max(body.days ?? 30, 1), 90);
    const end = new Date();
    const start = new Date(end.getTime() - days * 86_400_000);
    const created = await openReviewCycle(db, start, end);
    return c.json({ created, periodStart: start.toISOString(), periodEnd: end.toISOString() });
  });

  app.post('/api/v1/reviews/:id/attest', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { decision?: string };
    if (body.decision !== 'attest' && body.decision !== 'revoke') {
      return c.json({ error: 'decision must be attest|revoke' }, 422);
    }
    const [row] = await db.select().from(accessReviews).where(eq(accessReviews.id, c.req.param('id'))).limit(1);
    if (!row) return c.json({ error: 'not found' }, 404);
    // Owners attest their own; human admins may attest any. Sensor
    // tokens never attest (machine credentials are not accountable owners).
    if (!requireRole(p, 'admin') && (isSensor(p) || row.ownerEmail !== p.email)) {
      return c.json({ error: 'owner or admin required' }, 403);
    }
    const result = await attestReview(db, c.req.param('id'), body.decision, p.email);
    if (!result.ok) return c.json({ error: result.error }, 409);
    return c.json(result);
  });

  return app;
}
