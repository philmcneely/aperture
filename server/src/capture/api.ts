/**
 * Capture API — opt-in sealed transcript upload + owner-scoped retrieval.
 *
 * POST /api/v1/capture          sensor uploads an ALREADY-SEALED blob
 *                               (seal-v1; server never sees plaintext)
 * GET  /api/v1/capture/:id      owner/admin retrieval; requires the
 *                               vault seed server-side; audit-logged
 *
 * The sensor seals on device with the capture PUBLIC key; the server
 * stores ciphertext + ledger only. Plaintext exists only transiently in
 * an authorized retrieval with the private seed.
 */
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { eq, and, inArray } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import type { Db } from '../db/client.js';
import { captureBlobs } from '../db/schema5.js';
import { sessions } from '../db/schema.js';
import { openSealed, ledgerId, sinkFor } from './sink.js';
import type { CaptureConfig } from './sink.js';
import type { Principal } from '../auth/auth.js';
import { requireRole } from '../auth/auth.js';
import { appendAudit } from '../audit/chain.js';

export interface CaptureApiOptions {
  db: Db;
  cfg: CaptureConfig;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** Vault-provided seed for retrieval (undefined ⇒ retrieval disabled). */
  retrievalSeed?: Uint8Array;
}

export function captureRoutes(opts: CaptureApiOptions): Hono {
  const app = new Hono();
  const { db, cfg } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.post('/api/v1/capture', bodyLimit({ maxSize: 64 * 1024 * 1024 }), async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!cfg.publicKey) return c.json({ error: 'capture disabled (fail closed)' }, 503);
    const sessionId = c.req.header('X-Aperture-Session-Id') ?? '';
    const kind = c.req.header('X-Aperture-Capture-Kind') ?? 'transcript';
    if (!sessionId || !['transcript', 'config_snapshot'].includes(kind)) {
      return c.json({ error: 'session id + valid kind required' }, 422);
    }
    const blob = new Uint8Array(await c.req.arrayBuffer());
    // Seal-v1 sanity: magic + minimum length. The server CANNOT open it
    // (no private key here) — that is the point.
    if (blob.length < 1600 || blob[0] !== 0x41 || blob[1] !== 0x50 || blob[2] !== 0x52 || blob[3] !== 0x31) {
      return c.json({ error: 'not a seal-v1 blob — plaintext capture is never accepted' }, 422);
    }
    // Ownership: the session must belong to the uploader (or admin).
    const [sess] = await db.select().from(sessions).where(eq(sessions.id, sessionId)).limit(1);
    if (!sess) return c.json({ error: 'unknown session' }, 404);
    if (p.role !== 'admin' && sess.userEmail !== p.email && p.userId !== 'sensor-token') {
      return c.json({ error: 'not your session' }, 403);
    }
    const id = ledgerId(sessionId, kind);
    const locator = await sinkFor(cfg).put(id, blob);
    await db.insert(captureBlobs).values({
      id, sessionId, machineId: sess.machineId, kind, locator,
      keyId: cfg.keyId, bytes: blob.length,
    }).onConflictDoUpdate({
      target: captureBlobs.id,
      set: { locator, bytes: blob.length, keyId: cfg.keyId },
    });
    return c.json({ id, bytes: blob.length, sealed: true });
  });

  app.get('/api/v1/capture/:id', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!opts.retrievalSeed) return c.json({ error: 'retrieval disabled: no vault seed configured' }, 503);
    const [row] = await db.select().from(captureBlobs).where(eq(captureBlobs.id, c.req.param('id'))).limit(1);
    if (!row) return c.json({ error: 'not found' }, 404);
    const [sess] = await db.select().from(sessions).where(eq(sessions.id, row.sessionId)).limit(1);
    if (!requireRole(p, 'admin') && sess?.userEmail !== p.email) {
      return c.json({ error: 'owner or admin required' }, 403);
    }
    let plain: Uint8Array;
    try {
      plain = await openSealed(cfg, opts.retrievalSeed, row.locator);
    } catch {
      return c.json({ error: 'unseal failed (wrong key?)' }, 500);
    }
    // Every retrieval is evidence — audit-logged with actor.
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'capture.retrieve', target: row.id,
      detail: { sessionId: row.sessionId, kind: row.kind },
    });
    return c.body(Buffer.from(plain), 200, { 'Content-Type': 'application/octet-stream' });
  });

  app.get('/api/v1/capture', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const sessionId = c.req.query('session');
    let q = db.select({
      id: captureBlobs.id, sessionId: captureBlobs.sessionId, kind: captureBlobs.kind,
      keyId: captureBlobs.keyId, bytes: captureBlobs.bytes, createdAt: captureBlobs.createdAt,
    }).from(captureBlobs).$dynamic();
    const conditions = [];
    if (sessionId) conditions.push(eq(captureBlobs.sessionId, sessionId));
    if (p.role === 'viewer') {
      const owned = await db.select({ id: sessions.id }).from(sessions).where(eq(sessions.userEmail, p.email)).limit(1000);
      if (owned.length === 0) return c.json({ captures: [] });
      conditions.push(inArray(captureBlobs.sessionId, owned.map((s) => s.id)));
    }
    if (conditions.length > 0) q = q.where(and(...conditions));
    const rows = await q.limit(100);
    return c.json({ captures: rows }); // locators never listed
  });

  return app;
}
