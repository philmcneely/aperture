/**
 * Audit-chain API (plan E6): verification + signed checkpoints + export.
 *
 * GET  /api/v1/audit/verify      — recompute the hash chain (analyst+)
 * GET  /api/v1/audit/checkpoint  — latest ML-DSA-65 checkpoint (analyst+)
 * POST /api/v1/audit/checkpoint  — sign the current head (admin)
 * GET  /api/v1/audit/export      — full chain + checkpoint for offline
 *                                verification (analyst+; JSON)
 *
 * The export carries the checkpoint signature; anyone with the
 * operational public key can verify head integrity without trusting
 * this server.
 */
import { Hono } from 'hono';
import type { Db } from '../db/client.js';
import { auditLog } from '../db/schema2.js';
import { requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { verifyChain, checkpointChain, latestCheckpoint, listCheckpoints, verifyCheckpoint, getAuditChainId } from './chain.js';

export interface AuditApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** ML-DSA-65 operational seed (vault/env). Checkpointing disabled when absent. */
  signingSeed?: Uint8Array;
  /** Matching public key for self-verification of checkpoints. */
  publicKey?: Uint8Array;
}

export function auditRoutes(opts: AuditApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.get('/api/v1/audit/verify', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const result = await verifyChain(db);
    const chainId = await getAuditChainId(db);
    return c.json({ ...result, chainId });
  });

  app.get('/api/v1/audit/checkpoint', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const ckpt = await latestCheckpoint(db);
    if (!ckpt) return c.json({ checkpoint: null });
    const signatureValid = opts.publicKey ? verifyCheckpoint(opts.publicKey, ckpt) : null;
    return c.json({ checkpoint: ckpt, signatureValid });
  });

  app.post('/api/v1/audit/checkpoint', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    if (!opts.signingSeed) return c.json({ error: 'checkpoint signing not configured (APERTURE_AUDIT_SIGNING_SEED)' }, 503);
    const result = await checkpointChain(db, opts.signingSeed);
    if (!result) return c.json({ checkpoint: null, note: 'no new head to checkpoint (empty log or already checkpointed)' });
    return c.json(result);
  });

  app.get('/api/v1/audit/export', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db.select().from(auditLog).orderBy(auditLog.seq).limit(100_000);
    const ckpt = await latestCheckpoint(db);
    const checkpoints = await listCheckpoints(db);
    const chainId = await getAuditChainId(db);
    return c.json({
      format: 'aperture-audit-chain-v1',
      genesis: '0'.repeat(64),
      chainId,
      hash: 'sha256(prevHash + canonicalJSON({id,ts,actor,action,target,detail}))',
      entries: rows.map((r) => ({
        seq: r.seq, id: r.id, ts: r.ts.toISOString(), actor: r.actor,
        action: r.action, target: r.target, detail: r.detail ?? null,
        prevHash: r.prevHash, entryHash: r.entryHash,
      })),
      checkpoint: ckpt,
      checkpoints,
      note: 'legacy rows (pre-chain migration) carry null hashes and are excluded from chaining',
    });
  });

  return app;
}
