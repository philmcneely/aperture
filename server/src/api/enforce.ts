/**
 * Enforcement control API + sensor policy bundle.
 *
 * GET  /api/v1/enforce/policy   sensor fetch: class rules + active
 *                               revocations + global halt (bearer)
 * POST /api/v1/enforce/revoke   admin: revoke an agent (or '*' = halt)
 * POST /api/v1/enforce/lift     admin: lift a revocation
 *
 * Every revoke/lift is audit-logged. The sensor applies revocations
 * mid-flight; lifting restores the next call.
 */
import { Hono } from 'hono';
import { randomUUID } from 'node:crypto';
import { and, eq, isNull } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { revocations, policyGrants } from '../db/schema6.js';
import { isSensor, requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { DEFAULT_POLICY } from '../policy/engine.js';
import { signBundle, canonicalTime } from '../policy/signing.js';
import type { SignableBundle } from '../policy/signing.js';
import { signCapability } from '../policy/capability.js';
import type { CapabilityClaims } from '../policy/capability.js';
import { renderCedarBundle } from '../policy/cedar.js';
import { sessionCapabilities } from '../db/schema10.js';
import { createHash } from 'node:crypto';
import { appendAudit } from '../audit/chain.js';

export interface EnforceApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** ML-DSA-65 policy-signing seed (vault/env). Unsigned when absent —
   * sensors with a policy key configured refuse unsigned bundles. */
  policySigningSeed?: Uint8Array;
  /** Host egress rules: pattern → allow|hold|block. Empty = no host
   * gating (class rules only); non-empty = unmatched hosts hold. */
  hostDecisions?: Record<string, string>;
}

export function enforceRoutes(opts: EnforceApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  // Sensor-facing bundle: the decision endpoint's authoritative input.
  app.get('/api/v1/enforce/policy', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!isSensor(p) && !requireRole(p, 'analyst')) return c.json({ error: 'sensor or analyst required' }, 403);
    const active = await db.select().from(revocations).where(eq(revocations.active, true)).limit(1000);
    const machineId = c.req.query('machine');
    const relevant = active.filter((r) => !r.machineId || !machineId || r.machineId === machineId);
    const classDecisions: Record<string, string> = {};
    for (const r of DEFAULT_POLICY.rules) {
      if (r.toolClass !== '*') classDecisions[r.toolClass] = r.decision;
    }
    // Approved-hold grants: time-boxed per-agent class overrides.
    const grants = await db.select().from(policyGrants).where(eq(policyGrants.active, true)).limit(500);
    const nowMs = Date.now();
    const liveGrants = grants
      .filter((g) => g.expiresAt.getTime() > nowMs)
      .map((g) => ({ agentId: g.agentId, toolClass: g.toolClass, expiresAt: canonicalTime(g.expiresAt.toISOString()) }));
    // Live session capabilities (plan E4): signed scopes the sensor
    // verifies locally; revoked ids ride the bundle for mid-flight kill.
    const caps = await db.select().from(sessionCapabilities).where(eq(sessionCapabilities.revoked, false)).limit(500);
    const liveCaps = caps
      .filter((cp) => cp.expiresAt.getTime() > nowMs && (!machineId || !cp.machineId || cp.machineId === machineId))
      .map((cp) => ({
        agentId: cp.agentId, sessionId: cp.sessionId,
        classes: cp.classes, hosts: cp.hosts,
        issuedAt: canonicalTime(cp.issuedAt.toISOString()),
        expiresAt: canonicalTime(cp.expiresAt.toISOString()),
        signature: cp.signature,
      }));
    const revokedCaps = (await db.select({ id: sessionCapabilities.id })
      .from(sessionCapabilities).where(eq(sessionCapabilities.revoked, true)).limit(500)).map((r) => r.id);
    const bundle: SignableBundle = {
      mode: 'enforce',
      classDecisions,
      hostDecisions: opts.hostDecisions ?? {},
      trifectaEscalation: DEFAULT_POLICY.trifectaEscalation,
      revokedAgents: relevant.filter((r) => r.agentId !== '*').map((r) => r.agentId).sort(),
      globalHalt: relevant.some((r) => r.agentId === '*'),
      grants: liveGrants,
      capabilities: liveCaps,
      revokedCapabilities: revokedCaps.sort(),
      ttlSeconds: 60, // short cadence: revocation stops the NEXT call
      issuedAt: canonicalTime(new Date().toISOString()),
    };
    const signature = opts.policySigningSeed
      ? signBundle(opts.policySigningSeed, bundle)
      : undefined;
    return c.json({ ...bundle, ...(signature ? { signature } : {}) });
  });

  // Cedar export (plan I): the same authoritative bundle rendered for
  // external L7 enforcement points. Analyst+ (policy is sensitive).
  app.get('/api/v1/enforce/policy/cedar', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const active = await db.select().from(revocations).where(eq(revocations.active, true)).limit(1000);
    const classDecisions: Record<string, string> = {};
    for (const r of DEFAULT_POLICY.rules) {
      if (r.toolClass !== '*') classDecisions[r.toolClass] = r.decision;
    }
    const grants = await db.select().from(policyGrants).where(eq(policyGrants.active, true)).limit(500);
    const nowMs = Date.now();
    const caps = await db.select().from(sessionCapabilities).where(eq(sessionCapabilities.revoked, false)).limit(500);
    const bundle: SignableBundle = {
      mode: 'enforce',
      classDecisions,
      hostDecisions: opts.hostDecisions ?? {},
      trifectaEscalation: DEFAULT_POLICY.trifectaEscalation,
      revokedAgents: active.filter((r) => r.agentId !== '*').map((r) => r.agentId).sort(),
      globalHalt: active.some((r) => r.agentId === '*'),
      grants: grants.filter((g) => g.expiresAt.getTime() > nowMs)
        .map((g) => ({ agentId: g.agentId, toolClass: g.toolClass, expiresAt: canonicalTime(g.expiresAt.toISOString()) })),
      capabilities: caps.filter((cp) => cp.expiresAt.getTime() > nowMs).map((cp) => ({
        agentId: cp.agentId, sessionId: cp.sessionId, classes: cp.classes, hosts: cp.hosts,
        issuedAt: canonicalTime(cp.issuedAt.toISOString()),
        expiresAt: canonicalTime(cp.expiresAt.toISOString()), signature: cp.signature,
      })),
      ttlSeconds: 60,
      issuedAt: canonicalTime(new Date().toISOString()),
    };
    return c.text(renderCedarBundle(bundle), 200, { 'Content-Type': 'text/plain; charset=utf-8' });
  });

  // ── session capabilities (plan E4) ─────────────────────────────────
  // Mint: human admin only. The signed token bounds ONE session of ONE
  // agent; class rules and kill switches still apply on top.
  app.post('/api/v1/enforce/capabilities', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    if (!opts.policySigningSeed) return c.json({ error: 'capability signing not configured (APERTURE_POLICY_SIGNING_SEED)' }, 503);
    const body = (await c.req.json().catch(() => ({}))) as {
      agentId?: string; sessionId?: string; machineId?: string;
      classes?: string[]; hosts?: string[]; ttlMinutes?: number;
    };
    if (!body.agentId || !body.sessionId) return c.json({ error: 'agentId and sessionId required' }, 422);
    const classes = [...new Set(body.classes ?? [])].filter((x) => typeof x === 'string' && x.length > 0 && x.length <= 50).slice(0, 10).sort();
    const hosts = [...new Set(body.hosts ?? [])].filter((x) => typeof x === 'string' && x.length > 0 && x.length <= 253).slice(0, 50).sort();
    if (classes.length === 0) return c.json({ error: 'classes required (a capability must bound something)' }, 422);
    const ttlMin = Math.min(Math.max(body.ttlMinutes ?? 60, 1), 24 * 60);
    const now = new Date();
    const claims: CapabilityClaims = {
      agentId: body.agentId.slice(0, 200),
      sessionId: body.sessionId.slice(0, 200),
      classes, hosts,
      issuedAt: canonicalTime(now.toISOString()),
      expiresAt: canonicalTime(new Date(now.getTime() + ttlMin * 60_000).toISOString()),
    };
    const signed = signCapability(opts.policySigningSeed, claims);
    const id = 'cap_' + createHash('sha256')
      .update(`${claims.agentId}|${claims.sessionId}|${claims.issuedAt}`)
      .digest('hex').slice(0, 32);
    await db.insert(sessionCapabilities).values({
      id, agentId: claims.agentId, sessionId: claims.sessionId,
      machineId: body.machineId?.slice(0, 200) ?? null,
      classes: claims.classes, hosts: claims.hosts,
      signature: signed.signature, issuedBy: p.email,
      issuedAt: new Date(claims.issuedAt), expiresAt: new Date(claims.expiresAt),
    }).onConflictDoNothing();
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'capability.mint', target: id,
      detail: { agentId: claims.agentId, sessionId: claims.sessionId, classes, hosts, ttlMin },
    });
    return c.json({ id, ...signed, note: 'scope narrows authority — class rules and kill switches still apply' });
  });

  app.get('/api/v1/enforce/capabilities', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db.select().from(sessionCapabilities).limit(200);
    return c.json({ capabilities: rows });
  });

  app.post('/api/v1/enforce/capabilities/:id/revoke', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const id = c.req.param('id');
    const rows = await db.update(sessionCapabilities)
      .set({ revoked: true })
      .where(and(eq(sessionCapabilities.id, id), eq(sessionCapabilities.revoked, false)))
      .returning({ id: sessionCapabilities.id });
    if (rows.length === 0) return c.json({ error: 'not found or already revoked' }, 404);
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'capability.revoke', target: id,
    });
    return c.json({ id, revoked: true });
  });

  app.get('/api/v1/enforce/revocations', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const rows = await db.select().from(revocations).where(eq(revocations.active, true)).limit(200);
    return c.json({ revocations: rows });
  });

  // Live decision reports from sensor enforcement endpoints (STEP_UP
  // loop, plan E5). Sensor or human tokens accepted; metadata only.
  // Each report becomes a policy_decisions row keyed by a stable hash
  // so re-reports dedup; holds are created on the governance tick.
  app.post('/api/v1/enforce/decisions', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      machineId?: string;
      decisions?: { agentId?: string; toolName?: string; toolClass?: string; decision?: string; rule?: string; targetHost?: string; ts?: string }[];
    };
    if (!body.machineId || !Array.isArray(body.decisions)) {
      return c.json({ error: 'machineId and decisions required' }, 422);
    }
    const { policyDecisions } = await import('../db/schema3.js');
    const { createHash } = await import('node:crypto');
    let accepted = 0;
    for (const d of body.decisions.slice(0, 200)) {
      if (!d.agentId || !d.toolName || !d.decision || !d.rule) continue;
      if (!['allow', 'hold', 'block'].includes(d.decision)) continue;
      const ts = d.ts ? new Date(d.ts) : new Date();
      if (Number.isNaN(ts.getTime())) continue;
      const id = 'ed_' + createHash('sha256')
        .update(`${body.machineId}|${d.agentId}|${d.toolName}|${d.rule}|${ts.toISOString()}`)
        .digest('hex').slice(0, 32);
      await db.insert(policyDecisions).values({
        id,
        eventId: id,
        sessionId: `enforce:${body.machineId}`,
        agentId: d.agentId.slice(0, 200),
        machineId: body.machineId.slice(0, 200),
        toolName: d.toolName.slice(0, 200),
        toolClass: (d.toolClass ?? 'write').slice(0, 50),
        mode: 'enforce',
        decision: d.decision,
        rule: d.rule.slice(0, 200),
        riskSignals: d.targetHost ? [`egress:${d.targetHost.slice(0, 200)}`] : null,
        ts,
      }).onConflictDoNothing();
      accepted++;
    }
    return c.json({ accepted });
  });

  app.post('/api/v1/enforce/revoke', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { agentId?: string; machineId?: string; reason?: string };
    if (!body.agentId) return c.json({ error: 'agentId required (use * for global halt)' }, 422);
    const id = 'rev_' + randomUUID().replace(/-/g, '').slice(0, 24);
    await db.insert(revocations).values({
      id,
      agentId: body.agentId,
      machineId: body.machineId ?? null,
      reason: body.reason ?? 'manual revocation',
      revokedBy: p.email,
    }).onConflictDoUpdate({
      target: revocations.id,
      set: { active: true, liftedAt: null, reason: body.reason ?? 'manual revocation', revokedBy: p.email },
    });
    await appendAudit(db, {
      id: randomUUID(), actor: p.email,
      action: body.agentId === '*' ? 'enforce.halt' : 'enforce.revoke',
      target: id, detail: { agentId: body.agentId, machineId: body.machineId ?? null },
    });
    return c.json({ id, agentId: body.agentId, active: true });
  });

  app.post('/api/v1/enforce/lift', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'admin required' }, 403);
    const body = (await c.req.json().catch(() => ({}))) as { id?: string };
    if (!body.id) return c.json({ error: 'id required' }, 422);
    const rows = await db.update(revocations)
      .set({ active: false, liftedAt: new Date() })
      .where(and(eq(revocations.id, body.id), eq(revocations.active, true)))
      .returning({ id: revocations.id, agentId: revocations.agentId });
    if (rows.length === 0) return c.json({ error: 'not found or already lifted' }, 404);
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'enforce.lift', target: body.id,
      detail: { agentId: rows[0]!.agentId },
    });
    return c.json({ id: body.id, active: false });
  });

  void isNull;
  return app;
}
