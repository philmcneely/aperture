/**
 * STEP_UP loop (plan E5) + signed bundles + decision reports.
 * Fixture-scoped: unique machine/agent ids, cleanup before+after.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, inArray } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { enforceRoutes } from '../src/api/enforce.js';
import { governanceRoutes } from '../src/governance/api.js';
import { policyDecisions } from '../src/db/schema3.js';
import { holds } from '../src/db/schema5.js';
import { policyGrants } from '../src/db/schema6.js';
import { agents } from '../src/db/schema2.js';
import { createHolds } from '../src/governance/holds.js';
import { memorySink } from '../src/alerts/alerts.js';
import { generateSignKey, verify } from '../src/crypto/sign.js';
import { canonicalBundleBytes } from '../src/policy/signing.js';
import type { SignableBundle } from '../src/policy/signing.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('STEP_UP + signed policy bundles', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_stepup_${process.pid}`;
  const agent = `stepup-agent-${process.pid}`;
  const kp = generateSignKey(65);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(holds).where(eq(holds.machineId, machine));
    await db.delete(policyDecisions).where(eq(policyDecisions.machineId, machine));
    await db.delete(agents).where(eq(agents.agentId, agent));
    await db.insert(agents).values({
      id: `agent_stepup_${process.pid}`, agentId: agent, toolSlug: 'claude-code',
      machineId: machine, hostname: 'fx', ownerEmail: 'owner@corp.example.com',
    });
  }, 30_000);

  afterAll(async () => {
    const grantIds = (await db.select({ id: holds.id }).from(holds).where(eq(holds.machineId, machine))).map((h) => `grant_${h.id}`);
    if (grantIds.length) await db.delete(policyGrants).where(inArray(policyGrants.id, grantIds));
    await db.delete(holds).where(eq(holds.machineId, machine));
    await db.delete(policyDecisions).where(eq(policyDecisions.machineId, machine));
    await db.delete(agents).where(eq(agents.agentId, agent));
    await close?.();
  });

  function app(seed?: Uint8Array, hostDecisions?: Record<string, string>) {
    const authenticate = async (h: string) => {
      if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' as const };
      if (h === 'Bearer sensor') return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin' as const, kind: 'sensor' as const };
      return null;
    };
    const e = enforceRoutes({ db, authenticate, policySigningSeed: seed, hostDecisions });
    e.route('/', governanceRoutes({ db, authenticate }));
    return e;
  }

  it('bundle is ML-DSA-65 signed and verifies over canonical bytes', async () => {
    const res = await app(kp.privateSeed, { 'paste.rs': 'block' }).request('/api/v1/enforce/policy', {
      headers: { Authorization: 'Bearer sensor' },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as SignableBundle & { signature: string };
    expect(body.signature).toBeTruthy();
    expect(body.hostDecisions).toEqual({ 'paste.rs': 'block' });
    const ok = verify(65, kp.publicKey, canonicalBundleBytes(body), Uint8Array.from(Buffer.from(body.signature, 'base64')));
    expect(ok).toBe(true);
    // Tampering invalidates.
    const bad = verify(65, kp.publicKey, canonicalBundleBytes({ ...body, mode: 'off' }), Uint8Array.from(Buffer.from(body.signature, 'base64')));
    expect(bad).toBe(false);
  });

  it('unsigned when no seed configured (backward compat)', async () => {
    const res = await app().request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    const body = (await res.json()) as { signature?: string };
    expect(body.signature).toBeUndefined();
  });

  it('decision report → hold → approve → time-boxed grant → bundle carries it', async () => {
    const a = app(kp.privateSeed);
    const ts = new Date().toISOString();
    const report = await a.request('/api/v1/enforce/decisions', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        machineId: machine,
        decisions: [{
          agentId: agent, toolName: 'Bash', toolClass: 'network.egress',
          decision: 'hold', rule: 'egress:no-rule', targetHost: 'partner.example.com', ts,
        }],
      }),
    });
    expect(report.status).toBe(200);
    expect(((await report.json()) as { accepted: number }).accepted).toBe(1);

    // Re-report dedups (stable hash id).
    await a.request('/api/v1/enforce/decisions', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        machineId: machine,
        decisions: [{ agentId: agent, toolName: 'Bash', toolClass: 'network.egress', decision: 'hold', rule: 'egress:no-rule', ts }],
      }),
    });
    const rows = await db.select().from(policyDecisions).where(eq(policyDecisions.machineId, machine));
    expect(rows).toHaveLength(1);

    // Governance tick: hold created + alerted once, owner routed.
    // (Shared DB: other test files run createHolds concurrently and may
    // create our hold first — dedup is global by design. Assert on OUR
    // machine's rows; alert dedup is proven by the second tick below.)
    const sink = memorySink();
    await createHolds(db, sink);
    const myHolds = (await db.select().from(holds)).filter((h) => h.machineId === machine);
    expect(myHolds).toHaveLength(1);
    expect(myHolds[0]?.title).toContain('STEP_UP');
    expect(myHolds[0]?.ownerEmail).toBe('owner@corp.example.com');
    // Re-tick: never a second alert for THIS hold. Other files may
    // create their own holds concurrently and legitimately add alerts
    // to this local sink.
    const mineAlerts = (): number => sink.sent.filter((s) => s.includes('STEP_UP') && s.includes(agent)).length;
    const before = mineAlerts();
    await createHolds(db, sink);
    expect(mineAlerts()).toBe(before);

    // Human approves → grant scoped to agent+class, 4h.
    const decide = await a.request(`/api/v1/holds/${myHolds[0]!.id}/decide`, {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve' }),
    });
    expect(decide.status).toBe(200);
    const grants = await db.select().from(policyGrants).where(eq(policyGrants.agentId, agent));
    expect(grants).toHaveLength(1);
    expect(grants[0]?.toolClass).toBe('network.egress');
    const ttlH = (grants[0]!.expiresAt.getTime() - Date.now()) / 3_600_000;
    expect(ttlH).toBeGreaterThan(3.5);
    expect(ttlH).toBeLessThanOrEqual(4);

    // Bundle now carries the live grant.
    const bundleRes = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    const bundle = (await bundleRes.json()) as SignableBundle;
    expect(bundle.grants.some((g) => g.agentId === agent && g.toolClass === 'network.egress')).toBe(true);
  });

  it('sensor tokens cannot decide holds (human decision required)', async () => {
    const myHolds = (await db.select().from(holds)).filter((h) => h.machineId === machine);
    // Already approved above; a fresh hold for the auth check:
    const ts = new Date(Date.now() + 1000).toISOString();
    const a = app();
    await a.request('/api/v1/enforce/decisions', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        machineId: machine,
        decisions: [{ agentId: agent, toolName: 'WebFetch', toolClass: 'sensitive', decision: 'hold', rule: 'class:sensitive', ts }],
      }),
    });
    await createHolds(db);
    const pending = (await db.select().from(holds)).filter((h) => h.machineId === machine && h.status === 'pending');
    expect(pending.length).toBeGreaterThanOrEqual(1);
    const res = await a.request(`/api/v1/holds/${pending[0]!.id}/decide`, {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve' }),
    });
    expect(res.status).toBe(403);
    void myHolds;
  });
});
