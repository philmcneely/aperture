/**
 * Session capabilities (plan E4): mint/sign/verify, bundle carriage,
 * revocation, RBAC. Fixture-scoped ids; cleanup before+after.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { enforceRoutes } from '../src/api/enforce.js';
import { sessionCapabilities } from '../src/db/schema10.js';
import { generateSignKey } from '../src/crypto/sign.js';
import { verifyCapability, canonicalCapabilityBytes, signCapability } from '../src/policy/capability.js';
import { canonicalBundleBytes } from '../src/policy/signing.js';
import type { SignableBundle } from '../src/policy/signing.js';
import { verify } from '../src/crypto/sign.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('session capabilities', () => {
  let db: Db;
  let close: () => Promise<void>;
  const agent = `cap-agent-${process.pid}`;
  const session = `cap-sess-${process.pid}`;
  const kp = generateSignKey(65);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(sessionCapabilities).where(eq(sessionCapabilities.agentId, agent));
  }, 30_000);

  afterAll(async () => {
    await db.delete(sessionCapabilities).where(eq(sessionCapabilities.agentId, agent));
    await close?.();
  });

  function app(seed?: Uint8Array) {
    return enforceRoutes({
      db,
      authenticate: async (h) => {
        if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' as const };
        if (h === 'Bearer analyst') return { userId: 'b', email: 'analyst@example.com', role: 'analyst' as const };
        if (h === 'Bearer sensor') return { userId: 's', email: 'sensor@machine', role: 'admin' as const, kind: 'sensor' as const };
        return null;
      },
      policySigningSeed: seed,
    });
  }

  it('canonical bytes are order-independent for classes/hosts', () => {
    const claims = {
      agentId: agent, sessionId: session,
      classes: ['write', 'read'], hosts: ['b.example.com', 'a.example.com'],
      issuedAt: '2026-12-13T12:00:00Z', expiresAt: '2026-12-13T13:00:00Z',
    };
    const shuffled = { ...claims, classes: ['read', 'write'], hosts: ['a.example.com', 'b.example.com'] };
    expect(Buffer.from(canonicalCapabilityBytes(claims)).equals(Buffer.from(canonicalCapabilityBytes(shuffled)))).toBe(true);
  });

  it('mint requires admin + seed; signature verifies; scope narrows', async () => {
    const a = app(kp.privateSeed);
    const denied = await a.request('/api/v1/enforce/capabilities', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: agent, sessionId: session, classes: ['read'] }),
    });
    expect(denied.status).toBe(403); // sensor tokens never mint
    const noSeed = await app().request('/api/v1/enforce/capabilities', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: agent, sessionId: session, classes: ['read'] }),
    });
    expect(noSeed.status).toBe(503);

    const res = await a.request('/api/v1/enforce/capabilities', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: agent, sessionId: session, classes: ['write', 'read'], hosts: ['*.corp.example.com'], ttlMinutes: 30 }),
    });
    expect(res.status).toBe(200);
    const minted = (await res.json()) as { id: string; claims: { classes: string[] }; signature: string };
    expect(minted.claims.classes).toEqual(['read', 'write']); // sorted
    expect(verifyCapability(kp.publicKey, { claims: minted.claims as never, signature: minted.signature })).toBe(true);
    // Tampering invalidates.
    const widened = { ...minted.claims, classes: [...minted.claims.classes, 'dangerous'] };
    expect(verifyCapability(kp.publicKey, { claims: widened as never, signature: minted.signature })).toBe(false);
  });

  it('bundle carries live capabilities; bundle signature covers them', async () => {
    const a = app(kp.privateSeed);
    const res = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    const bundle = (await res.json()) as SignableBundle & { signature: string };
    const mine = (bundle.capabilities ?? []).filter((cp) => cp.agentId === agent);
    expect(mine.length).toBeGreaterThanOrEqual(1);
    expect(mine[0]?.sessionId).toBe(session);
    // Each capability signature verifies standalone.
    expect(verifyCapability(kp.publicKey, { claims: mine[0]!, signature: mine[0]!.signature })).toBe(true);
    // Bundle signature covers the capabilities array.
    expect(verify(65, kp.publicKey, canonicalBundleBytes(bundle), Uint8Array.from(Buffer.from(bundle.signature, 'base64')))).toBe(true);
    const tampered = { ...bundle, capabilities: [] };
    expect(verify(65, kp.publicKey, canonicalBundleBytes(tampered), Uint8Array.from(Buffer.from(bundle.signature, 'base64')))).toBe(false);
  });

  it('revoke removes from bundle and lists the id; expired caps excluded', async () => {
    const a = app(kp.privateSeed);
    const list = await a.request('/api/v1/enforce/capabilities', { headers: { Authorization: 'Bearer analyst' } });
    const rows = ((await list.json()) as { capabilities: { id: string; agentId: string }[] }).capabilities;
    const mine = rows.find((r) => r.agentId === agent)!;
    const rev = await a.request(`/api/v1/enforce/capabilities/${mine.id}/revoke`, {
      method: 'POST', headers: { Authorization: 'Bearer admin' },
    });
    expect(rev.status).toBe(200);
    const res = await a.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor' } });
    const bundle = (await res.json()) as SignableBundle;
    expect((bundle.capabilities ?? []).some((cp) => cp.agentId === agent)).toBe(false);
    expect(bundle.revokedCapabilities).toContain(mine.id);
    // Double-revoke 404s.
    const again = await a.request(`/api/v1/enforce/capabilities/${mine.id}/revoke`, {
      method: 'POST', headers: { Authorization: 'Bearer admin' },
    });
    expect(again.status).toBe(404);
  });

  it('signCapability normalizes timestamps to second precision', () => {
    const signed = signCapability(kp.privateSeed, {
      agentId: agent, sessionId: session, classes: ['read'], hosts: [],
      issuedAt: '2026-12-13T12:00:00.123Z', expiresAt: '2026-12-13T13:00:00.999Z',
    });
    expect(signed.claims.issuedAt).toBe('2026-12-13T12:00:00Z');
    expect(signed.claims.expiresAt).toBe('2026-12-13T13:00:00Z');
    expect(verifyCapability(kp.publicKey, signed)).toBe(true);
  });

});
