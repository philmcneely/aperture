/**
 * Sensor-privilege split: machine credentials must never satisfy
 * human-role requirements — a compromised endpoint cannot mint admin
 * tokens, resolve its own findings, lift its own revocations, or run
 * destructive maintenance.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { requireRole, isSensor, scopedEmail } from '../src/auth/auth.js';
import type { Principal } from '../src/auth/auth.js';
import { authRoutes } from '../src/auth/api.js';
import { enforceRoutes } from '../src/api/enforce.js';
import { findingsRoutes } from '../src/findings/api.js';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';

const sensor: Principal = { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
const human: Principal = { userId: 'u1', email: 'admin@example.com', role: 'admin', kind: 'human' };

describe('requireRole excludes machine credentials (pure)', () => {
  it('sensor admin-role token fails every human-role check', () => {
    expect(isSensor(sensor)).toBe(true);
    expect(requireRole(sensor, 'viewer')).toBe(false);
    expect(requireRole(sensor, 'analyst')).toBe(false);
    expect(requireRole(sensor, 'admin')).toBe(false);
    expect(requireRole(human, 'admin')).toBe(true);
  });

  it('viewer scoping unchanged for humans', () => {
    const viewer: Principal = { userId: 'v', email: 'v@x.com', role: 'viewer' };
    expect(scopedEmail(viewer, 'other@x.com')).toBe('v@x.com');
  });
});

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('sensor token cannot perform human actions (live routes)', () => {
  let db: Db;
  let close: () => Promise<void>;
  const authenticate = async (h: string): Promise<Principal | null> => {
    if (h === 'Bearer sensor-tok') return sensor;
    if (h === 'Bearer human-tok') return human;
    return null;
  };

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('cannot mint user tokens or create users', async () => {
    const app = authRoutes({ db, authenticate });
    const create = await app.request('/api/v1/users', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'evil@example.com', role: 'admin' }),
    });
    expect(create.status).toBe(403);
    const mint = await app.request('/api/v1/users/admin@example.com/token', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok' },
    });
    expect(mint.status).toBe(403);
  });

  it('cannot revoke or lift enforcement (no self-unrevocation)', async () => {
    const app = enforceRoutes({ db, authenticate });
    const revoke = await app.request('/api/v1/enforce/revoke', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: '*' }),
    });
    expect(revoke.status).toBe(403);
    const lift = await app.request('/api/v1/enforce/lift', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'rev_any' }),
    });
    expect(lift.status).toBe(403);
    // But the sensor CAN fetch its policy bundle (that is its job).
    const bundle = await app.request('/api/v1/enforce/policy', { headers: { Authorization: 'Bearer sensor-tok' } });
    expect(bundle.status).toBe(200);
  });

  it('human tokens can read findings and agents (dashboard auth)', async () => {
    const app = findingsRoutes({ db, tokens: new Set(['sensor-tok']), authenticate });
    expect((await app.request('/api/v1/findings', { headers: { Authorization: 'Bearer human-tok' } })).status).toBe(200);
    expect((await app.request('/api/v1/agents', { headers: { Authorization: 'Bearer human-tok' } })).status).toBe(200);
    // A viewer can read, but still cannot mutate.
    const viewer = { ...human, userId: 'v1', role: 'viewer' as const };
    const viewerApp = findingsRoutes({
      db, tokens: new Set(['sensor-tok']),
      authenticate: async (h) => (h === 'Bearer viewer-tok' ? viewer : authenticate(h)),
    });
    expect((await viewerApp.request('/api/v1/findings', { headers: { Authorization: 'Bearer viewer-tok' } })).status).toBe(200);
    expect((await viewerApp.request('/api/v1/findings/whatever/resolve', {
      method: 'POST', headers: { Authorization: 'Bearer viewer-tok', 'Content-Type': 'application/json' }, body: '{}',
    })).status).toBe(403);
  });

  it('cannot resolve findings or rebuild the graph', async () => {
    const app = findingsRoutes({ db, tokens: new Set(['sensor-tok']), authenticate });
    const resolve = await app.request('/api/v1/findings/whatever/resolve', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok', 'Content-Type': 'application/json' },
      body: '{}',
    });
    expect(resolve.status).toBe(403);
    const rebuild = await app.request('/api/v1/graph/rebuild', {
      method: 'POST',
      headers: { Authorization: 'Bearer sensor-tok' },
    });
    expect(rebuild.status).toBe(403);
    const audit = await app.request('/api/v1/audit', { headers: { Authorization: 'Bearer sensor-tok' } });
    expect(audit.status).toBe(403);
  });
});
