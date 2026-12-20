/**
 * Keyset pagination + findings bulk lifecycle. Fixture-scoped machine and
 * ids; assertions never depend on other files' row counts.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, inArray } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { browseRoutes } from '../src/api/browse.js';
import { findingsRoutes } from '../src/findings/api.js';
import { decodeCursor, encodeCursor } from '../src/api/pagination.js';
import { appendAudit } from '../src/audit/chain.js';
import { sessions, actionEvents, machines } from '../src/db/schema.js';
import { findings } from '../src/db/schema2.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe('opaque cursor helpers', () => {
  it('round-trips and rejects malformed cursors', () => {
    const cursor = encodeCursor('2026-12-15T12:00:00.000Z', 'evt_abc');
    expect(decodeCursor(cursor)).toEqual({ ts: '2026-12-15T12:00:00.000Z', id: 'evt_abc' });
    expect(decodeCursor('garbage')).toBeUndefined();
    expect(decodeCursor(Buffer.from(JSON.stringify({ ts: 'not-a-date', id: 'x' })).toString('base64url'))).toBeUndefined();
    expect(decodeCursor(undefined)).toBeUndefined();
  });
});

describe.skipIf(!url)('keyset browse + bulk findings', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_page_${process.pid}`;
  const sess = `sess_page_${process.pid}`;
  const actionIds = [0, 1, 2, 3, 4].map((i) => `evt_page_${process.pid}_${i}`);
  const findingIds = [0, 1, 2, 3].map((i) => `f_page_${process.pid}_${i}`);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await db.insert(machines).values({ machineId: machine, hostname: 'fx', userEmail: 'u@example.com' });
    // Same timestamp on purpose: the id tie-break must make the cursor
    // deterministic even for batches inserted in one millisecond.
    const ts = new Date('2026-12-15T12:00:00.000Z');
    for (let i = 0; i < 3; i++) {
      await db.insert(sessions).values({
        id: `${sess}_${i}`, externalSessionId: `ext-${i}`, toolSlug: 'x', agentId: `x:${i}`,
        userEmail: 'u@example.com', machineId: machine, hostname: 'fx', startedAt: ts,
      });
    }
    for (let i = 0; i < actionIds.length; i++) {
      await db.insert(actionEvents).values({
        id: actionIds[i]!, sessionId: `${sess}_0`, seq: i + 1, ts,
        toolName: 'Bash', kind: 'bash', toolClass: i === 4 ? 'read' : 'write',
        agentId: 'x:0', machineId: machine, userEmail: 'u@example.com',
      });
    }
    for (let i = 0; i < findingIds.length; i++) {
      await db.insert(findings).values({
        id: findingIds[i]!, rule: 'pagination_fixture', anchor: findingIds[i]!,
        severity: i === 3 ? 'info' : 'high', status: 'open', title: `Finding ${i}`,
        machineId: machine, ownerEmail: 'u@example.com', evidence: { i }, lastSeenAt: ts,
      });
    }
  }, 30_000);

  afterAll(async () => {
    await db.delete(actionEvents).where(eq(actionEvents.machineId, machine));
    await db.delete(sessions).where(eq(sessions.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await close?.();
  });

  const authenticate = async (header: string): Promise<Principal | null> => {
    if (header === 'Bearer human') return { userId: 'u', email: 'u@example.com', role: 'admin' };
    if (header === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' };
    if (header === 'Bearer sensor') return { userId: 's', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
    return null;
  };
  const auth = { Authorization: 'Bearer human' };

  it('sessions paginate without gaps or duplicates across tied timestamps', async () => {
    const app = browseRoutes({ db, authenticate });
    const p1 = await (await app.request(`/api/v1/sessions?limit=2&machine=${machine}`, { headers: auth })).json() as { sessions: { id: string }[]; nextCursor?: string };
    expect(p1.sessions).toHaveLength(2);
    expect(p1.nextCursor).toBeTruthy();
    const p2 = await (await app.request(`/api/v1/sessions?limit=2&machine=${machine}&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: auth })).json() as { sessions: { id: string }[]; nextCursor?: string };
    expect(p2.sessions).toHaveLength(1);
    expect(p2.nextCursor).toBeUndefined();
    const ids = [...p1.sessions, ...p2.sessions].map((r) => r.id);
    expect(new Set(ids).size).toBe(3);
    expect(ids).toEqual([...ids].sort().reverse());
  });

  it('actions combine class/session filters with the cursor', async () => {
    const app = browseRoutes({ db, authenticate });
    const p1 = await (await app.request(`/api/v1/actions?limit=2&class=write&machine=${machine}`, { headers: auth })).json() as { actions: { id: string }[]; nextCursor?: string };
    expect(p1.actions).toHaveLength(2);
    expect(p1.actions.every((r) => r.id !== 'evt_page_' + process.pid + '_4')).toBe(true);
    const p2 = await (await app.request(`/api/v1/actions?limit=2&class=write&machine=${machine}&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: auth })).json() as { actions: { id: string }[]; nextCursor?: string };
    expect(p2.actions).toHaveLength(2);
    expect(p2.nextCursor).toBeUndefined();
    expect([...p1.actions, ...p2.actions].map((r) => r.id).sort()).toEqual(actionIds.slice(0, 4).sort());
    const onlySession = await (await app.request(`/api/v1/actions?class=write&session=${sess}_0&machine=${machine}`, { headers: auth })).json() as { actions: unknown[] };
    expect(onlySession.actions).toHaveLength(4);
    expect((await app.request('/api/v1/actions?limit=2&after=bad', { headers: auth })).status).toBe(422);
  });

  it('findings paginate with severity/status filters', async () => {
    const app = findingsRoutes({ db, tokens: new Set(), authenticate });
    const p1 = await (await app.request(`/api/v1/findings?limit=2&severity=high&status=open&machine=${machine}`, { headers: auth })).json() as { findings: { id: string }[]; nextCursor?: string };
    expect(p1.findings.map((r) => r.id)).toEqual([...findingIds.slice(0, 3)].sort().reverse().slice(0, 2));
    expect(p1.nextCursor).toBeTruthy();
    const p2 = await (await app.request(`/api/v1/findings?limit=2&severity=high&status=open&machine=${machine}&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: auth })).json() as { findings: { id: string }[]; nextCursor?: string };
    expect(p2.findings).toHaveLength(1);
    expect(p2.findings[0]?.id).toBe([...findingIds.slice(0, 3)].sort()[0]);
  });

  it('browser filters combine with keyset pagination and validate dates', async () => {
    const app = browseRoutes({ db, authenticate });
    const q = `machine=${machine}&tool=x&user=u%40example.com&from=2026-12-15&to=2026-12-15&limit=1`;
    const p1 = await (await app.request(`/api/v1/sessions?${q}`, { headers: auth })).json() as { sessions: unknown[]; nextCursor?: string };
    expect(p1.sessions).toHaveLength(1);
    expect(p1.nextCursor).toBeTruthy();
    const p2 = await (await app.request(`/api/v1/sessions?${q}&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: auth })).json() as { sessions: unknown[]; nextCursor?: string };
    expect(p2.sessions).toHaveLength(1);
    expect(p2.nextCursor).toBeTruthy();
    const p3 = await (await app.request(`/api/v1/sessions?${q}&after=${encodeURIComponent(p2.nextCursor!)}`, { headers: auth })).json() as { sessions: unknown[]; nextCursor?: string };
    expect(p3.sessions).toHaveLength(1);
    expect(p3.nextCursor).toBeUndefined();
    const wrongDay = await (await app.request(`/api/v1/actions?machine=${machine}&tool=Bash&user=u%40example.com&from=2026-12-14&to=2026-12-14`, { headers: auth })).json() as { actions: unknown[] };
    expect(wrongDay.actions).toHaveLength(0);
    const inDay = await (await app.request(`/api/v1/actions?machine=${machine}&tool=Bash&user=u%40example.com&from=2026-12-15&to=2026-12-15`, { headers: auth })).json() as { actions: unknown[] };
    expect(inDay.actions).toHaveLength(5);
    expect((await app.request(`/api/v1/sessions?from=2026-12-16&to=2026-12-15`, { headers: auth })).status).toBe(422);
    expect((await app.request(`/api/v1/actions?from=not-a-date`, { headers: auth })).status).toBe(422);
  });

  it('audit log uses keyset pagination and rejects malformed cursors', async () => {
    const app = findingsRoutes({ db, tokens: new Set(), authenticate });
    for (let i = 0; i < 3; i++) {
      await appendAudit(db, {
        id: `audit_page_${process.pid}_${i}`, actor: 'pagination-fixture',
        action: 'test.event', target: `audit_page_${process.pid}_${i}`,
      });
    }
    const h = { Authorization: 'Bearer human' };
    const p1 = await (await app.request('/api/v1/audit?limit=1', { headers: h })).json() as {
      audit: { id: string; ts: string }[]; nextCursor?: string;
    };
    expect(p1.audit).toHaveLength(1);
    expect(p1.nextCursor).toBeTruthy();
    const p2 = await (await app.request(`/api/v1/audit?limit=1&after=${encodeURIComponent(p1.nextCursor!)}`, { headers: h })).json() as {
      audit: { id: string }[];
    };
    expect(p2.audit).toHaveLength(1);
    expect(p2.audit[0]?.id).not.toBe(p1.audit[0]?.id);
    expect((await app.request('/api/v1/audit?after=not-a-cursor', { headers: h })).status).toBe(422);
  });

  it('bulk acknowledge updates selected findings; machine tokens are denied', async () => {
    const app = findingsRoutes({ db, tokens: new Set(), authenticate });
    const denied = await app.request('/api/v1/findings/bulk', {
      method: 'POST', headers: { Authorization: 'Bearer sensor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: [findingIds[0]], action: 'acknowledge' }),
    });
    expect(denied.status).toBe(403);
    const viewerDenied = await app.request('/api/v1/findings/bulk', {
      method: 'POST', headers: { Authorization: 'Bearer viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: [findingIds[0]], action: 'acknowledge' }),
    });
    expect(viewerDenied.status).toBe(403);
    const res = await app.request('/api/v1/findings/bulk', {
      method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: [findingIds[0], findingIds[1]], action: 'acknowledge' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { processed: number; failed: unknown[] };
    expect(body.processed).toBe(2);
    expect(body.failed).toEqual([]);
    const rows = await db.select().from(findings).where(inArray(findings.id, [findingIds[0]!, findingIds[1]!]));
    expect(rows.every((r) => r.status === 'acknowledged')).toBe(true);
  });
});
