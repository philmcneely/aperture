/** Viewer row-scoping regression: direct APIs must match export scoping. */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { createHash } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { browseRoutes } from '../src/api/browse.js';
import { findingsRoutes } from '../src/findings/api.js';
import { governanceRoutes } from '../src/governance/api.js';
import { providersRoutes } from '../src/providers/api.js';
import { sessions, actionEvents, machines } from '../src/db/schema.js';
import { agents, findings } from '../src/db/schema2.js';
import { holds } from '../src/db/schema5.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const MACHINE = `m_scope_${process.pid}`;
const OTHER_MACHINE = `m_scope_other_${process.pid}`;
const viewer: Principal = { userId: 'viewer', email: 'viewer@scope.local', role: 'viewer' };
const analyst: Principal = { userId: 'analyst', email: 'analyst@scope.local', role: 'analyst' };
const sensor: Principal = { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };

describe.skipIf(!url)('viewer read scoping', () => {
  let db: Db;
  let close: () => Promise<void>;
  const auth = async (h: string): Promise<Principal | null> =>
    h === 'Bearer viewer' ? viewer : h === 'Bearer analyst' ? analyst : h === 'Bearer sensor' ? sensor : null;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(holds).where(eq(holds.machineId, MACHINE));
    await db.delete(findings).where(eq(findings.machineId, MACHINE));
    await db.delete(findings).where(eq(findings.machineId, OTHER_MACHINE));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, MACHINE));
    await db.delete(actionEvents).where(eq(actionEvents.machineId, OTHER_MACHINE));
    await db.delete(sessions).where(eq(sessions.machineId, MACHINE));
    await db.delete(sessions).where(eq(sessions.machineId, OTHER_MACHINE));
    for (const [id, machineId, email, hostname] of [
      [`agent_scope_${process.pid}`, MACHINE, viewer.email, 'v-host'],
      [`agent_scope_other_${process.pid}`, OTHER_MACHINE, 'other@scope.local', 'o-host'],
    ] as const) {
      const agentId = `agent:${id}`;
      const agentRowId = `agent_${createHash('sha256').update(`${machineId}|${agentId}`).digest('hex').slice(0, 32)}`;
      await db.delete(agents).where(eq(agents.id, agentRowId));
      await db.delete(agents).where(eq(agents.id, id)); // legacy non-canonical fixture cleanup
      await db.delete(machines).where(eq(machines.machineId, machineId));
      await db.insert(machines).values({ machineId, hostname, userEmail: email });
      await db.insert(agents).values({ id: agentRowId, agentId, toolSlug: 'x', machineId, hostname, ownerEmail: email });
      await db.insert(sessions).values({
        id: `sess_${id}`, externalSessionId: id, toolSlug: 'x', agentId: `agent:${id}`, userEmail: email,
        machineId, hostname, startedAt: new Date(),
      });
      await db.insert(actionEvents).values({
        id: `evt_${id}`, sessionId: `sess_${id}`, seq: 1, ts: new Date(), toolName: 'Read', kind: 'read',
        toolClass: 'read', userEmail: email, machineId, agentId: `agent:${id}`,
      });
      await db.insert(findings).values({
        id: `f_${id}`, rule: 'scope_fixture', severity: 'info', anchor: id, status: 'open', title: id,
        machineId, ownerEmail: email, evidence: {},
      });
      await db.insert(holds).values({
        id: `hold_${id}`, sourceKind: 'finding', sourceId: id, machineId, agentId: `agent:${id}`,
        ownerEmail: email, title: id, context: {},
      });
    }
  }, 30_000);

  afterAll(async () => {
    await db.delete(holds).where(eq(holds.machineId, MACHINE));
    await db.delete(holds).where(eq(holds.machineId, OTHER_MACHINE));
    for (const [id, machineId] of [[`agent_scope_${process.pid}`, MACHINE], [`agent_scope_other_${process.pid}`, OTHER_MACHINE]] as const) {
      await db.delete(findings).where(eq(findings.machineId, machineId));
      await db.delete(actionEvents).where(eq(actionEvents.machineId, machineId));
      await db.delete(sessions).where(eq(sessions.machineId, machineId));
      const agentId = `agent:${id}`;
      const agentRowId = `agent_${createHash('sha256').update(`${machineId}|${agentId}`).digest('hex').slice(0, 32)}`;
      await db.delete(agents).where(eq(agents.id, agentRowId));
      await db.delete(agents).where(eq(agents.id, id)); // legacy non-canonical fixture cleanup
      await db.delete(machines).where(eq(machines.machineId, machineId));
    }
    await close?.();
  });

  it('pins viewer sessions/actions/findings/agents to their own email', async () => {
    const browse = browseRoutes({ db, authenticate: auth });
    const find = findingsRoutes({ db, tokens: new Set(), authenticate: auth });
    const vh = { Authorization: 'Bearer viewer' };
    const s = await (await browse.request(`/api/v1/sessions?user=other@scope.local`, { headers: vh })).json() as { sessions: { userEmail: string }[] };
    const a = await (await browse.request('/api/v1/actions', { headers: vh })).json() as { actions: { userEmail: string }[] };
    const f = await (await find.request(`/api/v1/findings?user=other@scope.local`, { headers: vh })).json() as { findings: { ownerEmail: string }[] };
    const ag = await (await find.request('/api/v1/agents', { headers: vh })).json() as { agents: { ownerEmail: string }[] };
    expect(s.sessions.every((r) => r.userEmail === viewer.email)).toBe(true);
    expect(a.actions.every((r) => r.userEmail === viewer.email)).toBe(true);
    expect(f.findings.every((r) => r.ownerEmail === viewer.email)).toBe(true);
    expect(ag.agents.every((r) => r.ownerEmail === viewer.email)).toBe(true);
    const otherAgentId = `agent:agent_scope_other_${process.pid}`;
    const otherRowId = `agent_${createHash('sha256').update(`${OTHER_MACHINE}|${otherAgentId}`).digest('hex').slice(0, 32)}`;
    expect((await find.request(`/api/v1/agents/${otherRowId}`, { headers: vh })).status).toBe(404);

    const analystRows = await (await find.request('/api/v1/agents', { headers: { Authorization: 'Bearer analyst' } })).json() as { agents: unknown[] };
    const sensorRows = await (await find.request('/api/v1/findings', { headers: { Authorization: 'Bearer sensor' } })).json() as { findings: unknown[] };
    expect(analystRows.agents.length).toBeGreaterThanOrEqual(2);
    expect(sensorRows.findings.length).toBeGreaterThanOrEqual(2);
  });

  it('filters viewer holds and denies fleet-wide billing/posture-style data', async () => {
    const gov = governanceRoutes({ db, authenticate: auth });
    const providers = providersRoutes({ db, authenticate: auth });
    const holdsRes = await (await gov.request('/api/v1/holds', { headers: { Authorization: 'Bearer viewer' } })).json() as { holds: { machineId: string }[] };
    expect(holdsRes.holds.every((h) => h.machineId === MACHINE)).toBe(true);
    expect((await providers.request('/api/v1/providers/spend', { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    expect((await providers.request('/api/v1/providers/spend', { headers: { Authorization: 'Bearer sensor' } })).status).toBe(200);
  });
});
