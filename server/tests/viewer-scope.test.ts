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
import { casesRoutes } from '../src/cases/api.js';
import { indicatorRoutes } from '../src/indicators/api.js';
import { ruleCatalogRoutes } from '../src/rules/api.js';
import { sessions, actionEvents, machines } from '../src/db/schema.js';
import { agents, findings } from '../src/db/schema2.js';
import { holds } from '../src/db/schema5.js';
import { indicators } from '../src/db/schema13.js';
import { cases } from '../src/db/schema14.js';
import type { Principal } from '../src/auth/auth.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const MACHINE = `m_scope_${process.pid}`;
const OTHER_MACHINE = `m_scope_other_${process.pid}`;
const CASE_IDS = [`case_agent_scope_${process.pid}`, `case_agent_scope_other_${process.pid}`];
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
    await db.delete(holds).where(eq(holds.machineId, OTHER_MACHINE));
    await db.delete(indicators).where(eq(indicators.machineId, MACHINE));
    await db.delete(indicators).where(eq(indicators.machineId, OTHER_MACHINE));
    for (const caseId of CASE_IDS) await db.delete(cases).where(eq(cases.id, caseId));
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
      await db.insert(indicators).values({
        id: `ind_${id}`, type: 'domain', value: `${id}.example`, machineId, ownerEmail: email,
        count: 1, firstSeenAt: new Date(), lastSeenAt: new Date(), samplePivots: [],
      });
      await db.insert(cases).values({
        id: `case_${id}`, title: `Case ${id}`, description: 'scope fixture', status: 'open',
        ownerEmail: email, createdBy: analyst.email, scope: { sessionIds: [`sess_${id}`] },
        sessionCount: 1, eventCount: 1, findingCount: 1, indicatorCount: 1,
        source: 'server', createdAt: new Date(), updatedAt: new Date(),
      });
    }
  }, 30_000);

  afterAll(async () => {
    await db.delete(holds).where(eq(holds.machineId, MACHINE));
    await db.delete(holds).where(eq(holds.machineId, OTHER_MACHINE));
    await db.delete(indicators).where(eq(indicators.machineId, MACHINE));
    await db.delete(indicators).where(eq(indicators.machineId, OTHER_MACHINE));
    for (const caseId of CASE_IDS) await db.delete(cases).where(eq(cases.id, caseId));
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

  it('row-scopes cases and indicators for viewers and gates rule catalog management by role', async () => {
    const vh = { Authorization: 'Bearer viewer' };
    const ah = { Authorization: 'Bearer analyst' };
    const sh = { Authorization: 'Bearer sensor' };
    const json = (headers: Record<string, string>): Record<string, string> => ({
      ...headers, 'Content-Type': 'application/json',
    });
    const ownCaseId = `case_agent_scope_${process.pid}`;
    const otherCaseId = `case_agent_scope_other_${process.pid}`;
    const casesApp = casesRoutes({ db, authenticate: auth, signingSeed: new Uint8Array(32).fill(9) });
    const viewerCases = await (await casesApp.request('/api/v1/cases?limit=100', { headers: vh })).json() as { cases: { id: string; ownerEmail: string }[] };
    expect(viewerCases.cases.length).toBeGreaterThan(0);
    expect(viewerCases.cases.every((r) => r.ownerEmail === viewer.email)).toBe(true);
    expect(viewerCases.cases.some((r) => r.id === ownCaseId)).toBe(true);
    expect(viewerCases.cases.some((r) => r.id === otherCaseId)).toBe(false);
    expect((await casesApp.request(`/api/v1/cases/${otherCaseId}`, { headers: vh })).status).toBe(404);
    expect((await casesApp.request(`/api/v1/cases/${otherCaseId}/events`, { headers: vh })).status).toBe(404);
    expect((await casesApp.request(`/api/v1/cases/${otherCaseId}/export?format=json`, { headers: vh })).status).toBe(404);
    expect((await casesApp.request(`/api/v1/cases/${ownCaseId}`, { headers: vh })).status).toBe(200);
    const analystCases = await (await casesApp.request('/api/v1/cases?limit=100', { headers: ah })).json() as { cases: { id: string }[] };
    expect(analystCases.cases.some((r) => r.id === otherCaseId)).toBe(true);
    expect((await casesApp.request('/api/v1/cases', {
      method: 'POST', headers: json(vh), body: JSON.stringify({ title: 'no', sessionIds: [`sess_agent_scope_${process.pid}`] }),
    })).status).toBe(403);
    expect((await casesApp.request('/api/v1/cases/import', {
      method: 'POST', headers: json(vh), body: '{}',
    })).status).toBe(403);

    const indicatorApp = indicatorRoutes({ db, authenticate: auth });
    const viewerIndicators = await (await indicatorApp.request('/api/v1/indicators?limit=500', { headers: vh })).json() as { indicators: { ownerEmail: string }[] };
    expect(viewerIndicators.indicators.length).toBeGreaterThan(0);
    expect(viewerIndicators.indicators.every((r) => r.ownerEmail === viewer.email)).toBe(true);
    const analystIndicators = await (await indicatorApp.request('/api/v1/indicators?limit=500', { headers: ah })).json() as { indicators: { ownerEmail: string }[] };
    expect(analystIndicators.indicators.some((r) => r.ownerEmail === viewer.email)).toBe(true);
    expect(analystIndicators.indicators.some((r) => r.ownerEmail === 'other@scope.local')).toBe(true);

    const rulesApp = ruleCatalogRoutes({ db, authenticate: auth, signingSeed: new Uint8Array(32).fill(9) });
    expect((await rulesApp.request('/api/v1/rules/catalog', { headers: ah })).status).toBe(200);
    expect((await rulesApp.request('/api/v1/rules/catalog/bundle', { headers: vh })).status).toBe(403);
    expect([200, 404]).toContain((await rulesApp.request('/api/v1/rules/catalog/bundle', { headers: sh })).status);
    for (const headers of [vh, sh]) {
      expect((await rulesApp.request('/api/v1/rules/catalog', { headers })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/bundles/none', { headers })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/validate', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/preview', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/dry-run', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/reviews', { headers })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/reviews', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/bundles', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/bundles/none/rollout', { method: 'POST', headers })).status).toBe(403);
      expect((await rulesApp.request('/api/v1/rules/catalog/rollback', { method: 'POST', headers: json(headers), body: '{}' })).status).toBe(403);
    }
    expect((await rulesApp.request('/api/v1/rules/catalog/validate', { method: 'POST', headers: json(ah), body: '{}' })).status).toBe(422);
    expect((await rulesApp.request('/api/v1/rules/catalog/preview', { method: 'POST', headers: json(ah), body: '{}' })).status).toBe(422);
    expect((await rulesApp.request('/api/v1/rules/catalog/bundles', { method: 'POST', headers: json(ah), body: '{}' })).status).toBe(403);
    expect((await rulesApp.request('/api/v1/rules/catalog/bundles/none/rollout', { method: 'POST', headers: ah })).status).toBe(403);
    expect((await rulesApp.request('/api/v1/rules/catalog/rollback', { method: 'POST', headers: json(ah), body: '{}' })).status).toBe(403);
  }, 30_000);
});
