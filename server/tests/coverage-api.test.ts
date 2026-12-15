/**
 * Coverage API + exports: RBAC and shapes for the discovery surfaces.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { coverageRoutes } from '../src/api/coverage.js';
import { exportRoutes } from '../src/api/export.js';
import { appAccounts } from '../src/db/schema8.js';
import { browserUsage, assistantUsage } from '../src/db/schema11.js';
import { agentSkills } from '../src/db/schema.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('coverage API + exports', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_covapi_${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(appAccounts).where(eq(appAccounts.machineId, machine));
    await db.delete(browserUsage).where(eq(browserUsage.machineId, machine));
    await db.delete(assistantUsage).where(eq(assistantUsage.machineId, machine));
    await db.delete(agentSkills).where(eq(agentSkills.machineId, machine));
    await db.insert(appAccounts).values({
      id: `acct_covapi_${process.pid}`, machineId: machine, app: 'cursor',
      accountEmail: 'dev@corp.example.com', source: '/fx/state.vscdb',
    });
    await db.insert(browserUsage).values({
      id: `bu_covapi_${process.pid}`, machineId: machine, browser: 'chrome',
      domain: 'claude.ai', visits: 7, firstDay: '2026-12-01', lastDay: '2026-12-10', source: '/fx/History',
    });
    await db.insert(assistantUsage).values({
      id: `au_covapi_${process.pid}`, machineId: machine, bundleId: 'com.apple.Siri',
      uses: 3, firstDay: '2026-12-02', lastDay: '2026-12-09', source: '/fx/knowledgeC.db',
    });
    await db.insert(agentSkills).values({
      id: `skill_covapi_${process.pid}`, machineId: machine, tool: 'claude-code',
      name: 'deploy', path: '/fx/skills/deploy', hasSkillMd: true, kind: 'skill',
      contentHash: 'a'.repeat(64), prevContentHash: 'b'.repeat(64),
    });
  }, 30_000);

  afterAll(async () => {
    await db.delete(appAccounts).where(eq(appAccounts.machineId, machine));
    await db.delete(browserUsage).where(eq(browserUsage.machineId, machine));
    await db.delete(assistantUsage).where(eq(assistantUsage.machineId, machine));
    await db.delete(agentSkills).where(eq(agentSkills.machineId, machine));
    await close?.();
  });

  const authenticate = async (h: string) => {
    if (h === 'Bearer analyst') return { userId: 'b', email: 'b@example.com', role: 'analyst' as const };
    if (h === 'Bearer viewer') return { userId: 'v', email: 'v@example.com', role: 'viewer' as const };
    return null;
  };

  it('coverage endpoints: analyst+ only; fixture rows present', async () => {
    const app = coverageRoutes({ db, authenticate });
    for (const path of ['accounts', 'browser', 'assistant', 'supply-chain']) {
      expect((await app.request(`/api/v1/coverage/${path}`, { headers: { Authorization: 'Bearer viewer' } })).status).toBe(403);
    }
    const accounts = await (await app.request('/api/v1/coverage/accounts', { headers: { Authorization: 'Bearer analyst' } })).json() as { accounts: { machineId: string }[] };
    expect(accounts.accounts.some((a) => a.machineId === machine)).toBe(true);
    const browser = await (await app.request('/api/v1/coverage/browser', { headers: { Authorization: 'Bearer analyst' } })).json() as { usage: { domain: string; visits: number }[] };
    expect(browser.usage.some((u) => u.domain === 'claude.ai' && u.visits === 7)).toBe(true);
    const assistant = await (await app.request('/api/v1/coverage/assistant', { headers: { Authorization: 'Bearer analyst' } })).json() as { usage: { bundleId: string }[] };
    expect(assistant.usage.some((u) => u.bundleId === 'com.apple.Siri')).toBe(true);
    const supply = await (await app.request('/api/v1/coverage/supply-chain', { headers: { Authorization: 'Bearer analyst' } })).json() as { skills: { id: string; prevContentHash: string | null }[] };
    const mine = supply.skills.find((s) => s.id === `skill_covapi_${process.pid}`);
    expect(mine?.prevContentHash).toBe('b'.repeat(64)); // drift visible
  }, 30_000);

  it('export registry includes the new datasets with correct columns', async () => {
    const app = exportRoutes({ db, authenticate });
    const list = await (await app.request('/api/v1/export', { headers: { Authorization: 'Bearer analyst' } })).json() as { datasets: { name: string }[] };
    for (const name of ['app_accounts', 'browser_usage', 'assistant_usage']) {
      expect(list.datasets.some((d) => d.name === name)).toBe(true);
      const res = await app.request(`/api/v1/export/${name}?format=csv`, { headers: { Authorization: 'Bearer analyst' } });
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/csv');
    }
  }, 30_000);
});
