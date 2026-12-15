/** Demo seed: deterministic synthetic data, safe to re-run. */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { seedDemoData } from '../src/cli/demo.js';
import { sessions, actionEvents, machines, agentSkills, ingestBatches } from '../src/db/schema.js';
import { findings } from '../src/db/schema2.js';
import { holds } from '../src/db/schema5.js';
import { providerSpend } from '../src/db/schema7.js';
import { appAccounts } from '../src/db/schema8.js';
import { browserUsage, assistantUsage } from '../src/db/schema11.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const MACHINE = 'demo-laptop-01';

describe.skipIf(!url)('demo seed', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    // Re-arm the deterministic batch so this run exercises persistence,
    // even if an earlier test run already seeded the demo fixture.
    await db.delete(ingestBatches).where(eq(ingestBatches.batchId, 'batch_demo_fleet_v1'));
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('creates a synthetic fleet across every surface; second run is idempotent', async () => {
    const first = await seedDemoData(db);
    expect(first.machine).toBe(MACHINE);
    expect(first.sessions).toBe(3);
    expect(first.actions).toBeGreaterThan(20);

    const counts = async () => ({
      sessions: (await db.select().from(sessions).where(eq(sessions.machineId, MACHINE))).length,
      actions: (await db.select().from(actionEvents).where(eq(actionEvents.machineId, MACHINE))).length,
      machines: (await db.select().from(machines).where(eq(machines.machineId, MACHINE))).length,
      findings: (await db.select().from(findings).where(eq(findings.machineId, MACHINE))).length,
      holds: (await db.select().from(holds).where(eq(holds.machineId, MACHINE))).length,
      spend: (await db.select().from(providerSpend).where(eq(providerSpend.provider, 'demo-openai'))).length,
      accounts: (await db.select().from(appAccounts).where(eq(appAccounts.machineId, MACHINE))).length,
      browser: (await db.select().from(browserUsage).where(eq(browserUsage.machineId, MACHINE))).length,
      assistant: (await db.select().from(assistantUsage).where(eq(assistantUsage.machineId, MACHINE))).length,
      skills: (await db.select().from(agentSkills).where(eq(agentSkills.machineId, MACHINE))).length,
    });
    const before = await counts();
    const second = await seedDemoData(db);
    expect(second.sessions).toBe(0); // batch dedup: no duplicate ingest
    const after = await counts();
    // The persisted demo surfaces must be exactly idempotent. Findings
    // and holds are derived: their episodes can legitimately first fire
    // during a later detection pass (parallel files share the DB), so
    // assert minimum existence rather than a global count here.
    for (const key of ['accounts', 'actions', 'assistant', 'browser', 'machines', 'sessions', 'skills', 'spend'] as const) {
      expect(after[key]).toBe(before[key]);
    }
    expect(after.findings).toBeGreaterThanOrEqual(before.findings);
    expect(after.holds).toBeGreaterThanOrEqual(1);
    expect(after.sessions).toBe(3);
    expect(after.spend).toBe(14);
    expect(after.holds).toBeGreaterThanOrEqual(1);
    const skills = await db.select().from(agentSkills).where(eq(agentSkills.machineId, MACHINE));
    expect(skills.every((s) => s.prevContentHash && s.contentHash)).toBe(true);
  }, 60_000);
});
