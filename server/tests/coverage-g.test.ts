/**
 * Browser usage metadata + supply-chain drift (plan G).
 * Fixture-scoped machine ids; cleanup before+after.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch } from '../src/db/persist.js';
import { machines, agentSkills, mcpServers } from '../src/db/schema.js';
import { browserUsage } from '../src/db/schema11.js';
import { findings } from '../src/db/schema2.js';
import { runDetections } from '../src/findings/engine.js';
import type { IngestBatch } from '../src/schema/events.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const H1 = 'a'.repeat(64);
const H2 = 'b'.repeat(64);

describe.skipIf(!url)('browser usage + supply-chain drift', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_covg_${process.pid}`;

  const batch = (overrides: Partial<IngestBatch>): IngestBatch => ({
    batchId: `batch_covg_${process.pid}_${Math.random().toString(36).slice(2, 8)}`,
    schemaVersion: 1,
    attribution: { userEmail: 'owner@corp.example.com', machineId: machine, hostname: 'fx', agentId: 'x', toolSlug: 'x' },
    pushedAt: new Date().toISOString(),
    sessions: [],
    ...overrides,
  } as IngestBatch);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(browserUsage).where(eq(browserUsage.machineId, machine));
    await db.delete(agentSkills).where(eq(agentSkills.machineId, machine));
    await db.delete(mcpServers).where(eq(mcpServers.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await db.insert(machines).values({ machineId: machine, hostname: 'fx', userEmail: 'owner@corp.example.com' });
  }, 30_000);

  afterAll(async () => {
    await db.delete(browserUsage).where(eq(browserUsage.machineId, machine));
    await db.delete(agentSkills).where(eq(agentSkills.machineId, machine));
    await db.delete(mcpServers).where(eq(mcpServers.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await close?.();
  });

  it('browser usage persists metadata; re-push updates counts, keeps earliest day', async () => {
    await persistBatch(db, batch({
      browserUse: [{
        browser: 'chrome', source: '/fx/History',
        domains: [
          { domain: 'chatgpt.com', visits: 12, firstDay: '2026-12-01', lastDay: '2026-12-10' },
          { domain: 'claude.ai', visits: 3, firstDay: '2026-12-05', lastDay: '2026-12-09' },
        ],
      }],
    }));
    let rows = await db.select().from(browserUsage).where(eq(browserUsage.machineId, machine));
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.domain === 'chatgpt.com')?.visits).toBe(12);

    await persistBatch(db, batch({
      browserUse: [{
        browser: 'chrome', source: '/fx/History',
        domains: [{ domain: 'chatgpt.com', visits: 20, firstDay: '2026-11-28', lastDay: '2026-12-12' }],
      }],
    }));
    rows = await db.select().from(browserUsage).where(eq(browserUsage.machineId, machine));
    expect(rows).toHaveLength(2); // dedup, no new row
    const cg = rows.find((r) => r.domain === 'chatgpt.com')!;
    expect(cg.visits).toBe(20);
    expect(cg.firstDay).toBe('2026-11-28'); // LEAST keeps earliest
    expect(cg.lastDay).toBe('2026-12-12');
  }, 30_000);

  it('skill content change raises skill_drift; unchanged stays quiet', async () => {
    const skill = { tool: 'claude-code', name: 'deploy', path: '/fx/skills/deploy', hasSkillMd: true, kind: 'skill' as const };
    await persistBatch(db, batch({ skills: [{ ...skill, contentHash: H1 }] }));
    await runDetections(db);
    let f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'skill_drift');
    expect(f).toHaveLength(0); // first sight: no drift

    await persistBatch(db, batch({ skills: [{ ...skill, contentHash: H1 }] }));
    await runDetections(db);
    f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'skill_drift');
    expect(f).toHaveLength(0); // same hash: quiet

    await persistBatch(db, batch({ skills: [{ ...skill, contentHash: H2 }] }));
    await runDetections(db);
    f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'skill_drift');
    expect(f).toHaveLength(1);
    expect(f[0]?.title).toContain('deploy');
    expect((f[0]?.evidence as { prevHash: string }).prevHash).toBe(H1);

    // Re-push same new hash: recurrence dedups, no second finding.
    await persistBatch(db, batch({ skills: [{ ...skill, contentHash: H2 }] }));
    await runDetections(db);
    f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'skill_drift');
    expect(f).toHaveLength(1);
  }, 30_000);

  it('MCP binary change raises mcp_binary_drift with provenance', async () => {
    const mcp = {
      tool: 'claude-code', name: 'fs-server', transport: 'stdio' as const,
      command: 'fs-server', hasInlineSecret: false, source: '/fx/settings.json',
      binaryPath: '/usr/local/bin/fs-server',
    };
    await persistBatch(db, batch({ mcpServers: [{ ...mcp, binaryHash: H1 }] }));
    await persistBatch(db, batch({ mcpServers: [{ ...mcp, binaryHash: H2 }] }));
    await runDetections(db);
    const f = (await db.select().from(findings)).filter((r) => r.machineId === machine && r.rule === 'mcp_binary_drift');
    expect(f).toHaveLength(1);
    expect(f[0]?.severity).toBe('high');
    expect((f[0]?.evidence as { binaryPath: string }).binaryPath).toBe('/usr/local/bin/fs-server');
  }, 30_000);
});
