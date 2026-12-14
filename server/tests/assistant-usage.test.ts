/**
 * OS-assistant usage persistence (plan H). Fixture-scoped machine id.
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { persistBatch } from '../src/db/persist.js';
import { machines } from '../src/db/schema.js';
import { assistantUsage } from '../src/db/schema11.js';
import type { IngestBatch } from '../src/schema/events.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('assistant usage', () => {
  let db: Db;
  let close: () => Promise<void>;
  const machine = `m_au_${process.pid}`;

  const batch = (bundles: { bundleId: string; uses: number; firstDay: string; lastDay: string }[]): IngestBatch => ({
    batchId: `batch_au_${process.pid}_${Math.random().toString(36).slice(2, 8)}`,
    schemaVersion: 1,
    attribution: { userEmail: 'o@corp.example.com', machineId: machine, hostname: 'fx', agentId: 'x', toolSlug: 'x' },
    pushedAt: new Date().toISOString(),
    sessions: [],
    assistantUse: [{ source: '/fx/knowledgeC.db', bundles }],
  } as IngestBatch);

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(assistantUsage).where(eq(assistantUsage.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await db.insert(machines).values({ machineId: machine, hostname: 'fx', userEmail: 'o@corp.example.com' });
  }, 30_000);

  afterAll(async () => {
    await db.delete(assistantUsage).where(eq(assistantUsage.machineId, machine));
    await db.delete(machines).where(eq(machines.machineId, machine));
    await close?.();
  });

  it('persists bundle metadata; re-push updates counts, keeps earliest day', async () => {
    await persistBatch(db, batch([
      { bundleId: 'com.apple.Siri', uses: 5, firstDay: '2026-12-01', lastDay: '2026-12-10' },
      { bundleId: 'com.apple.WritingTools', uses: 2, firstDay: '2026-12-05', lastDay: '2026-12-08' },
    ]));
    let rows = await db.select().from(assistantUsage).where(eq(assistantUsage.machineId, machine));
    expect(rows).toHaveLength(2);

    await persistBatch(db, batch([
      { bundleId: 'com.apple.Siri', uses: 9, firstDay: '2026-11-20', lastDay: '2026-12-12' },
    ]));
    rows = await db.select().from(assistantUsage).where(eq(assistantUsage.machineId, machine));
    expect(rows).toHaveLength(2); // dedup
    const siri = rows.find((r) => r.bundleId === 'com.apple.Siri')!;
    expect(siri.uses).toBe(9);
    expect(siri.firstDay).toBe('2026-11-20');
    expect(siri.lastDay).toBe('2026-12-12');
  }, 30_000);
});
