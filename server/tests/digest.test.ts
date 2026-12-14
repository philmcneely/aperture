import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { buildDigest, sendWeeklyDigest } from '../src/alerts/digest.js';
import { memorySink } from '../src/alerts/alerts.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('weekly digest', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('builds a digest with all sections', async () => {
    const text = await buildDigest(db);
    expect(text).toContain('weekly digest');
    expect(text).toContain('sessions');
    expect(text).toContain('new findings');
    expect(text).toContain('fleet:');
    expect(text).toContain('awaiting humans');
  });

  it('posts once per ISO week; second call dedups', async () => {
    const sink = memorySink();
    // Unique Monday per run (audit log is append-only — a fixed week
    // would dedup across runs and break the 'sent' assertion).
    const monday = new Date(Date.now() + process.pid * 7 * 86_400_000);
    while (monday.getUTCDay() !== 1) monday.setUTCDate(monday.getUTCDate() + 1);
    monday.setUTCHours(9, 0, 0, 0);
    const first = await sendWeeklyDigest(db, sink, monday);
    expect(first).toBe('sent');
    const second = await sendWeeklyDigest(db, sink, monday);
    expect(second).toBe('deduped');
    expect(sink.sent).toHaveLength(1);
  });
});
