import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { deliverAlert, resetAlertEpisode, alertNewFindings, memorySink } from '../src/alerts/alerts.js';

const url = process.env['APERTURE_TEST_DB_URL'];

describe.skipIf(!url)('alert delivery (audit-log dedup)', () => {
  let db: Db;
  let close: () => Promise<void>;
  const key = `test-episode-${process.pid}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await resetAlertEpisode(db, key);
  }, 30_000);

  afterAll(async () => {
    await resetAlertEpisode(db, key);
    await close?.();
  });

  it('sends once per episode; recurrence dedups', async () => {
    const sink = memorySink();
    expect(await deliverAlert(db, sink, { key, text: 'first' })).toBe('sent');
    expect(await deliverAlert(db, sink, { key, text: 'again' })).toBe('deduped');
    expect(sink.sent).toEqual(['first']);
  });

  it('episode reset re-arms the alert (silence → recovery → silence)', async () => {
    const sink = memorySink();
    await resetAlertEpisode(db, key);
    expect(await deliverAlert(db, sink, { key, text: 'second episode' })).toBe('sent');
    expect(sink.sent).toEqual(['second episode']);
  });

  it('delivery failure is recorded, never throws', async () => {
    const failing = { send: async () => { throw new Error('webhook down'); } };
    const result = await deliverAlert(db, failing, { key: `${key}-fail`, text: 'x' });
    expect(result).toBe('failed');
    await resetAlertEpisode(db, `${key}-fail`);
  });

  it('only high/critical findings alert; each finding id once', async () => {
    const sink = memorySink();
    const findings = [
      { id: `f1-${process.pid}`, rule: 'r', severity: 'high', title: 't1', machineId: 'm', ownerEmail: null },
      { id: `f2-${process.pid}`, rule: 'r', severity: 'warn', title: 't2', machineId: 'm', ownerEmail: null },
      { id: `f1-${process.pid}`, rule: 'r', severity: 'high', title: 't1', machineId: 'm', ownerEmail: null },
    ];
    const stats = await alertNewFindings(db, sink, findings);
    expect(stats.sent).toBe(1);
    expect(stats.deduped).toBe(1);
    expect(sink.sent).toHaveLength(1);
    // Episode rows are append-only (hash chain) — unique keys per run
    // mean no cleanup deletes are needed.
  });
});
