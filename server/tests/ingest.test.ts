import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ingestRoutes } from '../src/api/ingest.js';
import { generateCaptureKey, seal } from '../src/crypto/seal.js';
import type { IngestBatch } from '../src/schema/events.js';

const kp = generateCaptureKey();
const fixture = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/events/batch-valid-001.json'), 'utf8'),
) as IngestBatch;
const fixtureV2 = JSON.parse(
  readFileSync(join(import.meta.dirname, '../../contract/events/batch-valid-v2.json'), 'utf8'),
) as IngestBatch;

function app(
  onBatch?: (b: IngestBatch) => void,
  limits: { maxActions?: number; maxTurns?: number } = {},
) {
  return ingestRoutes({
    ingestPrivateSeed: kp.privateSeed,
    tokens: new Set(['tok']),
    onBatch,
    ...limits,
  });
}

function post(a: ReturnType<typeof app>, batch: IngestBatch, token = 'tok') {
  const sealed = seal(kp.publicKey, new TextEncoder().encode(JSON.stringify(batch)));
  return a.request('/api/v1/ingest/batch', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'X-Aperture-Batch-Id': batch.batchId,
      'Content-Type': 'application/octet-stream',
    },
    body: sealed,
  });
}

describe('ingest endpoint', () => {
  it('accepts a sealed valid batch', async () => {
    let got: IngestBatch | undefined;
    const res = await post(app((b) => { got = b; }), fixture);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { acked: boolean; sessions: number };
    expect(body.acked).toBe(true);
    expect(body.sessions).toBe(1);
    expect(got?.batchId).toBe(fixture.batchId);
  });

  it('accepts schema v2 batches and preserves correlation metadata', async () => {
    let got: IngestBatch | undefined;
    const res = await post(app((b) => { got = b; }), fixtureV2);
    expect(res.status).toBe(200);
    expect(got?.schemaVersion).toBe(2);
    if (got?.schemaVersion === 2) {
      const actions = got.sessions[0]?.actions ?? [];
      expect(actions.some((a) => a.eventType === 'command.result' && a.toolCallId === 'call_v2_2')).toBe(true);
      expect(actions.some((a) => a.eventType === 'permission.denied')).toBe(true);
      expect(actions.some((a) => a.sourceRef?.recordIndex === 7)).toBe(true);
    }
  });

  it('dedups replays without re-processing', async () => {
    let count = 0;
    const a = app(() => { count++; });
    await post(a, fixture);
    const res = await post(a, fixture);
    const body = (await res.json()) as { deduped?: boolean };
    expect(body.deduped).toBe(true);
    expect(count).toBe(1);
  });

  it('rejects bad tokens', async () => {
    const res = await post(app(), fixture, 'wrong');
    expect(res.status).toBe(401);
  });

  it('fails closed without an ingest key', async () => {
    const a = ingestRoutes({ ingestPrivateSeed: undefined, tokens: new Set(['tok']) });
    const res = await post(a, fixture);
    expect(res.status).toBe(503);
  });

  it('enforces per-batch volume caps before invoking the sink', async () => {
    let called = 0;
    const actionLimited = app(() => { called++; }, { maxActions: 2 });
    const res = await post(actionLimited, fixtureV2);
    expect(res.status).toBe(413);
    expect(called).toBe(0);
    const body = (await res.json()) as { error: string; actions: number; maxActions: number };
    expect(body.maxActions).toBe(2);
    expect(body.actions).toBe(7);
    // The same batch succeeds once the cap allows it.
    const ok = await post(
      app((b) => { expect(b.batchId).toBe(fixtureV2.batchId); called++; }, { maxActions: 50 }),
      fixtureV2,
    );
    expect(ok.status).toBe(200);
    expect(called).toBe(1);
    // Turn cap is enforced independently.
    const turnLimited = app(undefined, { maxTurns: 1 });
    const turnRes = await post(turnLimited, fixtureV2);
    expect(turnRes.status).toBe(413);
    expect(((await turnRes.json()) as { maxTurns: number }).maxTurns).toBe(1);
  });

  it('rejects tampered seals and invalid schemas', async () => {
    const a = app();
    const sealed = seal(kp.publicKey, new TextEncoder().encode(JSON.stringify(fixture)));
    sealed[sealed.length - 1] ^= 0xff;
    const tampered = await a.request('/api/v1/ingest/batch', {
      method: 'POST',
      headers: { Authorization: 'Bearer tok', 'X-Aperture-Batch-Id': fixture.batchId },
      body: sealed,
    });
    expect(tampered.status).toBe(400);

    const bad = { ...fixture, batchId: 'batch_bad', schemaVersion: 99 } as unknown as IngestBatch;
    const res = await post(a, bad);
    expect(res.status).toBe(422);
  });
});
