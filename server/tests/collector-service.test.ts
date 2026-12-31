import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCollectorApp } from '../src/collector/service.js';
import { DirCollectorStore } from '../src/collector/dir-store.js';
import { verifyCollectorStore } from '../src/collector/verify.js';
import { verifyCollectorReceipt } from '../src/audit/protocol.js';
import { generateSignKey } from '../src/crypto/sign.js';
import { auditKeyFingerprint } from '../src/audit/core.js';
import {
  READ_TOKEN, WRITE_TOKEN, makeBatch, makeCheckpointArtifact, makeCollectorConfig, makeEntries,
} from './collector-helpers.js';

const roots: string[] = [];
function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-collector-service-'));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function setup(overrides = {}) {
  const dir = tempRoot();
  const f = makeCollectorConfig(dir, overrides);
  const store = new DirCollectorStore(dir);
  const app = createCollectorApp({ config: f.config, store });
  return { dir, store, app, ...f };
}

function headers(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
}

describe('collector HTTP service', () => {
  const chainId = 'chain_service';

  it('enforces separate read/write tokens, method limits, and leaks no secrets', async () => {
    const f = setup();
    expect((await f.app.request('/healthz')).status).toBe(200);
    expect((await f.app.request('/v1/info')).status).toBe(401);
    expect((await f.app.request('/v1/info', { headers: headers(WRITE_TOKEN) })).status).toBe(403);
    const info = await f.app.request('/v1/info', { headers: headers(READ_TOKEN) });
    expect(info.status).toBe(200);
    const infoText = await info.text();
    expect(infoText).toContain(f.config.collectorKeyFingerprint);
    expect(infoText).toContain(f.config.serverKeyFingerprint);
    expect(infoText).not.toContain(READ_TOKEN);
    expect(infoText).not.toContain(WRITE_TOKEN);
    expect(infoText).not.toContain(Buffer.from(f.config.signingSeed).toString('base64'));

    const entries = makeEntries(2);
    const batch = makeBatch(f.serverSeed, chainId, entries);
    expect((await f.app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers(READ_TOKEN), body: JSON.stringify(batch),
    })).status).toBe(403);
    expect((await f.app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers('wrong'.repeat(8)), body: JSON.stringify(batch),
    })).status).toBe(401);
    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      const res = await f.app.request(`/v1/chains/${chainId}/entries`, {
        method, headers: headers(WRITE_TOKEN),
      });
      expect(res.status, method).toBe(405);
      expect(res.headers.get('allow')).toBe('GET, POST');
    }
    expect((await f.app.request('/v1/unknown', { headers: headers(READ_TOKEN) })).status).toBe(404);
  });

  it('accepts contiguous signed batches, rejects gaps/forks/bad hashes, and serves bounded reads', async () => {
    const f = setup();
    const entries = makeEntries(4);
    const post = (body: unknown, token = WRITE_TOKEN) => f.app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers(token), body: typeof body === 'string' ? body : JSON.stringify(body),
    });
    const get = (path: string) => f.app.request(path, { headers: headers(READ_TOKEN) });

    expect((await post('{not json')).status).toBe(400);
    expect((await post({})).status).toBe(422);
    expect((await post(makeBatch(f.serverSeed, 'other_chain', entries.slice(0, 2)))).status).toBe(422);
    const wrongKey = generateSignKey(65);
    expect((await post(makeBatch(wrongKey.privateSeed, chainId, entries.slice(0, 2)))).status).toBe(422);

    const altered = entries.slice(0, 2).map((e) => ({ ...e }));
    altered[0] = { ...altered[0]!, action: 'tampered.action' };
    expect((await post(makeBatch(f.serverSeed, chainId, altered))).status).toBe(422);

    const batch1 = makeBatch(f.serverSeed, chainId, entries.slice(0, 2));
    const created = await post(batch1);
    expect(created.status).toBe(201);
    const createdBody = await created.json() as { receipt: { receiptId: string; rowCount: number }; duplicate: boolean; head: { rowCount: number; lastSeq: number } };
    expect(createdBody.duplicate).toBe(false);
    expect(createdBody.head).toMatchObject({ rowCount: 2, lastSeq: 2 });
    expect(verifyCollectorReceipt(f.collectorPublicKey, createdBody.receipt)).toBe(true);

    const duplicate = await post(batch1);
    expect(duplicate.status).toBe(200);
    const duplicateBody = await duplicate.json() as { receipt: { receiptId: string }; duplicate: boolean };
    expect(duplicateBody.duplicate).toBe(true);
    expect(duplicateBody.receipt.receiptId).toBe(createdBody.receipt.receiptId);

    const overlapEntries = makeEntries(2, { tag: 'overlap' });
    expect((await post(makeBatch(f.serverSeed, chainId, overlapEntries))).status).toBe(409);
    // Gap: seq 4 after head seq 2.
    expect((await post(makeBatch(f.serverSeed, chainId, entries.slice(3)))).status).toBe(409);
    // Fork: seq 3 with wrong previous hash.
    const forkEntries = makeEntries(1, { startSeq: 3, tag: 'fork' });
    expect((await post(makeBatch(f.serverSeed, chainId, forkEntries))).status).toBe(409);

    const batch2 = makeBatch(f.serverSeed, chainId, entries.slice(2));
    expect((await post(batch2)).status).toBe(201);
    const headRes = await get(`/v1/chains/${chainId}/head`);
    expect(headRes.status).toBe(200);
    const head = await headRes.json() as { entries: { rowCount: number; lastSeq: number; headHash: string } };
    expect(head.entries).toMatchObject({ rowCount: 4, lastSeq: 4, headHash: entries[3]!.entryHash });

    const page1 = await get(`/v1/chains/${chainId}/entries?afterSeq=1&limit=2`);
    expect(page1.status).toBe(200);
    const page1Body = await page1.json() as { entries: { seq: number }[]; hasMore: boolean; nextAfterSeq: number };
    expect(page1Body.entries.map((e) => e.seq)).toEqual([2, 3]);
    expect(page1Body.hasMore).toBe(true);
    expect(page1Body.nextAfterSeq).toBe(3);
    const all = await get(`/v1/chains/${chainId}/entries?limit=100`);
    const allBody = await all.json() as { entries: { seq: number }[]; hasMore: boolean };
    expect(allBody.entries.map((e) => e.seq)).toEqual([1, 2, 3, 4]);
    expect(allBody.hasMore).toBe(false);
    expect((await get(`/v1/chains/${chainId}/entries?limit=0`)).status).toBe(422);
    expect((await get(`/v1/chains/${chainId}/entries?afterSeq=-1`)).status).toBe(422);
    expect((await get('/v1/chains/unknown/head')).status).toBe(404);

    const cp1 = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
    });
    const cpPost = await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cp1),
    });
    expect(cpPost.status).toBe(201);
    const cpBody = await cpPost.json() as { receipt: { receiptId: string; kind: string }; duplicate: boolean };
    expect(cpBody.receipt.kind).toBe('checkpoint');
    expect(verifyCollectorReceipt(f.collectorPublicKey, cpBody.receipt)).toBe(true);
    const cpDup = await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cp1),
    });
    expect(cpDup.status).toBe(200);
    const cpDupBody = await cpDup.json() as { receipt: { receiptId: string }; duplicate: boolean };
    expect(cpDupBody.receipt.receiptId).toBe(cpBody.receipt.receiptId);

    const cp2 = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 2, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
    });
    const cp2Post = await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cp2),
    });
    expect(cp2Post.status).toBe(201);
    const cpGap = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 4, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    expect((await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cpGap),
    })).status).toBe(409);
    const cpConflict = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 2, headEntry: entries[2]!, rowCount: 3,
      previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
    });
    expect((await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cpConflict),
    })).status).toBe(409);
    const cpBadLink = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 3, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: 'ckpt_wrong', headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    expect((await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cpBadLink),
    })).status).toBe(409);
    const cpTampered = { ...makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 3, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    }), rowCount: 5 };
    expect((await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cpTampered),
    })).status).toBe(422);

    const cpList = await get(`/v1/chains/${chainId}/checkpoints?afterSeq=0&limit=10`);
    expect(cpList.status).toBe(200);
    const cpListBody = await cpList.json() as { checkpoints: { checkpointSeq: number }[] };
    expect(cpListBody.checkpoints.map((c) => c.checkpointSeq)).toEqual([1, 2]);

    const exp = await get(`/v1/chains/${chainId}/export`);
    expect(exp.status).toBe(200);
    const expBody = await exp.json() as {
      format: string; chainId: string; entries: unknown[]; checkpoints: unknown[]; receipts: unknown[];
    };
    expect(expBody.format).toBe('aperture-audit-chain-v1');
    expect(expBody.chainId).toBe(chainId);
    expect(expBody.entries).toHaveLength(4);
    expect(expBody.checkpoints).toHaveLength(2);
    expect(expBody.receipts).toHaveLength(4);

    const verified = await verifyCollectorStore({
      store: f.store,
      serverPublicKey: f.serverPublicKey,
      collectorPublicKey: f.collectorPublicKey,
    });
    expect(verified.ok, JSON.stringify(verified)).toBe(true);
    expect(verified.chains[0]).toMatchObject({ chainId, entries: 4, checkpoints: 2, receipts: 4 });

    // Tampering with a stored entry file is detected offline.
    const entriesDir = join(f.dir, chainId, 'entries');
    const file = readdirSync(entriesDir)[0]!;
    const path = join(entriesDir, file);
    writeFileSync(path, readFileSync(path, 'utf8').replace('test.action.1', 'tampered.offline'));
    const tampered = await verifyCollectorStore({
      store: f.store, serverPublicKey: f.serverPublicKey, collectorPublicKey: f.collectorPublicKey,
    });
    expect(tampered.ok).toBe(false);
    expect(tampered.chains[0]?.errors.join(' ')).toContain('audit chain invalid');
  });

  it('accepts sensor-signed chains with a pinned sensor key and separate sensor write token', async () => {
    const sensorKey = generateSignKey(65);
    const sensorFp = auditKeyFingerprint(sensorKey.publicKey);
    const sensorChain = `sensor-${sensorFp}-${'a'.repeat(12)}`;
    const sensorWrite = 's'.repeat(48);
    const f = setup({
      sensorPublicKeys: [{ fingerprint: sensorFp, publicKey: sensorKey.publicKey }],
      sensorWriteToken: sensorWrite,
    });
    const entries = makeEntries(2);
    const sensorBatch = makeBatch(sensorKey.privateSeed, sensorChain, entries);
    const post = (chain: string, token: string, body: unknown) => f.app.request(`/v1/chains/${chain}/entries`, {
      method: 'POST', headers: headers(token), body: JSON.stringify(body),
    });
    expect((await post(sensorChain, WRITE_TOKEN, sensorBatch)).status).toBe(403);
    expect((await post(sensorChain, sensorWrite, sensorBatch)).status).toBe(201);
    const duplicate = await post(sensorChain, sensorWrite, sensorBatch);
    expect(duplicate.status).toBe(200);

    const serverBatch = makeBatch(f.serverSeed, chainId, entries);
    expect((await post(chainId, sensorWrite, serverBatch)).status).toBe(403);
    expect((await post(sensorChain, sensorWrite, makeBatch(f.serverSeed, sensorChain, entries))).status).toBe(422);
    const unknownChain = `sensor-${'f'.repeat(16)}-${'b'.repeat(12)}`;
    expect((await post(unknownChain, sensorWrite, makeBatch(sensorKey.privateSeed, unknownChain, entries))).status).toBe(422);

    const cp = makeCheckpointArtifact(sensorKey.privateSeed, {
      chainId: sensorChain, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
    });
    const cpRes = await f.app.request(`/v1/chains/${sensorChain}/checkpoints`, {
      method: 'POST', headers: headers(sensorWrite), body: JSON.stringify(cp),
    });
    expect(cpRes.status).toBe(201);
    const info = await f.app.request('/v1/info', { headers: headers(READ_TOKEN) });
    const infoBody = await info.json() as { sensorKeyFingerprints: string[]; sensorWriteTokenConfigured: boolean };
    expect(infoBody.sensorKeyFingerprints).toContain(sensorFp);
    expect(infoBody.sensorWriteTokenConfigured).toBe(true);

    const exportRes = await f.app.request(`/v1/chains/${sensorChain}/export`, { headers: headers(READ_TOKEN) });
    const exportBody = await exportRes.json() as {
      collector: { signerKind: string; signerKeyFingerprint: string };
    };
    expect(exportBody.collector.signerKind).toBe('sensor');
    expect(exportBody.collector.signerKeyFingerprint).toBe(sensorFp);

    const withSensorKey = await verifyCollectorStore({
      store: f.store,
      serverPublicKey: f.serverPublicKey,
      sensorPublicKeys: [sensorKey.publicKey],
      collectorPublicKey: f.collectorPublicKey,
    });
    expect(withSensorKey.ok, JSON.stringify(withSensorKey)).toBe(true);
    expect(withSensorKey.chains.find((c) => c.chainId === sensorChain)?.ok).toBe(true);
    const withoutSensorKey = await verifyCollectorStore({
      store: f.store,
      serverPublicKey: f.serverPublicKey,
      collectorPublicKey: f.collectorPublicKey,
    });
    expect(withoutSensorKey.ok).toBe(false);
    expect(withoutSensorKey.chains.find((c) => c.chainId === sensorChain)?.errors.join(' '))
      .toContain('sensor signing public key not provided');
  });

  it('enforces per-sensor write tokens bound to each sensor key fingerprint', async () => {
    const keyA = generateSignKey(65);
    const keyB = generateSignKey(65);
    const fpA = auditKeyFingerprint(keyA.publicKey);
    const fpB = auditKeyFingerprint(keyB.publicKey);
    const chainA = `sensor-${fpA}-${'1'.repeat(12)}`;
    const chainB = `sensor-${fpB}-${'2'.repeat(12)}`;
    const tokenA = 'a'.repeat(48);
    const tokenB = 'b'.repeat(48);
    const f = setup({
      sensorPublicKeys: [
        { fingerprint: fpA, publicKey: keyA.publicKey },
        { fingerprint: fpB, publicKey: keyB.publicKey },
      ],
      sensorWriteTokens: { [fpA]: tokenA, [fpB]: tokenB },
    });
    const entries = makeEntries(2);
    const post = (chain: string, token: string, body: unknown) => f.app.request(`/v1/chains/${chain}/entries`, {
      method: 'POST', headers: headers(token), body: JSON.stringify(body),
    });
    const batchA = makeBatch(keyA.privateSeed, chainA, entries);
    const batchB = makeBatch(keyB.privateSeed, chainB, entries);
    expect((await post(chainA, tokenA, batchA)).status).toBe(201);
    expect((await post(chainA, tokenB, batchA)).status).toBe(403);
    expect((await post(chainA, WRITE_TOKEN, batchA)).status).toBe(403);
    expect((await post(chainB, tokenB, batchB)).status).toBe(201);
    expect((await post(chainB, tokenA, batchB)).status).toBe(403);
    expect((await post(chainId, tokenA, makeBatch(f.serverSeed, chainId, entries))).status).toBe(403);
  });

  it('rejects checkpoints until their entries are collected and enforces a pinned chain id', async () => {
    const f = setup();
    const entries = makeEntries(2);
    const cp = makeCheckpointArtifact(f.serverSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[0]!, rowCount: 1, previous: null,
    });
    const res = await f.app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(cp),
    });
    expect(res.status).toBe(409);

    const pinnedDir = tempRoot();
    const pinned = makeCollectorConfig(pinnedDir, { chainId: 'chain_pinned' });
    const app = createCollectorApp({ config: pinned.config, store: new DirCollectorStore(pinnedDir) });
    expect((await app.request(`/v1/chains/${chainId}/head`, { headers: headers(READ_TOKEN) })).status).toBe(404);
    const batch = makeBatch(pinned.serverSeed, chainId, entries);
    expect((await app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(batch),
    })).status).toBe(404);
  });

  it('enforces the configured request body limit', async () => {
    const f = setup({ maxBodyBytes: 1024 });
    const entries = makeEntries(40);
    const batch = makeBatch(f.serverSeed, chainId, entries);
    const res = await f.app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(batch),
    });
    expect(res.status).toBe(413);
  });
});
