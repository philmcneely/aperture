import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  auditKeyFingerprint, verifyCheckpointLinksWithKeys,
} from '../src/audit/core.js';
import {
  signCollectorReceipt, verifyCollectorReceiptWithKeys,
} from '../src/audit/protocol.js';
import { verifyExportBundle } from '../src/audit/verify.js';
import { auditAnchorConfigFromEnv } from '../src/audit/anchor/config.js';
import { CollectorClient } from '../src/audit/anchor/collector-client.js';
import { generateSignKey } from '../src/crypto/sign.js';
import { collectorConfigFromEnv } from '../src/collector/config.js';
import { createCollectorApp } from '../src/collector/service.js';
import { DirCollectorStore } from '../src/collector/dir-store.js';
import { verifyCollectorStore } from '../src/collector/verify.js';
import {
  WRITE_TOKEN, b64, envForCollector, makeBatch,
  makeCheckpointArtifact, makeCollectorConfig, makeEntries,
} from './collector-helpers.js';

const roots: string[] = [];
function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-key-rotation-'));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function headers(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
}

describe('dual-key rotation and continuity', () => {
  const keyA = generateSignKey(65);
  const keyB = generateSignKey(65);
  const chainId = 'chain_rotation';
  const entries = makeEntries(4);

  const cp1 = makeCheckpointArtifact(keyA.privateSeed, {
    chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
  });
  const cp2 = makeCheckpointArtifact(keyB.privateSeed, {
    chainId, checkpointSeq: 2, headEntry: entries[3]!, rowCount: 4,
    previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
  });

  it('accepts a rotation checkpoint linked to the old signed head and rejects wrong keys', () => {
    expect(verifyCheckpointLinksWithKeys([keyA.publicKey, keyB.publicKey], [cp1, cp2]).ok).toBe(true);
    // Wrong/incomplete pin sets cannot silently drop either side of the rotation.
    expect(verifyCheckpointLinksWithKeys([keyA.publicKey], [cp1, cp2]).ok).toBe(false);
    expect(verifyCheckpointLinksWithKeys([keyB.publicKey], [cp1, cp2]).ok).toBe(false);
    expect(verifyCheckpointLinksWithKeys([generateSignKey(65).publicKey], [cp1]).ok).toBe(false);
  });

  it('rejects key rollback/downgrade and broken rotation continuity', () => {
    const downgraded = makeCheckpointArtifact(keyA.privateSeed, {
      chainId, checkpointSeq: 3, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    const result = verifyCheckpointLinksWithKeys(
      [keyA.publicKey, keyB.publicKey], [cp1, cp2, downgraded],
    );
    expect(result.ok).toBe(false);
    expect(result.reason).toContain('rollback or downgrade');

    const brokenLink = makeCheckpointArtifact(keyB.privateSeed, {
      chainId, checkpointSeq: 2, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: 'ckpt_wrong', headHash: cp1.headHash, rowCount: cp1.rowCount },
    });
    expect(verifyCheckpointLinksWithKeys(
      [keyA.publicKey, keyB.publicKey], [cp1, brokenLink],
    ).reason).toContain('previous checkpoint link mismatch');
  });

  it('verifies historical exports with a pinned old+new key set only', () => {
    const bundle = {
      format: 'aperture-audit-chain-v1',
      chainId,
      entries,
      checkpoint: cp2,
      checkpoints: [cp1, cp2],
    };
    expect(verifyExportBundle(bundle, {
      publicKeys: [keyA.publicKey, keyB.publicKey], expectedChainId: chainId,
    }).ok).toBe(true);
    expect(verifyExportBundle(bundle, { publicKey: keyA.publicKey }).ok).toBe(false);
    expect(verifyExportBundle(bundle, { publicKey: keyB.publicKey }).ok).toBe(false);
  });

  it('verifies historical collector receipts with a pinned old+new key set', () => {
    const oldReceipt = signCollectorReceipt(keyA.privateSeed, {
      collectorId: 'collector_old', chainId, kind: 'entries', firstSeq: 1, lastSeq: 2,
      rowCount: 2, headHash: entries[1]!.entryHash, checkpointId: null,
      storage: { backend: 'dir', uri: 'old/entries' }, storedAt: '2026-12-30T12:00:00.000Z',
    });
    const newReceipt = signCollectorReceipt(keyB.privateSeed, {
      collectorId: 'collector_new', chainId, kind: 'checkpoint', firstSeq: null, lastSeq: null,
      rowCount: 4, headHash: entries[3]!.entryHash, checkpointId: cp2.checkpointId,
      storage: { backend: 'dir', uri: 'new/checkpoint' }, storedAt: '2026-12-30T12:05:00.000Z',
    });
    expect(verifyCollectorReceiptWithKeys([keyA.publicKey, keyB.publicKey], oldReceipt)).toBe(true);
    expect(verifyCollectorReceiptWithKeys([keyA.publicKey, keyB.publicKey], newReceipt)).toBe(true);
    expect(verifyCollectorReceiptWithKeys([keyA.publicKey], newReceipt)).toBe(false);
    expect(verifyCollectorReceiptWithKeys([generateSignKey(65).publicKey], oldReceipt)).toBe(false);
  });

  it('collector accepts rotated server keys, pins both, and rejects downgrade/unknown keys', async () => {
    const dir = tempRoot();
    const base = makeCollectorConfig(dir);
    const config = {
      ...base.config,
      serverPublicKey: keyA.publicKey,
      serverKeyFingerprint: auditKeyFingerprint(keyA.publicKey),
      serverPublicKeys: [
        { fingerprint: auditKeyFingerprint(keyA.publicKey), publicKey: keyA.publicKey },
        { fingerprint: auditKeyFingerprint(keyB.publicKey), publicKey: keyB.publicKey },
      ],
    };
    const store = new DirCollectorStore(dir);
    const app = createCollectorApp({ config, store });
    const postEntries = (body: unknown) => app.request(`/v1/chains/${chainId}/entries`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(body),
    });
    const postCheckpoint = (body: unknown) => app.request(`/v1/chains/${chainId}/checkpoints`, {
      method: 'POST', headers: headers(WRITE_TOKEN), body: JSON.stringify(body),
    });

    const batchA = makeBatch(keyA.privateSeed, chainId, entries.slice(0, 2));
    const batchB = makeBatch(keyB.privateSeed, chainId, entries.slice(2));
    expect((await postEntries(batchA)).status).toBe(201);
    expect((await postEntries(batchB)).status).toBe(201);
    const unknownKey = generateSignKey(65);
    const unknownBatch = makeBatch(unknownKey.privateSeed, chainId, makeEntries(1, { startSeq: 5 }));
    expect((await postEntries(unknownBatch)).status).toBe(422);
    expect((await postCheckpoint(cp1)).status).toBe(201);
    expect((await postCheckpoint(cp2)).status).toBe(201);

    const downgraded = makeCheckpointArtifact(keyA.privateSeed, {
      chainId, checkpointSeq: 3, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    const downgradeRes = await postCheckpoint(downgraded);
    expect(downgradeRes.status).toBe(409);
    expect(await downgradeRes.text()).toContain('rollback or downgrade');

    const verified = await verifyCollectorStore({
      store,
      serverPublicKeys: [keyA.publicKey, keyB.publicKey],
      collectorPublicKey: base.collectorPublicKey,
    });
    expect(verified.ok, JSON.stringify(verified)).toBe(true);
    const wrongKeys = await verifyCollectorStore({
      store,
      serverPublicKeys: [keyB.publicKey],
      collectorPublicKey: base.collectorPublicKey,
    });
    expect(wrongKeys.ok).toBe(false);
  });

  it('collector key rotation keeps old and new receipt keys verifiable', async () => {
    const oldKey = generateSignKey(65);
    const newKey = generateSignKey(65);
    const serverKey = generateSignKey(65);
    const chainId = 'chain_collector_rotation';
    const serverEntries = makeEntries(2);
    const serverCp = makeCheckpointArtifact(serverKey.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: serverEntries[1]!, rowCount: 2, previous: null,
    });
    const tick = new Date().toISOString();
    const receiptFor = (key: typeof oldKey, uri: string) => signCollectorReceipt(key.privateSeed, {
      collectorId: `collector_${auditKeyFingerprint(key.publicKey)}`,
      chainId, kind: 'entries', firstSeq: 1, lastSeq: 2, rowCount: 2,
      headHash: serverEntries[1]!.entryHash, checkpointId: null,
      storage: { backend: 'dir', uri }, storedAt: tick,
    });
    const oldReceipt = receiptFor(oldKey, 'old');
    const newReceipt = receiptFor(newKey, 'new');
    const bundle = {
      format: 'aperture-audit-chain-v1',
      chainId,
      entries: serverEntries,
      checkpoint: serverCp,
      checkpoints: [serverCp],
      anchors: [oldReceipt, newReceipt],
    };
    const withBoth = verifyExportBundle(bundle, {
      publicKeys: [serverKey.publicKey],
      collectorPublicKeys: [oldKey.publicKey, newKey.publicKey],
    });
    expect(withBoth.ok, JSON.stringify(withBoth)).toBe(true);
    expect(withBoth.anchored).toBe(true);
    const withOldOnly = verifyExportBundle(bundle, {
      publicKeys: [serverKey.publicKey],
      collectorPublicKeys: [oldKey.publicKey],
    });
    expect(withOldOnly.ok).toBe(false);
  });

  it('server anchor client verifies collector receipts across a key-set rotation window', async () => {
    const serverKey = generateSignKey(65);
    const oldCollector = generateSignKey(65);
    const newCollector = generateSignKey(65);
    const chainId = 'chain_anchor_receipt_rotation';
    const serverEntries = makeEntries(1);
    const cp = makeCheckpointArtifact(serverKey.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: serverEntries[0]!, rowCount: 1, previous: null,
    });
    const receiptWith = (collector: typeof oldCollector) => signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${auditKeyFingerprint(collector.publicKey)}`,
      chainId, kind: 'checkpoint', firstSeq: null, lastSeq: null,
      rowCount: cp.rowCount, headHash: cp.headHash, checkpointId: cp.checkpointId,
      storage: { backend: 'dir', uri: 'collector' }, storedAt: '2026-12-30T12:00:00.000Z',
    });
    const clientFor = (receipt: unknown, keys: Uint8Array[]) => new CollectorClient({
      baseUrl: 'https://collector.example',
      writeToken: 'w'.repeat(48),
      collectorPublicKeys: keys,
      timeoutMs: 5000,
      fetchImpl: async () => new Response(JSON.stringify({ receipt, duplicate: false }), {
        status: 201, headers: { 'content-type': 'application/json' },
      }),
    });
    const oldReceipt = receiptWith(oldCollector);
    const newReceipt = receiptWith(newCollector);
    await expect(clientFor(oldReceipt, [oldCollector.publicKey, newCollector.publicKey]).postCheckpoint(cp))
      .resolves.toMatchObject({ receipt: { collectorKeyFingerprint: auditKeyFingerprint(oldCollector.publicKey) } });
    await expect(clientFor(newReceipt, [oldCollector.publicKey, newCollector.publicKey]).postCheckpoint(cp))
      .resolves.toMatchObject({ receipt: { collectorKeyFingerprint: auditKeyFingerprint(newCollector.publicKey) } });
    await expect(clientFor(newReceipt, [oldCollector.publicKey]).postCheckpoint(cp))
      .rejects.toThrow(/collector receipt signature or shape invalid/);
  });

  it('parses pinned key-set environments for collector and anchor client', () => {
    const dir = tempRoot();
    const collectorSeed = generateSignKey(65);
    const serverA = generateSignKey(65).publicKey;
    const serverB = generateSignKey(65).publicKey;
    const cfg = collectorConfigFromEnv(envForCollector(dir, serverA, collectorSeed.privateSeed, {
      APERTURE_COLLECTOR_SERVER_PUBLIC_KEY: undefined,
      APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS: `${b64(serverA)},${b64(serverB)}`,
    }));
    expect(cfg.serverPublicKeys.map((k) => k.fingerprint)).toEqual([
      auditKeyFingerprint(serverA), auditKeyFingerprint(serverB),
    ]);
    expect(cfg.serverKeyFingerprint).toBe(auditKeyFingerprint(serverA));

    const oldCollector = generateSignKey(65);
    const newCollector = generateSignKey(65);
    const anchor = auditAnchorConfigFromEnv({
      APERTURE_AUDIT_ANCHOR_SINKS: 'collector',
      APERTURE_AUDIT_COLLECTOR_URL: 'https://collector.example',
      APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN: 'w'.repeat(48),
      APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS: `${b64(oldCollector.publicKey)}\n${b64(newCollector.publicKey)}`,
    });
    const sink = anchor.sinks[0];
    expect(sink?.kind).toBe('collector');
    if (sink?.kind === 'collector') {
      expect(sink.collectorPublicKeys).toHaveLength(2);
      expect(sink.collectorKeyFingerprints).toEqual([
        auditKeyFingerprint(oldCollector.publicKey), auditKeyFingerprint(newCollector.publicKey),
      ]);
    }
  });
});
