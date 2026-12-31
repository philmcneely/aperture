import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { generateSignKey } from '../src/crypto/sign.js';
import { auditKeyFingerprint } from '../src/audit/core.js';
import { signCollectorReceipt, verifyCollectorReceipt } from '../src/audit/protocol.js';
import { S3CollectorStore } from '../src/collector/s3-store.js';
import { StoreConflictError, StoreLimitError } from '../src/collector/store.js';
import type { ReceiptFactory } from '../src/collector/store.js';
import { verifyCollectorStore } from '../src/collector/verify.js';
import { makeBatch, makeCheckpointArtifact, makeEntries } from './collector-helpers.js';

interface FakeS3Object {
  body: string;
  versionId: string;
  etag: string;
  input: Record<string, unknown>;
}

class FakeCollectorS3 {
  readonly objects = new Map<string, FakeS3Object>();
  version = 0;

  async send(command: unknown): Promise<unknown> {
    const input = (command as { input: Record<string, unknown> }).input;
    if ('Key' in input && 'Body' in input) {
      const key = String(input['Key']);
      if (input['IfNoneMatch'] !== '*') throw new Error('missing IfNoneMatch');
      if (this.objects.has(key)) {
        throw Object.assign(new Error('precondition failed'), {
          name: 'PreconditionFailed', $metadata: { httpStatusCode: 412 },
        });
      }
      this.version++;
      const versionId = `v${this.version}`;
      const etag = `etag-${this.version}`;
      this.objects.set(key, { body: String(input['Body']), versionId, etag, input });
      return { VersionId: versionId, ETag: etag };
    }
    if ('Key' in input) {
      const obj = this.objects.get(String(input['Key']));
      if (!obj) {
        throw Object.assign(new Error('not found'), {
          name: 'NoSuchKey', $metadata: { httpStatusCode: 404 },
        });
      }
      return {
        VersionId: obj.versionId,
        ETag: obj.etag,
        ContentLength: Buffer.byteLength(obj.body, 'utf8'),
        Body: { transformToString: async () => obj.body },
      };
    }
    if ('Prefix' in input) {
      const prefix = String(input['Prefix']);
      const max = typeof input['MaxKeys'] === 'number' ? input['MaxKeys'] : 1000;
      const contents = [...this.objects.keys()]
        .filter((key) => key.startsWith(prefix))
        .sort()
        .slice(0, max)
        .map((Key) => ({ Key }));
      return { Contents: contents, IsTruncated: false };
    }
    throw new Error('unexpected command');
  }
}

describe('S3 Object Lock collector store', () => {
  const chainId = 'chain_s3_store';
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const fingerprint = auditKeyFingerprint(collector.publicKey);

  function storeWith(fake: FakeCollectorS3): S3CollectorStore {
    return new S3CollectorStore({
      kind: 's3', bucket: 'bucket', prefix: 'collector', region: 'us-east-1',
      objectLockMode: 'governance', retentionDays: 30,
    }, {
      client: fake,
      now: () => new Date('2026-12-30T12:00:00.000Z'),
    });
  }

  function entriesFactory(batch: ReturnType<typeof makeBatch>): ReceiptFactory {
    return (storage, storedAt, totalRowCount) => signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fingerprint}`,
      collectorKeyFingerprint: fingerprint,
      chainId,
      kind: 'entries',
      firstSeq: batch.firstSeq,
      lastSeq: batch.lastSeq,
      rowCount: totalRowCount,
      headHash: batch.lastEntryHash,
      checkpointId: null,
      storage,
      storedAt,
    });
  }

  function checkpointFactory(checkpoint: ReturnType<typeof makeCheckpointArtifact>): ReceiptFactory {
    return (storage, storedAt, totalRowCount) => signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fingerprint}`,
      collectorKeyFingerprint: fingerprint,
      chainId,
      kind: 'checkpoint',
      firstSeq: null,
      lastSeq: null,
      rowCount: totalRowCount,
      headHash: checkpoint.headHash,
      checkpointId: checkpoint.checkpointId,
      storage,
      storedAt,
    });
  }

  it('writes conditional Object Lock objects, dedups retries, rejects conflicts, and reads/verifies', async () => {
    const fake = new FakeCollectorS3();
    const store = storeWith(fake);
    const entries = makeEntries(4);
    const batch1 = makeBatch(server.privateSeed, chainId, entries.slice(0, 2));
    const batch2 = makeBatch(server.privateSeed, chainId, entries.slice(2));
    const first = await store.appendEntries(chainId, batch1, entriesFactory(batch1));
    expect(first.duplicate).toBe(false);
    expect(first.receipt.storage.backend).toBe('s3');
    expect(first.receipt.storage.uri).toContain(`s3://bucket/collector/${chainId}/entries/`);
    expect(verifyCollectorReceipt(collector.publicKey, first.receipt)).toBe(true);

    const putInputs = [...fake.objects.values()].map((o) => o.input);
    expect(putInputs.every((i) => i['IfNoneMatch'] === '*')).toBe(true);
    expect(putInputs.some((i) => i['ObjectLockMode'] === 'GOVERNANCE')).toBe(true);
    expect(putInputs.some((i) => i['ObjectLockRetainUntilDate'] instanceof Date)).toBe(true);

    const duplicate = await store.appendEntries(chainId, batch1, entriesFactory(batch1));
    expect(duplicate.duplicate).toBe(true);
    expect(duplicate.receipt.receiptId).toBe(first.receipt.receiptId);
    const overlap = makeBatch(server.privateSeed, chainId, makeEntries(2, { tag: 'other' }));
    await expect(store.appendEntries(chainId, overlap, entriesFactory(overlap))).rejects.toBeInstanceOf(StoreConflictError);

    const second = await store.appendEntries(chainId, batch2, entriesFactory(batch2));
    expect(second.duplicate).toBe(false);
    expect(second.receipt.rowCount).toBe(4);
    expect(await store.listChains()).toEqual([chainId]);
    expect(await store.chainExists(chainId)).toBe(true);
    expect(await store.chainExists('missing')).toBe(false);
    expect(await store.getEntriesHead(chainId)).toMatchObject({
      rowCount: 4, firstSeq: 1, lastSeq: 4, headHash: entries[3]!.entryHash,
    });
    expect((await store.getEntriesBatch(chainId, 1, 2, entries[1]!.entryHash))?.entries).toHaveLength(2);
    const page = await store.listEntries(chainId, 1, 2);
    expect(page.entries.map((e) => e.seq)).toEqual([2, 3]);
    expect(page.hasMore).toBe(true);
    await expect(store.listAllEntries(chainId, 2)).rejects.toBeInstanceOf(StoreLimitError);
    expect(await store.listAllEntries(chainId, 10)).toHaveLength(4);

    const cp1 = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[0]!, rowCount: 1, previous: null,
    });
    const cp2 = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 2, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
    });
    const cpGap = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 4, headEntry: entries[3]!, rowCount: 4,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    const c1 = await store.appendCheckpoint(chainId, cp1, checkpointFactory(cp1));
    expect(c1.duplicate).toBe(false);
    expect((await store.appendCheckpoint(chainId, cp1, checkpointFactory(cp1))).duplicate).toBe(true);
    expect((await store.appendCheckpoint(chainId, cp2, checkpointFactory(cp2))).duplicate).toBe(false);
    await expect(store.appendCheckpoint(chainId, cpGap, checkpointFactory(cpGap)))
      .rejects.toBeInstanceOf(StoreConflictError);
    expect((await store.getLatestCheckpoint(chainId))?.checkpoint.checkpointId).toBe(cp2.checkpointId);
    expect((await store.getCheckpoint(chainId, cp1.checkpointId))?.checkpoint.checkpointId).toBe(cp1.checkpointId);
    expect((await store.listCheckpoints(chainId, 0, 1)).checkpoints.map((c) => c.checkpointSeq)).toEqual([1]);
    expect(await store.listAllCheckpoints(chainId, 10)).toHaveLength(2);
    expect(await store.listAllReceipts(chainId, 10)).toHaveLength(4);
    expect(await store.checkpointMatchesEntries(chainId, 1, 1, entries[0]!.entryHash)).toEqual({ ok: true });
    expect((await store.checkpointMatchesEntries(chainId, 3, 2, entries[2]!.entryHash)).ok).toBe(false);

    const verified = await verifyCollectorStore({
      store, serverPublicKey: server.publicKey, collectorPublicKey: collector.publicKey,
    });
    expect(verified.ok, JSON.stringify(verified)).toBe(true);
    expect(verified.chains[0]).toMatchObject({ entries: 4, checkpoints: 2, receipts: 4 });
  });

  it('never imports or references delete operations', () => {
    const source = readFileSync(new URL('../src/collector/s3-store.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/DeleteObjectCommand|deleteObject\s*\(/);
  });
});
