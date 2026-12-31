import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateSignKey } from '../src/crypto/sign.js';
import { auditKeyFingerprint } from '../src/audit/core.js';
import { signCollectorReceipt, verifyCollectorReceipt } from '../src/audit/protocol.js';
import { DirCollectorStore } from '../src/collector/dir-store.js';
import {
  StoreConflictError, StoreCorruptionError,
} from '../src/collector/store.js';
import type { ReceiptFactory } from '../src/collector/store.js';
import { makeBatch, makeCheckpointArtifact, makeEntries } from './collector-helpers.js';

const roots: string[] = [];
function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-collector-store-'));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('directory append-only collector store', () => {
  const chainId = 'chain_store';
  const server = generateSignKey(65);

  it('writes entries once with private permissions, dedups exact retries, rejects overlaps', async () => {
    const dir = tempRoot();
    const store = new DirCollectorStore(dir);
    const entries = makeEntries(4);
    const batch1 = makeBatch(server.privateSeed, chainId, entries.slice(0, 2));
    const batch2 = makeBatch(server.privateSeed, chainId, entries.slice(2));
    const collector = generateSignKey(65);
    const fingerprint = auditKeyFingerprint(collector.publicKey);
    const receipts: string[] = [];
    const makeReceipt: ReceiptFactory = (storage, storedAt, totalRowCount) => {
      const receipt = signCollectorReceipt(collector.privateSeed, {
        collectorId: `collector_${fingerprint}`,
        collectorKeyFingerprint: fingerprint,
        chainId,
        kind: 'entries',
        firstSeq: 1,
        lastSeq: 2,
        rowCount: totalRowCount,
        headHash: 'a'.repeat(64),
        checkpointId: null,
        storage,
        storedAt,
      });
      receipts.push(receipt.receiptId);
      return receipt;
    };
    const first = await store.appendEntries(chainId, batch1, makeReceipt);
    expect(first.duplicate).toBe(false);
    expect(verifyCollectorReceipt(collector.publicKey, first.receipt)).toBe(true);
    expect(first.receipt.rowCount).toBe(2);

    const chainDir = join(dir, chainId);
    expect(statSync(chainDir).mode & 0o777).toBe(0o700);
    const entriesDir = join(chainDir, 'entries');
    const files = readdirSync(entriesDir);
    expect(files).toHaveLength(1);
    const entryFile = join(entriesDir, files[0]!);
    expect(statSync(entryFile).mode & 0o777).toBe(0o600);
    expect(readFileSync(entryFile, 'utf8').trim().split('\n')).toHaveLength(2);

    const duplicate = await store.appendEntries(chainId, batch1, makeReceipt);
    expect(duplicate.duplicate).toBe(true);
    expect(duplicate.receipt.receiptId).toBe(first.receipt.receiptId);
    expect(receipts).toHaveLength(1);

    const alternateEntries = makeEntries(2, { tag: 'alternate' });
    const overlap = makeBatch(server.privateSeed, chainId, alternateEntries);
    await expect(store.appendEntries(chainId, overlap, makeReceipt)).rejects.toBeInstanceOf(StoreConflictError);

    const second = await store.appendEntries(chainId, batch2, makeReceipt);
    expect(second.duplicate).toBe(false);
    expect(second.receipt.rowCount).toBe(4);
    const head = await store.getEntriesHead(chainId);
    expect(head).toMatchObject({ rowCount: 4, firstSeq: 1, lastSeq: 4, headHash: entries[3]!.entryHash });

    const page = await store.listEntries(chainId, 1, 2);
    expect(page.entries.map((e) => e.seq)).toEqual([2, 3]);
    expect(page.hasMore).toBe(true);
    const rest = await store.listEntries(chainId, 3, 10);
    expect(rest.entries.map((e) => e.seq)).toEqual([4]);
    expect(rest.hasMore).toBe(false);
    expect((await store.listAllEntries(chainId, 10)).map((e) => e.seq)).toEqual([1, 2, 3, 4]);
    await expect(store.listAllEntries(chainId, 2)).rejects.toThrow(/export limit/);
  });

  it('stores checkpoints append-only, idempotently, and rejects sequence gaps or rollback', async () => {
    const dir = tempRoot();
    const store = new DirCollectorStore(dir);
    const entries = makeEntries(3);
    const collector = generateSignKey(65);
    const fingerprint = auditKeyFingerprint(collector.publicKey);
    const makeReceipt: ReceiptFactory = (storage, storedAt, totalRowCount) => signCollectorReceipt(
      collector.privateSeed,
      {
        collectorId: `collector_${fingerprint}`,
        collectorKeyFingerprint: fingerprint,
        chainId,
        kind: 'checkpoint',
        firstSeq: null,
        lastSeq: null,
        rowCount: totalRowCount,
        headHash: entries[2]!.entryHash,
        checkpointId: storage.uri.includes('checkpoints/') ? storage.uri.split('/').pop()!.replace(/^\d+-/, '').replace(/\.json$/, '') : null,
        storage,
        storedAt,
      },
    );
    const entriesReceipt: ReceiptFactory = (storage, storedAt, totalRowCount) => signCollectorReceipt(
      collector.privateSeed,
      {
        collectorId: `collector_${fingerprint}`,
        collectorKeyFingerprint: fingerprint,
        chainId,
        kind: 'entries',
        firstSeq: 1,
        lastSeq: 3,
        rowCount: totalRowCount,
        headHash: entries[2]!.entryHash,
        checkpointId: null,
        storage,
        storedAt,
      },
    );
    await store.appendEntries(chainId, makeBatch(server.privateSeed, chainId, entries), entriesReceipt);
    const cp1 = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[0]!, rowCount: 1, previous: null,
    });
    const cp2 = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 2, headEntry: entries[2]!, rowCount: 3,
      previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
    });
    const cpGap = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 4, headEntry: entries[2]!, rowCount: 3,
      previous: { checkpointId: cp2.checkpointId, headHash: cp2.headHash, rowCount: cp2.rowCount },
    });
    expect((await store.appendCheckpoint(chainId, cp1, makeReceipt)).duplicate).toBe(false);
    expect((await store.appendCheckpoint(chainId, cp1, makeReceipt)).duplicate).toBe(true);
    expect((await store.appendCheckpoint(chainId, cp2, makeReceipt)).duplicate).toBe(false);
    await expect(store.appendCheckpoint(chainId, cpGap, makeReceipt)).rejects.toBeInstanceOf(StoreConflictError);
    expect((await store.getLatestCheckpoint(chainId))?.checkpoint.checkpointId).toBe(cp2.checkpointId);
    expect((await store.getCheckpoint(chainId, cp1.checkpointId))?.checkpoint.checkpointId).toBe(cp1.checkpointId);
    expect(await store.checkpointMatchesEntries(chainId, 1, 1, entries[0]!.entryHash)).toEqual({ ok: true });
    expect(await store.checkpointMatchesEntries(chainId, 3, 3, entries[2]!.entryHash)).toEqual({ ok: true });
    expect((await store.checkpointMatchesEntries(chainId, 3, 2, entries[2]!.entryHash)).ok).toBe(false);
    expect((await store.checkpointMatchesEntries(chainId, 4, 3, entries[2]!.entryHash)).ok).toBe(false);
  });

  it('refuses symlinked roots and symlinked stored files', async () => {
    const real = tempRoot();
    const linkParent = tempRoot();
    const link = join(linkParent, 'root-link');
    symlinkSync(real, link);
    expect(() => new DirCollectorStore(link)).toThrow(StoreCorruptionError);

    const dir = tempRoot();
    const store = new DirCollectorStore(dir);
    const entries = makeEntries(2);
    const batch = makeBatch(server.privateSeed, chainId, entries);
    const collector = generateSignKey(65);
    const fingerprint = auditKeyFingerprint(collector.publicKey);
    const makeReceipt: ReceiptFactory = (storage, storedAt, totalRowCount) => signCollectorReceipt(
      collector.privateSeed,
      {
        collectorId: `collector_${fingerprint}`, collectorKeyFingerprint: fingerprint, chainId,
        kind: 'entries', firstSeq: 1, lastSeq: 2, rowCount: totalRowCount,
        headHash: entries[1]!.entryHash, checkpointId: null, storage, storedAt,
      },
    );
    const chainDir = join(dir, chainId);
    const entriesDir = join(chainDir, 'entries');
    const target = join(tempRoot(), 'outside.ndjson');
    const expected = join(entriesDir, `000000000001-000000000002-${entries[1]!.entryHash}.ndjson`);
    // Create symlink directories via the normal append first, then swap file for a symlink.
    await store.appendEntries(chainId, batch, makeReceipt);
    rmSync(expected);
    symlinkSync(target, expected);
    await expect(store.appendEntries(chainId, batch, makeReceipt)).rejects.toBeInstanceOf(StoreCorruptionError);
  });
});
