import { describe, expect, it } from 'vitest';
import { GENESIS, auditKeyFingerprint } from '../src/audit/core.js';
import { signCollectorReceipt } from '../src/audit/protocol.js';
import { verifyExportBundle } from '../src/audit/verify.js';
import { generateSignKey } from '../src/crypto/sign.js';
import { makeCheckpointArtifact, makeEntries } from './collector-helpers.js';

describe('independent collector export cross-check', () => {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const fp = auditKeyFingerprint(collector.publicKey);
  const chainId = 'chain_crosscheck';
  const entries = makeEntries(4);
  const cp1 = makeCheckpointArtifact(server.privateSeed, {
    chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
  });
  const cp2 = makeCheckpointArtifact(server.privateSeed, {
    chainId, checkpointSeq: 2, headEntry: entries[3]!, rowCount: 4,
    previous: { checkpointId: cp1.checkpointId, headHash: cp1.headHash, rowCount: cp1.rowCount },
  });
  const receipts = [
    signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`, collectorKeyFingerprint: fp, chainId, kind: 'entries',
      firstSeq: 1, lastSeq: 2, rowCount: 2, headHash: entries[1]!.entryHash, checkpointId: null,
      storage: { backend: 'dir', uri: '/collector/entries/1-2.ndjson' },
      storedAt: '2026-12-30T12:00:00.000Z',
    }),
    signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`, collectorKeyFingerprint: fp, chainId, kind: 'entries',
      firstSeq: 3, lastSeq: 4, rowCount: 4, headHash: entries[3]!.entryHash, checkpointId: null,
      storage: { backend: 'dir', uri: '/collector/entries/3-4.ndjson' },
      storedAt: '2026-12-30T12:00:01.000Z',
    }),
    signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`, collectorKeyFingerprint: fp, chainId, kind: 'checkpoint',
      firstSeq: null, lastSeq: null, rowCount: 2, headHash: cp1.headHash, checkpointId: cp1.checkpointId,
      storage: { backend: 'dir', uri: '/collector/checkpoints/1.json' },
      storedAt: '2026-12-30T12:00:02.000Z',
    }),
    signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`, collectorKeyFingerprint: fp, chainId, kind: 'checkpoint',
      firstSeq: null, lastSeq: null, rowCount: 4, headHash: cp2.headHash, checkpointId: cp2.checkpointId,
      storage: { backend: 'dir', uri: '/collector/checkpoints/2.json' },
      storedAt: '2026-12-30T12:00:03.000Z',
    }),
  ];
  const collectorExport = {
    format: 'aperture-audit-chain-v1',
    genesis: GENESIS,
    chainId,
    collector: { id: `collector_${fp}`, keyFingerprint: fp, storage: 'dir' },
    entries,
    checkpoint: cp2,
    checkpoints: [cp1, cp2],
    receipts,
    exportedAt: '2026-12-30T12:00:04.000Z',
  };
  const serverExport = {
    format: 'aperture-audit-chain-v1',
    genesis: GENESIS,
    chainId,
    entries,
    checkpoint: cp2,
    checkpoints: [cp1, cp2],
  };

  it('verifies collector chain/checkpoints/receipts and matching server head', () => {
    const result = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      expectedChainId: chainId,
      collectorExport,
    });
    expect(result.ok, JSON.stringify(result)).toBe(true);
    expect(result.crossChecked).toBe(true);
    expect(result.collectorVerified).toBe(true);
    expect(result.collectorChecked).toBe(4);
    expect(result.collectorRowCount).toBe(4);
    expect(result.collectorHeadHash).toBe(entries[3]!.entryHash);
    expect(result.errors).toEqual([]);
    expect(result.collectorHeadSeq).toBe(4);
  });

  it('rejects a self-consistent older/truncated server prefix as ROLLBACK_OR_TRUNCATION', () => {
    const olderServer = {
      ...serverExport,
      entries: entries.slice(0, 2),
      checkpoint: cp1,
      checkpoints: [cp1],
    };
    // The local server export verifies on its own; only the independent
    // collector head exposes the rollback.
    expect(verifyExportBundle(olderServer, { publicKey: server.publicKey }).ok).toBe(true);
    const result = verifyExportBundle(olderServer, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport,
    });
    expect(result.ok).toBe(false);
    expect(result.errors.join(' ')).toContain('ROLLBACK_OR_TRUNCATION');
    expect(result.collectorVerified).toBe(true);
  });

  it('rejects a forked server chain even when its own export is valid', () => {
    const forkEntries = makeEntries(4, { tag: 'fork' });
    const forkCp = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: forkEntries[3]!, rowCount: 4, previous: null,
    });
    const forkServer = {
      ...serverExport,
      entries: forkEntries,
      checkpoint: forkCp,
      checkpoints: [forkCp],
    };
    expect(verifyExportBundle(forkServer, { publicKey: server.publicKey }).ok).toBe(true);
    const result = verifyExportBundle(forkServer, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport,
    });
    expect(result.ok).toBe(false);
    expect(result.errors.join(' ')).toContain('FORK');
  });

  it('rejects tampered collector receipt/checkpoint signatures and malformed collector exports', () => {
    const badReceipt = {
      ...collectorExport,
      receipts: [{ ...receipts[0]!, signature: Buffer.alloc(64).toString('base64') }, ...receipts.slice(1)],
    };
    const badReceiptResult = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport: badReceipt,
    });
    expect(badReceiptResult.ok).toBe(false);
    expect(badReceiptResult.collectorVerified).toBe(false);
    expect(badReceiptResult.errors.join(' ')).toContain('collector export receipt 0: signature');

    const badCheckpoint = {
      ...collectorExport,
      checkpoints: [cp1, { ...cp2, signature: Buffer.alloc(64).toString('base64') }],
    };
    const badCheckpointResult = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport: badCheckpoint,
    });
    expect(badCheckpointResult.ok).toBe(false);
    expect(badCheckpointResult.collectorVerified).toBe(false);
    expect(badCheckpointResult.errors.join(' ')).toContain('collector export checkpoint history invalid');

    const badChain = {
      ...collectorExport,
      entries: entries.map((e, i) => (i === 2 ? { ...e, action: 'tampered.action' } : e)),
    };
    const badChainResult = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport: badChain,
    });
    expect(badChainResult.ok).toBe(false);
    expect(badChainResult.collectorVerified).toBe(false);
    expect(badChainResult.errors.join(' ')).toContain('collector export audit chain invalid');
  });

  it('allows a server ahead of the last collected head with a prefix match', () => {
    const olderCollector = {
      ...collectorExport,
      entries: entries.slice(0, 2),
      checkpoint: cp1,
      checkpoints: [cp1],
      receipts: [receipts[0]!, receipts[2]!],
    };
    const result = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport: olderCollector,
    });
    expect(result.ok, JSON.stringify(result)).toBe(true);
    expect(result.warnings.join(' ')).toContain('collector export is behind server export');
  });

  it('rejects collector chainId mismatch', () => {
    const mismatch = { ...collectorExport, chainId: 'other_chain' };
    const result = verifyExportBundle(serverExport, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      collectorExport: mismatch,
    });
    expect(result.ok).toBe(false);
    expect(result.errors.join(' ')).toMatch(/collector export.*chainId/);
  });
});
