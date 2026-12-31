import { describe, expect, it } from 'vitest';
import { generateSignKey } from '../src/crypto/sign.js';
import { auditKeyFingerprint, canonical } from '../src/audit/core.js';
import {
  collectorReceiptMessage,
  parseCollectorReceipt,
  signCollectorReceipt,
  verifyAuditBatch,
  verifyAuditEntryLink,
  verifyCheckpointArtifact,
  verifyCollectorReceipt,
} from '../src/audit/protocol.js';
import { makeBatch, makeCheckpointArtifact, makeEntries } from './collector-helpers.js';

describe('collector wire protocol', () => {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const chainId = 'chain_protocol';
  const entries = makeEntries(3);

  it('signs and verifies server audit batches; tampering fails closed', () => {
    const batch = makeBatch(server.privateSeed, chainId, entries.slice(0, 2));
    expect(verifyAuditBatch(server.publicKey, batch)).toBe(true);
    expect(verifyAuditBatch(generateSignKey(65).publicKey, batch)).toBe(false);
    const tampered = { ...batch, entries: [batch.entries[0]!, { ...batch.entries[1]!, action: 'tampered' }] };
    expect(verifyAuditBatch(server.publicKey, tampered)).toBe(false);
    expect(verifyAuditEntryLink(entries[1]!, entries[0]!.entryHash)).toBe(true);
    const edited = { ...entries[1]!, action: 'edited' };
    expect(verifyAuditEntryLink(edited, entries[0]!.entryHash)).toBe(false);
  });

  it('rejects structurally inconsistent batches even with a valid signature shape', () => {
    const batch = makeBatch(server.privateSeed, chainId, entries.slice(0, 2));
    expect(verifyAuditBatch(server.publicKey, { ...batch, rowCount: 1 })).toBe(false);
    expect(verifyAuditBatch(server.publicKey, { ...batch, lastEntryHash: '0'.repeat(64) })).toBe(false);
    expect(verifyAuditBatch(server.publicKey, { ...batch, format: 'other' })).toBe(false);
    expect(verifyAuditBatch(server.publicKey, { ...batch, entries: [] })).toBe(false);
  });

  it('parses and verifies v2 checkpoint artifacts', () => {
    const cp = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
    });
    expect(verifyCheckpointArtifact(server.publicKey, cp)).toBe(true);
    expect(verifyCheckpointArtifact(generateSignKey(65).publicKey, cp)).toBe(false);
    expect(verifyCheckpointArtifact(server.publicKey, { ...cp, headHash: '0'.repeat(64) })).toBe(false);
    expect(verifyCheckpointArtifact(server.publicKey, { ...cp, format: 'wrong' })).toBe(false);
  });

  it('signs and verifies deterministic receipts; field tampering fails', () => {
    const receipt = signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${auditKeyFingerprint(collector.publicKey)}`,
      collectorKeyFingerprint: auditKeyFingerprint(collector.publicKey),
      chainId,
      kind: 'entries',
      firstSeq: 1,
      lastSeq: 2,
      rowCount: 2,
      headHash: entries[1]!.entryHash,
      checkpointId: null,
      storage: { backend: 'dir', uri: '/tmp/test/entries/1-2.ndjson' },
      storedAt: '2026-12-30T12:00:00.000Z',
    });
    expect(verifyCollectorReceipt(collector.publicKey, receipt)).toBe(true);
    expect(verifyCollectorReceipt(server.publicKey, receipt)).toBe(false);
    expect(verifyCollectorReceipt(collector.publicKey, { ...receipt, rowCount: 3 })).toBe(false);
    expect(parseCollectorReceipt(receipt)).toEqual(receipt);
    // Recomputed canonical message changes with tampered field.
    expect(collectorReceiptMessage({ ...receipt, headHash: '0'.repeat(64) })).not.toBe(
      collectorReceiptMessage(receipt),
    );
    expect(canonical({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });
});
