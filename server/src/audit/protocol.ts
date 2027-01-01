/**
 * Versioned wire protocol shared by the Aperture server audit-anchor worker
 * and the standalone append-only collector. Pure serialization, parsing,
 * signing and verification only — no database or transport imports.
 */
import { sign, signPublicKey, verify } from '../crypto/sign.js';
import {
  canonical, entryHash, sha256Hex, auditKeyFingerprint, verifyCheckpointV2,
  selectPublicKeyByFingerprint, verifyCheckpointWithKeys,
} from './core.js';
import type { AuditCheckpointV2, CheckpointLike } from './core.js';

export const AUDIT_BATCH_FORMAT = 'aperture-audit-batch-v1' as const;
export const AUDIT_CHECKPOINT_FORMAT = 'aperture-audit-checkpoint-v2' as const;
export const COLLECTOR_RECEIPT_FORMAT = 'aperture-collector-receipt-v1' as const;
export const ANCHOR_RECEIPT_FORMAT = 'aperture-audit-anchor-receipt-v1' as const;

export type StorageBackend = 'dir' | 's3';

export interface StorageRef {
  backend: StorageBackend;
  uri: string;
  versionId?: string;
  etag?: string;
}

export interface AuditExportEntry {
  seq: number;
  id: string;
  ts: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
  prevHash: string;
  entryHash: string;
}

export interface AuditBatchFields {
  format: typeof AUDIT_BATCH_FORMAT;
  chainId: string;
  firstSeq: number;
  lastSeq: number;
  firstPrevHash: string;
  lastEntryHash: string;
  rowCount: number;
  entries: AuditExportEntry[];
  serverKeyFingerprint: string;
}

export interface AuditBatchEnvelope extends AuditBatchFields {
  signature: string;
}

export interface CheckpointArtifact extends AuditCheckpointV2 {
  format: typeof AUDIT_CHECKPOINT_FORMAT;
}

export interface AnchorReceiptRecord {
  format: typeof ANCHOR_RECEIPT_FORMAT;
  sinkId: string;
  chainId: string;
  checkpointId: string;
  checkpointSeq: number;
  headHash: string;
  rowCount: number;
  storedAt: string;
  storage: StorageRef;
  artifactSha256: string;
}

export interface CollectorReceiptFields {
  format: typeof COLLECTOR_RECEIPT_FORMAT;
  receiptId: string;
  collectorId: string;
  chainId: string;
  kind: 'entries' | 'checkpoint';
  firstSeq: number | null;
  lastSeq: number | null;
  rowCount: number;
  headHash: string;
  checkpointId: string | null;
  storage: StorageRef;
  storedAt: string;
  collectorKeyFingerprint: string;
}

export interface CollectorReceipt extends CollectorReceiptFields {
  signature: string;
}

export interface ReceiptInput extends Omit<CollectorReceiptFields, 'receiptId' | 'format' | 'collectorId' | 'collectorKeyFingerprint'> {
  collectorId?: string;
  collectorKeyFingerprint?: string;
}

const SAFE_CHAIN_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const FINGERPRINT16 = /^[0-9a-f]{16}$/;

export function safeChainId(value: unknown): value is string {
  return typeof value === 'string' && SAFE_CHAIN_ID.test(value) && !value.includes('..');
}

export function isHex64(value: unknown): value is string {
  return typeof value === 'string' && HEX64.test(value);
}

export function isFingerprint(value: unknown): value is string {
  return typeof value === 'string' && FINGERPRINT16.test(value);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonNegInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function posInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0;
}

/** Parse and shape-check one chained audit entry. */
export function parseAuditEntry(raw: unknown): AuditExportEntry | null {
  if (!isRecord(raw)) return null;
  const { seq, id, ts, actor, action, target, detail, prevHash, entryHash: eh } = raw;
  if (!posInt(seq) || typeof id !== 'string' || id === '' ||
      typeof ts !== 'string' || typeof actor !== 'string' || typeof action !== 'string' ||
      typeof target !== 'string' || !isHex64(prevHash) || !isHex64(eh)) return null;
  if (detail !== null && detail !== undefined && !isRecord(detail)) return null;
  return {
    seq,
    id,
    ts,
    actor,
    action,
    target,
    detail: (detail ?? null) as Record<string, unknown> | null,
    prevHash,
    entryHash: eh,
  };
}

/** Canonical signed message for a server audit batch (excludes signature). */
export function auditBatchMessage(batch: AuditBatchFields): string {
  return AUDIT_BATCH_FORMAT + '|' + canonical({
    format: AUDIT_BATCH_FORMAT,
    chainId: batch.chainId,
    firstSeq: batch.firstSeq,
    lastSeq: batch.lastSeq,
    firstPrevHash: batch.firstPrevHash,
    lastEntryHash: batch.lastEntryHash,
    rowCount: batch.rowCount,
    entries: batch.entries,
    serverKeyFingerprint: batch.serverKeyFingerprint,
  });
}

/** Parse a batch envelope shape (signature and chain checks are separate). */
export function parseAuditBatch(raw: unknown): AuditBatchEnvelope | null {
  if (!isRecord(raw)) return null;
  const { format, chainId, firstSeq, lastSeq, firstPrevHash, lastEntryHash, rowCount,
    entries: rawEntries, serverKeyFingerprint, signature } = raw;
  if (format !== AUDIT_BATCH_FORMAT || !safeChainId(chainId) ||
      !posInt(firstSeq) || !posInt(lastSeq) || !posInt(rowCount) ||
      !isHex64(firstPrevHash) || !isHex64(lastEntryHash) ||
      !isFingerprint(serverKeyFingerprint) || typeof signature !== 'string' || !Array.isArray(rawEntries)) {
    return null;
  }
  if (rawEntries.length === 0 || rawEntries.length !== rowCount) return null;
  const entries: AuditExportEntry[] = [];
  for (const item of rawEntries) {
    const parsed = parseAuditEntry(item);
    if (!parsed) return null;
    entries.push(parsed);
  }
  const first = entries[0]!;
  const last = entries[entries.length - 1]!;
  if (entries.length !== rowCount || first.seq !== firstSeq || last.seq !== lastSeq ||
      first.prevHash !== firstPrevHash || last.entryHash !== lastEntryHash) {
    return null;
  }
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (i > 0 && (e.seq <= entries[i - 1]!.seq || e.prevHash !== entries[i - 1]!.entryHash)) return null;
  }
  return {
    format: AUDIT_BATCH_FORMAT,
    chainId,
    firstSeq,
    lastSeq,
    firstPrevHash,
    lastEntryHash,
    rowCount,
    entries,
    serverKeyFingerprint,
    signature,
  };
}

export function verifyAuditBatch(publicKey: Uint8Array, raw: unknown): raw is AuditBatchEnvelope {
  const batch = parseAuditBatch(raw);
  if (!batch) return false;
  if (batch.serverKeyFingerprint !== auditKeyFingerprint(publicKey)) return false;
  try {
    return verify(65, publicKey, new TextEncoder().encode(auditBatchMessage(batch)),
      Uint8Array.from(Buffer.from(batch.signature, 'base64')));
  } catch {
    return false;
  }
}

export function verifyAuditBatchWithKeys(publicKeys: readonly Uint8Array[], raw: unknown): raw is AuditBatchEnvelope {
  const batch = parseAuditBatch(raw);
  if (!batch) return false;
  const key = selectPublicKeyByFingerprint(publicKeys, batch.serverKeyFingerprint);
  if (!key) return false;
  return verifyAuditBatch(key, batch);
}

export function signAuditBatch(seed: Uint8Array, fields: Omit<AuditBatchFields, 'format'>): AuditBatchEnvelope {
  const full: AuditBatchFields = { format: AUDIT_BATCH_FORMAT, ...fields };
  const signature = Buffer.from(sign(65, seed, new TextEncoder().encode(auditBatchMessage(full)))).toString('base64');
  return { ...full, signature };
}

/** Verify one entry's content hash and previous-hash link. */
export function verifyAuditEntryLink(entry: AuditExportEntry, expectedPrevHash: string): boolean {
  if (entry.prevHash !== expectedPrevHash) return false;
  return entryHash(entry.prevHash, {
    id: entry.id, ts: entry.ts, actor: entry.actor, action: entry.action,
    target: entry.target, detail: entry.detail,
  }) === entry.entryHash;
}

/** Parse a v2 checkpoint artifact envelope (signature checked separately). */
export function parseCheckpointArtifact(raw: unknown): CheckpointArtifact | null {
  if (!isRecord(raw)) return null;
  const { format, version, chainId, checkpointSeq, checkpointId, headHash, headSeq,
    rowCount, previousCheckpointId, previousHeadHash, previousRowCount,
    createdAt, keyFingerprint, algorithm, signature } = raw;
  if (format !== AUDIT_CHECKPOINT_FORMAT || version !== 2 || !safeChainId(chainId) ||
      !posInt(checkpointSeq) || typeof checkpointId !== 'string' || checkpointId === '' ||
      !isHex64(headHash) || !posInt(headSeq) || !posInt(rowCount) ||
      typeof createdAt !== 'string' || createdAt === '' ||
      !isFingerprint(keyFingerprint) || algorithm !== 'ML-DSA-65' ||
      typeof signature !== 'string' || signature === '') return null;
  const prevOk = (v: unknown) => v === null || v === undefined || typeof v === 'string';
  if (!prevOk(previousCheckpointId) || !prevOk(previousHeadHash)) return null;
  if (previousHeadHash !== null && previousHeadHash !== undefined && !isHex64(previousHeadHash)) return null;
  if (previousRowCount !== null && previousRowCount !== undefined && !nonNegInt(previousRowCount)) return null;
  if (previousCheckpointId !== null && previousCheckpointId !== undefined && previousCheckpointId === '') return null;
  return {
    format: AUDIT_CHECKPOINT_FORMAT,
    version: 2,
    chainId,
    checkpointSeq,
    checkpointId,
    headHash,
    headSeq,
    rowCount,
    previousCheckpointId: (previousCheckpointId ?? null) as string | null,
    previousHeadHash: (previousHeadHash ?? null) as string | null,
    previousRowCount: (previousRowCount ?? null) as number | null,
    createdAt,
    keyFingerprint,
    algorithm: 'ML-DSA-65',
    signature,
  };
}

/** Verify a checkpoint artifact's envelope, signature, id, and fingerprint. */
export function verifyCheckpointArtifact(publicKey: Uint8Array, raw: unknown): boolean {
  const ckpt = parseCheckpointArtifact(raw);
  if (!ckpt) return false;
  const asLike: CheckpointLike = ckpt;
  return verifyCheckpointV2(publicKey, asLike);
}

export function verifyCheckpointArtifactWithKeys(publicKeys: readonly Uint8Array[], raw: unknown): boolean {
  const ckpt = parseCheckpointArtifact(raw);
  if (!ckpt) return false;
  return verifyCheckpointWithKeys(publicKeys, ckpt);
}

export function normalizeCheckpointArtifact(artifact: CheckpointArtifact): CheckpointArtifact {
  return {
    format: AUDIT_CHECKPOINT_FORMAT,
    version: 2,
    chainId: artifact.chainId,
    checkpointSeq: artifact.checkpointSeq,
    checkpointId: artifact.checkpointId,
    headHash: artifact.headHash,
    headSeq: artifact.headSeq,
    rowCount: artifact.rowCount,
    previousCheckpointId: artifact.previousCheckpointId ?? null,
    previousHeadHash: artifact.previousHeadHash ?? null,
    previousRowCount: artifact.previousRowCount ?? null,
    createdAt: artifact.createdAt,
    keyFingerprint: artifact.keyFingerprint,
    algorithm: 'ML-DSA-65',
    signature: artifact.signature,
  };
}

/** Canonical signed message for a collector receipt (excludes signature). */
export function collectorReceiptMessage(receipt: CollectorReceiptFields): string {
  return COLLECTOR_RECEIPT_FORMAT + '|' + canonical({
    format: COLLECTOR_RECEIPT_FORMAT,
    receiptId: receipt.receiptId,
    collectorId: receipt.collectorId,
    chainId: receipt.chainId,
    kind: receipt.kind,
    firstSeq: receipt.firstSeq,
    lastSeq: receipt.lastSeq,
    rowCount: receipt.rowCount,
    headHash: receipt.headHash,
    checkpointId: receipt.checkpointId,
    storage: receipt.storage,
    storedAt: receipt.storedAt,
    collectorKeyFingerprint: receipt.collectorKeyFingerprint,
  });
}

export function collectorReceiptIdFor(receipt: Omit<CollectorReceiptFields, 'receiptId' | 'format'>): string {
  return 'rcpt_' + sha256Hex(canonical({
    collectorId: receipt.collectorId,
    chainId: receipt.chainId,
    kind: receipt.kind,
    firstSeq: receipt.firstSeq,
    lastSeq: receipt.lastSeq,
    rowCount: receipt.rowCount,
    headHash: receipt.headHash,
    checkpointId: receipt.checkpointId,
    storage: receipt.storage,
    storedAt: receipt.storedAt,
    collectorKeyFingerprint: receipt.collectorKeyFingerprint,
  })).slice(0, 32);
}

export function parseCollectorReceipt(raw: unknown): CollectorReceipt | null {
  if (!isRecord(raw)) return null;
  const { format, receiptId, collectorId, chainId, kind, firstSeq, lastSeq, rowCount,
    headHash, checkpointId, storage, storedAt, collectorKeyFingerprint, signature } = raw;
  if (format !== COLLECTOR_RECEIPT_FORMAT || typeof receiptId !== 'string' || receiptId === '' ||
      typeof collectorId !== 'string' || collectorId === '' || !safeChainId(chainId) ||
      (kind !== 'entries' && kind !== 'checkpoint') || !posInt(rowCount) ||
      !isHex64(headHash) || typeof storedAt !== 'string' || storedAt === '' ||
      !isFingerprint(collectorKeyFingerprint) || typeof signature !== 'string' || signature === '' ||
      !isRecord(storage)) return null;
  if (firstSeq !== null && firstSeq !== undefined && !posInt(firstSeq)) return null;
  if (lastSeq !== null && lastSeq !== undefined && !posInt(lastSeq)) return null;
  if (checkpointId !== null && checkpointId !== undefined && (typeof checkpointId !== 'string' || checkpointId === '')) return null;
  const backend = storage['backend'];
  const uri = storage['uri'];
  if ((backend !== 'dir' && backend !== 's3') || typeof uri !== 'string' || uri === '') return null;
  const versionId = storage['versionId'];
  const etag = storage['etag'];
  if (versionId !== undefined && typeof versionId !== 'string') return null;
  if (etag !== undefined && typeof etag !== 'string') return null;
  const storageRef: StorageRef = { backend, uri };
  if (versionId !== undefined) storageRef.versionId = versionId;
  if (etag !== undefined) storageRef.etag = etag;
  const parsed: CollectorReceipt = {
    format: COLLECTOR_RECEIPT_FORMAT,
    receiptId,
    collectorId,
    chainId,
    kind,
    firstSeq: (firstSeq ?? null) as number | null,
    lastSeq: (lastSeq ?? null) as number | null,
    rowCount,
    headHash,
    checkpointId: (checkpointId ?? null) as string | null,
    storage: storageRef,
    storedAt,
    collectorKeyFingerprint,
    signature,
  };
  if (kind === 'entries' && (parsed.firstSeq === null || parsed.lastSeq === null ||
      parsed.checkpointId !== null || parsed.firstSeq > parsed.lastSeq)) return null;
  if (kind === 'checkpoint' && (parsed.checkpointId === null ||
      parsed.firstSeq !== null || parsed.lastSeq !== null)) return null;
  const { signature: _sig, format: _fmt, receiptId: _rid, ...rest } = parsed;
  void _sig; void _fmt; void _rid;
  if (parsed.receiptId !== collectorReceiptIdFor(rest)) return null;
  return parsed;
}

export function verifyCollectorReceipt(publicKey: Uint8Array, raw: unknown): boolean {
  const receipt = parseCollectorReceipt(raw);
  if (!receipt) return false;
  if (receipt.collectorKeyFingerprint !== auditKeyFingerprint(publicKey)) return false;
  try {
    return verify(65, publicKey, new TextEncoder().encode(collectorReceiptMessage(receipt)),
      Uint8Array.from(Buffer.from(receipt.signature, 'base64')));
  } catch {
    return false;
  }
}

export function verifyCollectorReceiptWithKeys(publicKeys: readonly Uint8Array[], raw: unknown): boolean {
  const receipt = parseCollectorReceipt(raw);
  if (!receipt) return false;
  const key = selectPublicKeyByFingerprint(publicKeys, receipt.collectorKeyFingerprint);
  if (!key) return false;
  return verifyCollectorReceipt(key, receipt);
}

export function signCollectorReceipt(
  seed: Uint8Array,
  input: ReceiptInput,
): CollectorReceipt {
  const publicKey = signPublicKeyForSeed(seed);
  const collectorKeyFingerprint = input.collectorKeyFingerprint ?? auditKeyFingerprint(publicKey);
  const collectorId = input.collectorId ?? `collector_${collectorKeyFingerprint}`;
  const storage: StorageRef = { backend: input.storage.backend, uri: input.storage.uri };
  if (input.storage.versionId !== undefined) storage.versionId = input.storage.versionId;
  if (input.storage.etag !== undefined) storage.etag = input.storage.etag;
  const withoutId: Omit<CollectorReceiptFields, 'receiptId' | 'format'> = {
    collectorId,
    chainId: input.chainId,
    kind: input.kind,
    firstSeq: input.firstSeq,
    lastSeq: input.lastSeq,
    rowCount: input.rowCount,
    headHash: input.headHash,
    checkpointId: input.checkpointId,
    storage,
    storedAt: input.storedAt,
    collectorKeyFingerprint,
  };
  const receiptId = collectorReceiptIdFor(withoutId);
  const fields: CollectorReceiptFields = { format: COLLECTOR_RECEIPT_FORMAT, receiptId, ...withoutId };
  const signature = Buffer.from(sign(65, seed, new TextEncoder().encode(collectorReceiptMessage(fields)))).toString('base64');
  return { ...fields, signature };
}

function signPublicKeyForSeed(seed: Uint8Array): Uint8Array {
  return signPublicKey(65, seed);
}
