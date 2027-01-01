/**
 * Pure audit-chain primitives: hashing, canonical JSON, entry-chain and
 * ML-DSA-65 checkpoint verification. No database, network, or filesystem
 * imports so the standalone collector and offline verifiers can reuse it.
 */
import { createHash } from 'node:crypto';
import { verify } from '../crypto/sign.js';

/** Genesis prevHash for the first row in the chain. */
export const GENESIS = '0'.repeat(64);

export interface AuditEntry {
  id: string;
  ts: string; // ISO
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

/** Canonical JSON with recursively sorted object keys. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null';
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  const o = v as Record<string, unknown>;
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
}

/** entryHash = SHA-256(prevHash + canonical(entry fields)). */
export function entryHash(prevHash: string, e: AuditEntry): string {
  return sha256Hex(prevHash + canonical({
    id: e.id, ts: e.ts, actor: e.actor, action: e.action, target: e.target, detail: e.detail ?? null,
  }));
}

/** One ordered row shape accepted by the pure chain verifier. */
export interface AuditChainRow {
  id: string;
  ts: Date | string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
  prevHash: string | null;
  entryHash: string | null;
}

export interface ChainVerifyResult {
  ok: boolean;
  checked: number;
  brokenAt?: string; // first row id where the chain breaks
  reason?: string;
}

/** Verify an already-ordered chain snapshot without mutating shared rows. */
export function verifyEntries(rows: AuditChainRow[]): ChainVerifyResult {
  let prev = GENESIS;
  let started = false;
  let checked = 0;
  for (const r of rows) {
    if (r.entryHash === null || r.prevHash === null) {
      if (started) {
        return { ok: false, checked, brokenAt: r.id, reason: 'unchained row after chain start (insertion or hash stripped)' };
      }
      continue;
    }
    started = true;
    checked++;
    if (r.prevHash !== prev) {
      return { ok: false, checked, brokenAt: r.id, reason: 'prevHash mismatch (deletion or reorder)' };
    }
    const e: AuditEntry = {
      id: r.id, ts: r.ts instanceof Date ? r.ts.toISOString() : r.ts, actor: r.actor, action: r.action,
      target: r.target, detail: r.detail ?? null,
    };
    const h = entryHash(prev, e);
    if (h !== r.entryHash) {
      return { ok: false, checked, brokenAt: r.id, reason: 'entryHash mismatch (row edited)' };
    }
    prev = h;
  }
  return { ok: true, checked };
}

export interface CheckpointV2Fields {
  version: 2;
  chainId: string;
  checkpointSeq: number;
  checkpointId: string;
  headHash: string;
  headSeq: number;
  rowCount: number;
  previousCheckpointId: string | null;
  previousHeadHash: string | null;
  previousRowCount: number | null;
  createdAt: string;
  keyFingerprint: string;
  algorithm: 'ML-DSA-65';
}

export interface AuditCheckpointV2 extends CheckpointV2Fields {
  signature: string;
}

/** First 16 hex chars of SHA-256(ML-DSA-65 public key), matching doctor. */
export function auditKeyFingerprint(publicKey: Uint8Array): string {
  return createHash('sha256').update(publicKey).digest('hex').slice(0, 16);
}

export function checkpointIdFor(chainId: string, seq: number, headHash: string, rowCount: number): string {
  return 'ckpt_' + sha256Hex(`${chainId}|${seq}|${headHash}|${rowCount}`).slice(0, 32);
}

/** Canonical signed message for a v2 checkpoint (excluding signature). */
export function checkpointV2Message(c: CheckpointV2Fields): string {
  return 'aperture-audit-checkpoint-v2|' + canonical({
    version: c.version,
    chainId: c.chainId,
    checkpointSeq: c.checkpointSeq,
    checkpointId: c.checkpointId,
    headHash: c.headHash,
    headSeq: c.headSeq,
    rowCount: c.rowCount,
    previousCheckpointId: c.previousCheckpointId ?? null,
    previousHeadHash: c.previousHeadHash ?? null,
    previousRowCount: c.previousRowCount ?? null,
    createdAt: c.createdAt,
    keyFingerprint: c.keyFingerprint,
    algorithm: c.algorithm,
  });
}

export type CheckpointLike = {
  version?: number | null;
  id?: string;
  checkpointId?: string;
  chainId?: string | null;
  checkpointSeq?: number | null;
  headHash: string;
  headSeq?: number | null;
  rowCount: number;
  previousCheckpointId?: string | null;
  previousHeadHash?: string | null;
  previousRowCount?: number | null;
  createdAt?: string | Date | null;
  keyFingerprint?: string | null;
  algorithm?: string | null;
  signature: string;
};

/** Verify a v2 checkpoint's signature, key fingerprint, id derivation and shape. */
export function verifyCheckpointV2(publicKey: Uint8Array, ckpt: CheckpointLike): boolean {
  try {
    if (Number(ckpt.version) !== 2) return false;
    const id = ckpt.checkpointId ?? ckpt.id;
    if (!id || !ckpt.chainId || typeof ckpt.checkpointSeq !== 'number' ||
        typeof ckpt.headSeq !== 'number' || typeof ckpt.rowCount !== 'number' ||
        !ckpt.keyFingerprint || !ckpt.createdAt || !ckpt.headHash || !ckpt.signature) return false;
    if (ckpt.algorithm !== undefined && ckpt.algorithm !== null && ckpt.algorithm !== 'ML-DSA-65') return false;
    const createdAt = ckpt.createdAt instanceof Date ? ckpt.createdAt.toISOString() : String(ckpt.createdAt);
    const fingerprint = auditKeyFingerprint(publicKey);
    if (ckpt.keyFingerprint !== fingerprint) return false;
    if (id !== checkpointIdFor(ckpt.chainId, ckpt.checkpointSeq, ckpt.headHash, ckpt.rowCount)) return false;
    const fields: CheckpointV2Fields = {
      version: 2, chainId: ckpt.chainId, checkpointSeq: ckpt.checkpointSeq,
      checkpointId: id, headHash: ckpt.headHash, headSeq: ckpt.headSeq,
      rowCount: ckpt.rowCount,
      previousCheckpointId: ckpt.previousCheckpointId ?? null,
      previousHeadHash: ckpt.previousHeadHash ?? null,
      previousRowCount: ckpt.previousRowCount ?? null,
      createdAt, keyFingerprint: ckpt.keyFingerprint, algorithm: 'ML-DSA-65',
    };
    return verify(65, publicKey, new TextEncoder().encode(checkpointV2Message(fields)),
      Uint8Array.from(Buffer.from(ckpt.signature, 'base64')));
  } catch {
    return false;
  }
}

/** Verify a checkpoint (v1 legacy or v2) against the ML-DSA-65 public key. */
export function verifyCheckpoint(publicKey: Uint8Array, ckpt: CheckpointLike): boolean {
  if (Number(ckpt.version) === 2 || ckpt.checkpointSeq != null) {
    return verifyCheckpointV2(publicKey, ckpt);
  }
  const message = `aperture-audit-checkpoint-v1|${ckpt.headHash}|${ckpt.rowCount}`;
  try {
    return verify(65, publicKey, new TextEncoder().encode(message),
      Uint8Array.from(Buffer.from(ckpt.signature, 'base64')));
  } catch {
    return false;
  }
}

/** Select a pinned public key by its 16-hex audit key fingerprint. */
export function selectPublicKeyByFingerprint(
  publicKeys: readonly Uint8Array[],
  fingerprint: string | null | undefined,
): Uint8Array | undefined {
  if (!fingerprint) return undefined;
  for (const key of publicKeys) {
    if (auditKeyFingerprint(key) === fingerprint) return key;
  }
  return undefined;
}

/** Verify a checkpoint against a pinned key set, selecting by keyFingerprint. */
export function verifyCheckpointWithKeys(publicKeys: readonly Uint8Array[], ckpt: CheckpointLike): boolean {
  if (publicKeys.length === 0) return false;
  if (typeof ckpt.keyFingerprint === 'string' && ckpt.keyFingerprint !== '') {
    const key = selectPublicKeyByFingerprint(publicKeys, ckpt.keyFingerprint);
    return Boolean(key && verifyCheckpoint(key, ckpt));
  }
  return publicKeys.some((key) => verifyCheckpoint(key, ckpt));
}

export interface CheckpointLinkResult {
  ok: boolean;
  checked: number;
  brokenAt?: string;
  reason?: string;
}

/** Verify signatures and monotonic v2 checkpoint continuity (including v1 bootstrap link). */
export function verifyCheckpointLinks(publicKey: Uint8Array, checkpoints: CheckpointLike[]): CheckpointLinkResult {
  return verifyCheckpointLinksWithKeys([publicKey], checkpoints);
}

/**
 * Verify checkpoint links against a pinned key set. Each checkpoint selects its
 * signer by keyFingerprint. Key rotation (a new key linked to the previous
 * checkpoint) is accepted; returning to a previously retired key is rejected as
 * a rollback/downgrade.
 */
export function verifyCheckpointLinksWithKeys(
  publicKeys: readonly Uint8Array[],
  checkpoints: CheckpointLike[],
): CheckpointLinkResult {
  let checked = 0;
  const seen = new Set<string>();
  for (const c of checkpoints) {
    const id = c.checkpointId ?? c.id ?? 'unknown';
    if (seen.has(id)) {
      return { ok: false, checked, brokenAt: id, reason: 'duplicate checkpoint id' };
    }
    seen.add(id);
    if (!verifyCheckpointWithKeys(publicKeys, c)) {
      return { ok: false, checked, brokenAt: id, reason: 'checkpoint signature invalid' };
    }
    checked++;
  }
  const legacy = checkpoints.filter((c) => Number(c.version ?? 1) !== 2)
    .sort((a, b) => {
      const at = new Date(a.createdAt ?? 0).getTime();
      const bt = new Date(b.createdAt ?? 0).getTime();
      return at - bt || String(a.id ?? '').localeCompare(String(b.id ?? ''));
    });
  const v2 = checkpoints.filter((c) => Number(c.version) === 2)
    .sort((a, b) => Number(a.checkpointSeq) - Number(b.checkpointSeq));
  if (v2.length === 0) return { ok: true, checked };
  let prev: CheckpointLike | null = null;
  let currentFingerprint: string | null = null;
  const retiredFingerprints = new Set<string>();
  for (let i = 0; i < v2.length; i++) {
    const c = v2[i]!;
    const id = c.checkpointId ?? c.id ?? 'unknown';
    if (!c.chainId || typeof c.checkpointSeq !== 'number' || !c.headHash) {
      return { ok: false, checked, brokenAt: id, reason: 'malformed v2 checkpoint fields' };
    }
    if (typeof c.keyFingerprint === 'string' && c.keyFingerprint !== '') {
      if (currentFingerprint && c.keyFingerprint !== currentFingerprint) {
        if (retiredFingerprints.has(c.keyFingerprint)) {
          return { ok: false, checked, brokenAt: id, reason: 'checkpoint key rollback or downgrade rejected' };
        }
        retiredFingerprints.add(currentFingerprint);
        currentFingerprint = c.keyFingerprint;
      } else if (!currentFingerprint) {
        currentFingerprint = c.keyFingerprint;
      }
    }
    if (i === 0) {
      if (c.checkpointSeq !== 1) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint sequence must start at 1' };
      }
      const expectedPrev = legacy.length > 0 ? legacy[legacy.length - 1]! : null;
      if (expectedPrev) {
        if (c.previousCheckpointId !== expectedPrev.id ||
            c.previousHeadHash !== expectedPrev.headHash ||
            Number(c.previousRowCount) !== Number(expectedPrev.rowCount)) {
          return { ok: false, checked, brokenAt: id, reason: 'v2 checkpoint does not link to latest legacy checkpoint' };
        }
      } else if (c.previousCheckpointId != null || c.previousHeadHash != null || c.previousRowCount != null) {
        return { ok: false, checked, brokenAt: id, reason: 'first v2 checkpoint has unexpected previous link' };
      }
    } else {
      const p = prev!;
      const pid = p.checkpointId ?? p.id ?? 'unknown';
      if (c.chainId !== p.chainId) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint chainId mismatch' };
      }
      if (c.checkpointSeq !== Number(p.checkpointSeq) + 1) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint sequence gap or reorder' };
      }
      if (c.previousCheckpointId !== pid ||
          c.previousHeadHash !== p.headHash ||
          Number(c.previousRowCount) !== Number(p.rowCount)) {
        return { ok: false, checked, brokenAt: id, reason: 'previous checkpoint link mismatch' };
      }
      if (Number(c.rowCount) < Number(p.rowCount)) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint rowCount rollback' };
      }
      if (Number(c.rowCount) === Number(p.rowCount) && c.headHash !== p.headHash) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint head changed without new rows' };
      }
      if (c.headSeq != null && p.headSeq != null && Number(c.headSeq) < Number(p.headSeq)) {
        return { ok: false, checked, brokenAt: id, reason: 'checkpoint headSeq rollback' };
      }
    }
    prev = c;
  }
  return { ok: true, checked };
}
