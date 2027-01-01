/**
 * Offline collector-store verification: hashes/chain continuity, checkpoint
 * signatures and links, checkpoint-vs-entries prefix consistency, and signed
 * receipt validation. Contains no network or database access and prints only
 * counts/hashes/status.
 */
import { auditKeyFingerprint, verifyEntries, verifyCheckpointWithKeys } from '../audit/core.js';
import type { AuditExportEntry, CheckpointArtifact, CollectorReceipt } from '../audit/protocol.js';
import { verifyCheckpointArtifact, verifyCollectorReceiptWithKeys } from '../audit/protocol.js';
import type { CollectorStore } from './store.js';
import { resolveVerifySigner } from './signers.js';

export interface VerifyCollectorOptions {
  store: CollectorStore;
  serverPublicKey?: Uint8Array;
  serverPublicKeys?: Uint8Array[];
  sensorPublicKeys?: Uint8Array[];
  collectorPublicKey?: Uint8Array;
  collectorPublicKeys?: Uint8Array[];
  chainIds?: string[];
  maxEntries?: number;
  maxCheckpoints?: number;
}

export interface VerifyCollectorChainResult {
  chainId: string;
  ok: boolean;
  entries: number;
  checkpoints: number;
  receipts: number;
  headHash: string | null;
  rowCount: number;
  errors: string[];
  warnings: string[];
}

export interface VerifyCollectorResult {
  ok: boolean;
  chains: VerifyCollectorChainResult[];
  errors: string[];
}

function verifyCheckpointLinks(
  checkpoints: CheckpointArtifact[],
  errors: string[],
): void {
  let prev: CheckpointArtifact | null = null;
  let currentFingerprint: string | null = null;
  const retiredFingerprints = new Set<string>();
  for (let i = 0; i < checkpoints.length; i++) {
    const c = checkpoints[i]!;
    if (c.keyFingerprint) {
      if (currentFingerprint && c.keyFingerprint !== currentFingerprint) {
        if (retiredFingerprints.has(c.keyFingerprint)) {
          errors.push(`checkpoint ${c.checkpointId}: key rollback or downgrade rejected`);
        }
        retiredFingerprints.add(currentFingerprint);
        currentFingerprint = c.keyFingerprint;
      } else if (!currentFingerprint) {
        currentFingerprint = c.keyFingerprint;
      }
    }
    if (i === 0) {
      if (c.checkpointSeq !== 1) {
        errors.push(`checkpoint ${c.checkpointId}: checkpoint sequence must start at 1`);
      }
      const prevFields = [c.previousCheckpointId, c.previousHeadHash, c.previousRowCount];
      if (!prevFields.every((v) => v === null) && !prevFields.every((v) => v !== null)) {
        errors.push(`checkpoint ${c.checkpointId}: previous link is incomplete`);
      }
      if (c.previousRowCount !== null && c.previousRowCount > c.rowCount) {
        errors.push(`checkpoint ${c.checkpointId}: previous rowCount exceeds checkpoint rowCount`);
      }
    } else {
      const p = prev!;
      if (c.chainId !== p.chainId) errors.push(`checkpoint ${c.checkpointId}: chainId mismatch`);
      if (c.checkpointSeq !== p.checkpointSeq + 1) errors.push(`checkpoint ${c.checkpointId}: sequence gap or reorder`);
      if (c.previousCheckpointId !== p.checkpointId ||
          c.previousHeadHash !== p.headHash ||
          c.previousRowCount !== p.rowCount) {
        errors.push(`checkpoint ${c.checkpointId}: previous link mismatch`);
      }
      if (c.rowCount < p.rowCount) errors.push(`checkpoint ${c.checkpointId}: rowCount rollback`);
      if (c.rowCount === p.rowCount && c.headHash !== p.headHash) {
        errors.push(`checkpoint ${c.checkpointId}: head changed without new rows`);
      }
      if (c.headSeq < p.headSeq) errors.push(`checkpoint ${c.checkpointId}: headSeq rollback`);
    }
    prev = c;
  }
}

export async function verifyCollectorStore(opts: VerifyCollectorOptions): Promise<VerifyCollectorResult> {
  const { store } = opts;
  const errors: string[] = [];
  const chains: VerifyCollectorChainResult[] = [];
  const maxEntries = opts.maxEntries ?? 200_000;
  const maxCheckpoints = opts.maxCheckpoints ?? 20_000;
  let chainIds: string[];
  try {
    chainIds = opts.chainIds && opts.chainIds.length > 0 ? opts.chainIds : await store.listChains();
  } catch (err) {
    errors.push(`unable to list collector chains: ${err instanceof Error ? err.message : String(err)}`);
    return { ok: false, chains, errors };
  }
  for (const chainId of chainIds) {
    const chainErrors: string[] = [];
    const chainWarnings: string[] = [];
    let entries: AuditExportEntry[] = [];
    let checkpoints: CheckpointArtifact[] = [];
    let receipts: CollectorReceipt[] = [];
    try {
      if (!(await store.chainExists(chainId))) {
        chainErrors.push('chain directory not found');
      } else {
        entries = await store.listAllEntries(chainId, maxEntries);
        checkpoints = await store.listAllCheckpoints(chainId, maxCheckpoints);
        receipts = await store.listAllReceipts(chainId, maxEntries + maxCheckpoints + 1000);
      }
    } catch (err) {
      chainErrors.push(`storage read failed: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (entries.length > 0) {
      const chain = verifyEntries(entries);
      if (!chain.ok) {
        chainErrors.push(`audit chain invalid at ${chain.brokenAt ?? 'unknown'}: ${chain.reason ?? 'unknown reason'}`);
      }
      for (let i = 1; i < entries.length; i++) {
        if (entries[i]!.seq <= entries[i - 1]!.seq) {
          chainErrors.push(`audit entry sequence order invalid at ${entries[i]!.id}`);
          break;
        }
      }
    }
    const bySeq = new Map<number, number>();
    entries.forEach((e, idx) => bySeq.set(e.seq, idx));

    const serverKeys: Uint8Array[] = [];
    if (opts.serverPublicKey) serverKeys.push(opts.serverPublicKey);
    for (const key of opts.serverPublicKeys ?? []) serverKeys.push(key);
    const collectorKeys: Uint8Array[] = [];
    if (opts.collectorPublicKey) collectorKeys.push(opts.collectorPublicKey);
    for (const key of opts.collectorPublicKeys ?? []) collectorKeys.push(key);
    const signer = resolveVerifySigner(
      chainId, opts.serverPublicKey, opts.sensorPublicKeys,
      (key) => auditKeyFingerprint(key),
    );
    const isSensorChain = chainId.startsWith('sensor-');
    if (isSensorChain) {
      if (signer.error) {
        chainErrors.push(signer.error);
      } else if (signer.publicKey) {
        for (const c of checkpoints) {
          if (!verifyCheckpointArtifact(signer.publicKey, c)) {
            chainErrors.push(`checkpoint ${c.checkpointId}: signature, key fingerprint, or id invalid`);
          }
        }
        verifyCheckpointLinks(checkpoints, chainErrors);
      } else if (checkpoints.length > 0) {
        chainWarnings.push('sensor public key not provided; checkpoint signatures not verified');
        verifyCheckpointLinks(checkpoints, chainErrors);
      }
    } else if (serverKeys.length > 0) {
      for (const c of checkpoints) {
        if (!verifyCheckpointWithKeys(serverKeys, c)) {
          chainErrors.push(`checkpoint ${c.checkpointId}: signature, key fingerprint, or id invalid`);
        }
      }
      verifyCheckpointLinks(checkpoints, chainErrors);
    } else if (checkpoints.length > 0) {
      chainWarnings.push('server public key not provided; checkpoint signatures not verified');
      verifyCheckpointLinks(checkpoints, chainErrors);
    }
    for (const c of checkpoints) {
      const idx = bySeq.get(c.headSeq);
      if (idx === undefined) {
        chainErrors.push(`checkpoint ${c.checkpointId}: headSeq ${c.headSeq} is not in collected entries`);
        continue;
      }
      if (idx + 1 !== c.rowCount) {
        chainErrors.push(`checkpoint ${c.checkpointId}: rowCount ${c.rowCount} does not match collected prefix ${idx + 1}`);
      }
      if (entries[idx]!.entryHash !== c.headHash) {
        chainErrors.push(`checkpoint ${c.checkpointId}: headHash does not match collected entry at seq ${c.headSeq}`);
      }
    }

    const checkpointById = new Map(checkpoints.map((c) => [c.checkpointId, c]));
    if (collectorKeys.length > 0) {
      for (const r of receipts) {
        if (!verifyCollectorReceiptWithKeys(collectorKeys, r)) {
          chainErrors.push(`receipt ${r.receiptId}: signature, key fingerprint, or id invalid`);
        }
      }
    } else if (receipts.length > 0) {
      chainWarnings.push('collector public key not provided; receipt signatures not verified');
    }
    for (const r of receipts) {
      if (r.chainId !== chainId) {
        chainErrors.push(`receipt ${r.receiptId}: chainId mismatch`);
        continue;
      }
      if (r.kind === 'entries') {
        const idx = r.lastSeq === null ? undefined : bySeq.get(r.lastSeq);
        if (idx === undefined) {
          chainErrors.push(`receipt ${r.receiptId}: entry lastSeq is not in collected entries`);
          continue;
        }
        if (idx + 1 !== r.rowCount) {
          chainErrors.push(`receipt ${r.receiptId}: rowCount does not match collected prefix`);
        }
        if (entries[idx]!.entryHash !== r.headHash) {
          chainErrors.push(`receipt ${r.receiptId}: headHash does not match collected entry`);
        }
        const firstIdx = r.firstSeq === null ? undefined : bySeq.get(r.firstSeq);
        if (firstIdx === undefined) {
          chainErrors.push(`receipt ${r.receiptId}: entry firstSeq is not in collected entries`);
        }
      } else {
        const cp = r.checkpointId ? checkpointById.get(r.checkpointId) : undefined;
        if (!cp) {
          chainErrors.push(`receipt ${r.receiptId}: checkpoint is not stored`);
          continue;
        }
        if (r.rowCount !== cp.rowCount || r.headHash !== cp.headHash) {
          chainErrors.push(`receipt ${r.receiptId}: checkpoint receipt fields mismatch`);
        }
      }
    }
    if (entries.length > 0 && !receipts.some((r) => r.kind === 'entries')) {
      chainWarnings.push('no entries receipts stored');
    }
    if (checkpoints.length > 0 && !receipts.some((r) => r.kind === 'checkpoint')) {
      chainWarnings.push('no checkpoint receipts stored');
    }
    if (entries.length === 0) chainWarnings.push('no entries stored');
    if (checkpoints.length === 0) chainWarnings.push('no checkpoints stored');
    const last = entries[entries.length - 1];
    chains.push({
      chainId,
      ok: chainErrors.length === 0,
      entries: entries.length,
      checkpoints: checkpoints.length,
      receipts: receipts.length,
      headHash: last?.entryHash ?? null,
      rowCount: entries.length,
      errors: chainErrors,
      warnings: chainWarnings,
    });
  }
  return { ok: errors.length === 0 && chains.every((c) => c.ok), chains, errors };
}
