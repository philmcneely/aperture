/**
 * Offline audit-chain export verifier. No database or network access:
 * callers supply the pinned ML-DSA-65 public key(s) and an exported bundle.
 */
import {
  canonical, sha256Hex,
} from './core.js';
import {
  verifyEntries, verifyCheckpointWithKeys, verifyCheckpointLinksWithKeys,
} from './core.js';
import type { AuditChainRow, CheckpointLike } from './core.js';
import {
  ANCHOR_RECEIPT_FORMAT, COLLECTOR_RECEIPT_FORMAT, AUDIT_CHECKPOINT_FORMAT,
  parseCheckpointArtifact, normalizeCheckpointArtifact, parseCollectorReceipt,
  verifyCollectorReceiptWithKeys,
} from './protocol.js';
import type { AnchorReceiptRecord, CollectorReceipt } from './protocol.js';

export interface AuditExportBundle {
  format?: string;
  genesis?: string;
  chainId?: string;
  entries?: unknown;
  checkpoint?: unknown;
  checkpoints?: unknown;
  anchors?: unknown;
  receipts?: unknown;
  collector?: unknown;
  exportedAt?: unknown;
}

export interface VerifyExportOptions {
  /** Single pinned server audit key (legacy form). */
  publicKey?: Uint8Array;
  /** Pinned server audit key set for rotation (old + new during the window). */
  publicKeys?: Uint8Array[];
  /** Single pinned collector receipt key (legacy form). */
  collectorPublicKey?: Uint8Array;
  /** Pinned collector receipt key set for rotation. */
  collectorPublicKeys?: Uint8Array[];
  expectedChainId?: string;
  /** Reject a non-empty chain with no signed checkpoint (default true). */
  requireCheckpoint?: boolean;
  /** Require full checkpoint history when the latest v2 checkpoint has a previous link (default true). */
  requireCheckpointLinks?: boolean;
  /**
   * Optional collector /v1/chains/:chainId/export bundle. When supplied it is
   * verified independently and cross-checked against the server export for
   * rollback/truncation and fork detection.
   */
  collectorExport?: AuditExportBundle;
}

export interface VerifyExportResult {
  ok: boolean;
  checked: number;
  chainId?: string;
  headHash: string | null;
  rowCount: number;
  checkpointVerified: boolean;
  linksVerified: boolean;
  anchorsChecked: number;
  anchored: boolean;
  collectorVerified?: boolean;
  collectorChecked?: number;
  collectorHeadHash?: string | null;
  collectorHeadSeq?: number | null;
  collectorRowCount?: number;
  crossChecked?: boolean;
  errors: string[];
  warnings: string[];
}

interface CollectorExportCheck {
  ok: boolean;
  chainId?: string;
  headHash: string | null;
  headSeq: number | null;
  rowCount: number;
  checkpoints: CheckpointLike[];
  receiptsChecked: number;
  errors: string[];
  warnings: string[];
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

interface ParsedEntry extends AuditChainRow {
  seq?: number;
}

function parseEntry(raw: unknown): ParsedEntry | null {
  if (!isRecord(raw)) return null;
  if (typeof raw['id'] !== 'string' || typeof raw['actor'] !== 'string' ||
      typeof raw['action'] !== 'string' || typeof raw['target'] !== 'string') return null;
  const ts = raw['ts'];
  if (typeof ts !== 'string' && !(ts instanceof Date)) return null;
  const detail = raw['detail'];
  if (detail !== null && detail !== undefined && !isRecord(detail)) return null;
  const prevHash = raw['prevHash'] ?? null;
  const entryHash = raw['entryHash'] ?? null;
  if (prevHash !== null && typeof prevHash !== 'string') return null;
  if (entryHash !== null && typeof entryHash !== 'string') return null;
  const seq = raw['seq'];
  return {
    id: raw['id'], ts: ts as string | Date, actor: raw['actor'], action: raw['action'],
    target: raw['target'], detail: (detail ?? null) as Record<string, unknown> | null,
    prevHash, entryHash,
    ...(typeof seq === 'number' ? { seq } : {}),
  };
}

function parseCheckpoint(raw: unknown): CheckpointLike | null {
  if (!isRecord(raw)) return null;
  if (typeof raw['headHash'] !== 'string' || typeof raw['rowCount'] !== 'number' ||
      typeof raw['signature'] !== 'string') return null;
  return raw as unknown as CheckpointLike;
}

function checkpointIdOf(raw: unknown): string | null {
  if (!isRecord(raw)) return null;
  if (typeof raw['checkpointId'] === 'string') return raw['checkpointId'];
  if (typeof raw['id'] === 'string') return raw['id'];
  return null;
}

function verifyCollectorExportBundle(
  bundle: AuditExportBundle,
  opts: { publicKeys: Uint8Array[]; collectorPublicKeys: Uint8Array[]; expectedChainId?: string },
): CollectorExportCheck {
  const errors: string[] = [];
  const warnings: string[] = [];
  const out: CollectorExportCheck = {
    ok: false, headHash: null, headSeq: null, rowCount: 0, checkpoints: [],
    receiptsChecked: 0, errors, warnings,
  };
  if (!isRecord(bundle)) {
    errors.push('collector export must be a JSON object');
    return out;
  }
  if (bundle['format'] !== 'aperture-audit-chain-v1') {
    errors.push('collector export format must be aperture-audit-chain-v1');
  }
  if (typeof bundle['chainId'] !== 'string' || bundle['chainId'].trim() === '') {
    errors.push('collector export chainId must be a non-empty string');
  } else {
    out.chainId = bundle['chainId'];
    if (opts.expectedChainId && bundle['chainId'] !== opts.expectedChainId) {
      errors.push('collector export chainId does not match server export');
    }
  }
  if (!Array.isArray(bundle['entries'])) {
    errors.push('collector export entries must be an array');
    return out;
  }
  const entries: ParsedEntry[] = [];
  for (let i = 0; i < bundle['entries'].length; i++) {
    const parsed = parseEntry(bundle['entries'][i]);
    if (!parsed || typeof parsed.seq !== 'number' || !Number.isInteger(parsed.seq) || parsed.seq <= 0) {
      errors.push(`collector export entry ${i}: malformed audit row`);
      continue;
    }
    if (entries.length > 0 && parsed.seq <= entries[entries.length - 1]!.seq!) {
      errors.push(`collector export entry sequence order invalid at ${parsed.id}`);
      continue;
    }
    entries.push(parsed);
  }
  out.rowCount = entries.length;
  const last = entries[entries.length - 1];
  out.headHash = last?.entryHash ?? null;
  out.headSeq = typeof last?.seq === 'number' ? last.seq : null;
  if (entries.length > 0) {
    const chain = verifyEntries(entries);
    if (!chain.ok) {
      errors.push(`collector export audit chain invalid at ${chain.brokenAt ?? 'unknown'}: ${chain.reason ?? 'unknown reason'}`);
    }
  }

  const history: CheckpointLike[] = [];
  if (bundle['checkpoints'] !== undefined) {
    if (!Array.isArray(bundle['checkpoints'])) {
      errors.push('collector export checkpoints must be an array');
    } else {
      for (let i = 0; i < bundle['checkpoints'].length; i++) {
        const raw = bundle['checkpoints'][i];
        const parsed = parseCheckpointArtifact(raw) ?? parseCheckpoint(raw);
        if (!parsed) {
          errors.push(`collector export checkpoint history ${i}: malformed checkpoint`);
        } else {
          history.push(parsed);
        }
      }
    }
  }
  out.checkpoints = history;
  if (history.length > 0) {
    const links = verifyCheckpointLinksWithKeys(opts.publicKeys, history);
    if (!links.ok) {
      errors.push(`collector export checkpoint history invalid at ${links.brokenAt ?? 'unknown'}: ${links.reason ?? 'unknown reason'}`);
    }
  }
  const rawLatest = bundle['checkpoint'];
  const latest = rawLatest === null || rawLatest === undefined
    ? null : parseCheckpointArtifact(rawLatest) ?? parseCheckpoint(rawLatest);
  if (rawLatest !== null && rawLatest !== undefined && !latest) {
    errors.push('collector export latest checkpoint is malformed');
  }
  if (latest) {
    if (!verifyCheckpointWithKeys(opts.publicKeys, latest)) {
      errors.push('collector export latest checkpoint signature, key fingerprint, or id is invalid');
    } else {
      if (latest.chainId != null && out.chainId && latest.chainId !== out.chainId) {
        errors.push('collector export latest checkpoint chainId mismatch');
      }
      if (latest.headHash !== out.headHash) {
        errors.push('collector export latest checkpoint headHash does not match its chain head');
      }
      if (Number(latest.rowCount) !== out.rowCount) {
        errors.push('collector export latest checkpoint rowCount does not match its chain');
      }
    }
    if (history.length > 0) {
      const lastHist = history[history.length - 1]!;
      const latestId = checkpointIdOf(latest);
      const histId = lastHist.checkpointId ?? lastHist.id;
      if (latestId !== histId || latest.signature !== lastHist.signature) {
        errors.push('collector export latest checkpoint does not match checkpoint history');
      }
    }
  } else if (entries.length > 0) {
    errors.push('collector export has audit entries but no signed checkpoint');
  }

  const bySeq = new Map<number, number>();
  entries.forEach((e, i) => bySeq.set(e.seq!, i));
  const checkpointById = new Map<string, CheckpointLike>();
  history.forEach((c) => {
    const id = c.checkpointId ?? c.id;
    if (id) checkpointById.set(id, c);
  });
  if (latest) {
    const id = checkpointIdOf(latest);
    if (id) checkpointById.set(id, latest);
  }
  for (const c of history) {
    const cpSeq = c.headSeq;
    if (typeof cpSeq !== 'number') continue;
    const idx = bySeq.get(cpSeq);
    if (idx === undefined) {
      errors.push(`collector export checkpoint ${c.checkpointId ?? c.id ?? 'unknown'}: headSeq ${cpSeq} is not in entries`);
      continue;
    }
    if (idx + 1 !== Number(c.rowCount) || entries[idx]!.entryHash !== c.headHash) {
      errors.push(`collector export checkpoint ${c.checkpointId ?? c.id ?? 'unknown'}: head does not match entry prefix`);
    }
  }

  const rawReceipts = bundle['receipts'];
  if (rawReceipts !== undefined) {
    if (!Array.isArray(rawReceipts)) {
      errors.push('collector export receipts must be an array');
    } else {
      let keyWarningShown = false;
      for (let i = 0; i < rawReceipts.length; i++) {
        const raw = rawReceipts[i];
        const receipt = parseCollectorReceipt(raw);
        if (!receipt) {
          errors.push(`collector export receipt ${i}: malformed collector receipt`);
          continue;
        }
        if (opts.collectorPublicKeys.length > 0) {
          if (!verifyCollectorReceiptWithKeys(opts.collectorPublicKeys, raw)) {
            errors.push(`collector export receipt ${i}: signature, key fingerprint, or id invalid`);
            continue;
          }
        } else if (!keyWarningShown) {
          warnings.push('collector public key not provided; collector export receipt signatures not verified');
          keyWarningShown = true;
        }
        if (out.chainId && receipt.chainId !== out.chainId) {
          errors.push(`collector export receipt ${i}: chainId mismatch`);
          continue;
        }
        out.receiptsChecked++;
        if (receipt.kind === 'entries') {
          if (receipt.firstSeq === null || receipt.lastSeq === null) {
            errors.push(`collector export receipt ${i}: entries receipt missing seq range`);
            continue;
          }
          const firstIdx = bySeq.get(receipt.firstSeq);
          const lastIdx = bySeq.get(receipt.lastSeq);
          if (firstIdx === undefined || lastIdx === undefined || firstIdx > lastIdx) {
            errors.push(`collector export receipt ${i}: entry seq range not in collected entries`);
            continue;
          }
          if (entries[lastIdx]!.entryHash !== receipt.headHash) {
            errors.push(`collector export receipt ${i}: headHash does not match collected entry`);
          }
          if (lastIdx + 1 !== receipt.rowCount) {
            errors.push(`collector export receipt ${i}: rowCount does not match collected prefix`);
          }
        } else {
          const cp = receipt.checkpointId ? checkpointById.get(receipt.checkpointId) : undefined;
          if (!cp) {
            errors.push(`collector export receipt ${i}: checkpoint is not stored in export`);
          } else if (cp.headHash !== receipt.headHash || Number(cp.rowCount) !== receipt.rowCount) {
            errors.push(`collector export receipt ${i}: checkpoint receipt fields mismatch`);
          }
        }
      }
    }
  } else if (entries.length > 0) {
    warnings.push('collector export has no receipts included');
  }

  out.ok = errors.length === 0;
  return out;
}

/** Construct the canonical v2 artifact form for anchor digest verification. */
function checkpointDigestInput(raw: unknown): Record<string, unknown> | null {
  const parsedArtifact = parseCheckpointArtifact(raw);
  if (parsedArtifact) return { ...normalizeCheckpointArtifact(parsedArtifact) };
  if (!isRecord(raw)) return null;
  const id = checkpointIdOf(raw);
  const createdAtRaw = raw['createdAt'];
  const createdAt = createdAtRaw instanceof Date
    ? createdAtRaw.toISOString()
    : typeof createdAtRaw === 'string' ? createdAtRaw : null;
  const chainId = raw['chainId'];
  const checkpointSeq = raw['checkpointSeq'];
  const headHash = raw['headHash'];
  const headSeq = raw['headSeq'];
  const rowCount = raw['rowCount'];
  const keyFingerprint = raw['keyFingerprint'];
  const signature = raw['signature'];
  if (!id || !createdAt || typeof chainId !== 'string' || typeof checkpointSeq !== 'number' ||
      typeof headHash !== 'string' || typeof headSeq !== 'number' || typeof rowCount !== 'number' ||
      typeof keyFingerprint !== 'string' || typeof signature !== 'string') return null;
  return {
    format: AUDIT_CHECKPOINT_FORMAT,
    version: 2,
    chainId,
    checkpointSeq,
    checkpointId: id,
    headHash,
    headSeq,
    rowCount,
    previousCheckpointId: raw['previousCheckpointId'] ?? null,
    previousHeadHash: raw['previousHeadHash'] ?? null,
    previousRowCount: raw['previousRowCount'] ?? null,
    createdAt,
    keyFingerprint,
    algorithm: 'ML-DSA-65',
    signature,
  };
}

export function verifyExportBundle(bundle: AuditExportBundle, opts: VerifyExportOptions): VerifyExportResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const serverKeys: Uint8Array[] = [];
  if (opts.publicKey) serverKeys.push(opts.publicKey);
  for (const key of opts.publicKeys ?? []) serverKeys.push(key);
  const collectorKeys: Uint8Array[] = [];
  if (opts.collectorPublicKey) collectorKeys.push(opts.collectorPublicKey);
  for (const key of opts.collectorPublicKeys ?? []) collectorKeys.push(key);
  const result: VerifyExportResult = {
    ok: false, checked: 0, headHash: null, rowCount: 0,
    checkpointVerified: false, linksVerified: false, anchorsChecked: 0, anchored: false,
    errors, warnings,
  };
  if (!isRecord(bundle)) {
    errors.push('export must be a JSON object');
    return result;
  }
  if (bundle['format'] !== undefined && typeof bundle['format'] !== 'string') {
    errors.push('export format must be a string');
  }
  if (bundle['chainId'] !== undefined) {
    if (typeof bundle['chainId'] !== 'string' || bundle['chainId'].trim() === '') {
      errors.push('export chainId must be a non-empty string');
    } else {
      result.chainId = bundle['chainId'];
      if (opts.expectedChainId && bundle['chainId'] !== opts.expectedChainId) {
        errors.push('export chainId does not match expected chain id');
      }
    }
  } else if (opts.expectedChainId) {
    errors.push('export is missing expected chainId');
  }

  if (!Array.isArray(bundle['entries'])) {
    errors.push('export entries must be an array');
    return result;
  }
  const rows: ParsedEntry[] = [];
  for (let i = 0; i < bundle['entries'].length; i++) {
    const parsed = parseEntry(bundle['entries'][i]);
    if (!parsed) {
      errors.push(`entry ${i}: malformed audit row`);
      continue;
    }
    rows.push(parsed);
  }
  if (errors.length > 0) return result;

  const chain = verifyEntries(rows);
  result.checked = chain.checked;
  if (!chain.ok) {
    result.errors.push(`audit chain invalid at ${chain.brokenAt ?? 'unknown'}: ${chain.reason ?? 'unknown reason'}`);
  }
  const chained = rows.filter((r) => r.entryHash !== null && r.prevHash !== null);
  const last = chained[chained.length - 1];
  result.headHash = last?.entryHash ?? null;
  result.rowCount = chained.length;

  const rawCheckpoint = bundle['checkpoint'];
  if (rawCheckpoint !== null && rawCheckpoint !== undefined) {
    const ckpt = parseCheckpoint(rawCheckpoint);
    if (!ckpt) {
      errors.push('checkpoint is malformed');
    } else {
      if (!verifyCheckpointWithKeys(serverKeys, ckpt)) {
        errors.push('checkpoint signature, key fingerprint, or id is invalid');
      } else {
        result.checkpointVerified = true;
        if (ckpt.headHash !== result.headHash) {
          errors.push('checkpoint headHash does not match recomputed chain head');
        }
        if (Number(ckpt.rowCount) !== result.rowCount) {
          errors.push('checkpoint rowCount does not match recomputed chain');
        }
        if (ckpt.chainId != null && ckpt.chainId !== result.chainId) {
          errors.push('checkpoint chainId does not match export chainId');
        }
      }
    }
  } else if ((rows.length > 0) && opts.requireCheckpoint !== false) {
    errors.push('export has audit entries but no signed checkpoint');
  } else if (rows.length === 0) {
    warnings.push('audit chain is empty');
  }

  const history: CheckpointLike[] = [];
  const historyRaw: unknown[] = [];
  const rawCheckpoints = bundle['checkpoints'];
  if (rawCheckpoints !== undefined) {
    if (!Array.isArray(rawCheckpoints)) {
      errors.push('checkpoints history must be an array');
    } else if (rawCheckpoints.length > 0) {
      for (let i = 0; i < rawCheckpoints.length; i++) {
        const parsed = parseCheckpoint(rawCheckpoints[i]);
        if (!parsed) {
          errors.push(`checkpoint history ${i}: malformed checkpoint`);
        } else {
          history.push(parsed);
          historyRaw.push(rawCheckpoints[i]);
        }
      }
      if (history.length === rawCheckpoints.length) {
        const links = verifyCheckpointLinksWithKeys(serverKeys, history);
        result.linksVerified = links.ok;
        if (!links.ok) {
          errors.push(`checkpoint history invalid at ${links.brokenAt ?? 'unknown'}: ${links.reason ?? 'unknown reason'}`);
        }
        const latestRaw = rawCheckpoint ?? history[history.length - 1];
        if (latestRaw && result.checkpointVerified) {
          const latest = parseCheckpoint(latestRaw);
          const lastHist = history[history.length - 1];
          if (latest && lastHist && (latest.signature !== lastHist.signature ||
              (latest.checkpointId ?? latest.id) !== (lastHist.checkpointId ?? lastHist.id))) {
            errors.push('latest checkpoint does not match checkpoint history');
          }
        }
      }
    }
  } else if (rawCheckpoint !== null && rawCheckpoint !== undefined) {
    const ckpt = parseCheckpoint(rawCheckpoint);
    if (ckpt && Number(ckpt.version) === 2 && ckpt.previousCheckpointId != null &&
        opts.requireCheckpointLinks !== false) {
      errors.push('v2 checkpoint has a previous link but export has no checkpoint history');
    }
  }

  const checkpointRawById = new Map<string, unknown>();
  historyRaw.forEach((raw, i) => {
    const id = checkpointIdOf(raw) ?? checkpointIdOf(history[i]);
    if (id) checkpointRawById.set(id, raw);
  });
  if (rawCheckpoint !== null && rawCheckpoint !== undefined) {
    const id = checkpointIdOf(rawCheckpoint);
    if (id) checkpointRawById.set(id, rawCheckpoint);
  }

  const anchoredEntries = chained
    .map((r) => ({ row: r, seq: r.seq }))
    .filter((x): x is { row: ParsedEntry; seq: number } => typeof x.seq === 'number');

  const rawAnchors = bundle['anchors'];
  if (rawAnchors !== undefined) {
    if (!Array.isArray(rawAnchors)) {
      errors.push('anchors must be an array');
    } else {
      let keyWarningShown = false;
      for (let i = 0; i < rawAnchors.length; i++) {
        const anchor = rawAnchors[i];
        if (!isRecord(anchor)) {
          errors.push(`anchor ${i}: malformed anchor record`);
          continue;
        }
        const receiptRaw = isRecord(anchor['receipt']) ? anchor['receipt'] : anchor;
        const format = receiptRaw['format'];
        if (format === COLLECTOR_RECEIPT_FORMAT) {
          const receipt: CollectorReceipt | null = parseCollectorReceipt(receiptRaw);
          if (!receipt) {
            errors.push(`anchor ${i}: malformed collector receipt`);
            continue;
          }
          if (collectorKeys.length > 0) {
            if (!verifyCollectorReceiptWithKeys(collectorKeys, receiptRaw)) {
              errors.push(`anchor ${i}: collector receipt signature invalid`);
              continue;
            }
          } else if (!keyWarningShown) {
            warnings.push('collector public key not provided; collector receipt signatures not verified');
            keyWarningShown = true;
          }
          if (result.chainId && receipt.chainId !== result.chainId) {
            errors.push(`anchor ${i}: collector receipt chainId mismatch`);
            continue;
          }
          result.anchorsChecked++;
          if (receipt.kind === 'entries') {
            if (receipt.lastSeq === null || receipt.firstSeq === null) {
              errors.push(`anchor ${i}: entries receipt missing seq range`);
              continue;
            }
            const at = anchoredEntries.find((x) => x.seq === receipt.lastSeq);
            if (!at) {
              errors.push(`anchor ${i}: ROLLBACK_OR_TRUNCATION anchored entry seq ${receipt.lastSeq} is missing from export`);
              continue;
            }
            if (at.row.entryHash !== receipt.headHash) {
              errors.push(`anchor ${i}: FORK anchored head at seq ${receipt.lastSeq} differs from export chain`);
            }
            const prefixCount = anchoredEntries.filter((x) => x.seq <= receipt.lastSeq!).length;
            if (prefixCount !== receipt.rowCount) {
              errors.push(`anchor ${i}: ROLLBACK_OR_TRUNCATION anchored rowCount ${receipt.rowCount} does not match local prefix ${prefixCount}`);
            }
          } else {
            const cp = history.find((c) => (c.checkpointId ?? c.id) === receipt.checkpointId);
            if (!cp) {
              errors.push(`anchor ${i}: anchored checkpoint ${receipt.checkpointId ?? 'unknown'} is missing from export`);
            } else if (cp.headHash !== receipt.headHash || Number(cp.rowCount) !== receipt.rowCount) {
              errors.push(`anchor ${i}: anchored checkpoint fields do not match export checkpoint`);
            }
          }
        } else if (format === ANCHOR_RECEIPT_FORMAT) {
          const receipt = receiptRaw as unknown as Partial<AnchorReceiptRecord>;
          if (typeof receipt.sinkId !== 'string' || typeof receipt.chainId !== 'string' ||
              typeof receipt.checkpointId !== 'string' || typeof receipt.checkpointSeq !== 'number' ||
              typeof receipt.headHash !== 'string' || typeof receipt.rowCount !== 'number' ||
              typeof receipt.artifactSha256 !== 'string' || typeof receipt.storedAt !== 'string') {
            errors.push(`anchor ${i}: malformed anchor receipt`);
            continue;
          }
          if (result.chainId && receipt.chainId !== result.chainId) {
            errors.push(`anchor ${i}: anchor receipt chainId mismatch`);
            continue;
          }
          result.anchorsChecked++;
          const cp = history.find((c) => (c.checkpointId ?? c.id) === receipt.checkpointId);
          if (!cp) {
            errors.push(`anchor ${i}: anchored checkpoint ${receipt.checkpointId} is missing from export`);
            continue;
          }
          if (cp.headHash !== receipt.headHash || Number(cp.rowCount) !== receipt.rowCount ||
              Number(cp.checkpointSeq) !== receipt.checkpointSeq) {
            errors.push(`anchor ${i}: anchored checkpoint fields do not match export checkpoint`);
          }
          const rawCp = checkpointRawById.get(receipt.checkpointId);
          const digestInput = checkpointDigestInput(rawCp);
          if (!digestInput) {
            errors.push(`anchor ${i}: anchored checkpoint artifact unavailable for digest check`);
          } else if (sha256Hex(canonical(digestInput)) !== receipt.artifactSha256) {
            errors.push(`anchor ${i}: anchor artifact digest mismatch`);
          }
        } else {
          errors.push(`anchor ${i}: unknown anchor receipt format`);
        }
      }
      if (rawAnchors.length === 0) {
        warnings.push('unanchored: no external anchor receipts included');
      }
    }
  } else if (chained.length > 0) {
    warnings.push('unanchored: no external anchor receipts included');
  }
  result.anchored = result.anchorsChecked > 0;

  if (opts.collectorExport) {
    result.crossChecked = true;
    const collector = verifyCollectorExportBundle(opts.collectorExport, {
      publicKeys: serverKeys,
      collectorPublicKeys: collectorKeys,
      expectedChainId: result.chainId ?? opts.expectedChainId,
    });
    result.collectorVerified = collector.ok;
    result.collectorChecked = collector.rowCount;
    result.collectorHeadHash = collector.headHash;
    result.collectorHeadSeq = collector.headSeq;
    result.collectorRowCount = collector.rowCount;
    for (const err of collector.errors) errors.push(`collector export: ${err}`);
    for (const warning of collector.warnings) warnings.push(`collector export: ${warning}`);
    if (collector.ok) {
      if (result.chainId && collector.chainId && result.chainId !== collector.chainId) {
        errors.push(`FORK server export chainId ${result.chainId} differs from collector export chainId ${collector.chainId}`);
      }
      if (collector.rowCount > result.rowCount) {
        errors.push(`ROLLBACK_OR_TRUNCATION collector export has ${collector.rowCount} rows but server export has ${result.rowCount}`);
      } else if (collector.rowCount === result.rowCount) {
        if (collector.headHash !== result.headHash) {
          errors.push(`FORK server export head ${result.headHash ?? 'none'} differs from collector export head ${collector.headHash ?? 'none'}`);
        }
      } else if (collector.rowCount > 0) {
        const prefix = chained[collector.rowCount - 1];
        if (!prefix || prefix.entryHash !== collector.headHash) {
          errors.push(`FORK server export prefix at row ${collector.rowCount} differs from collector export head`);
        } else {
          warnings.push(`collector export is behind server export by ${result.rowCount - collector.rowCount} row(s)`);
        }
      } else if (result.rowCount > 0) {
        warnings.push('collector export has no collected entries; external head cross-check limited');
      }

      const serverCheckpoints: CheckpointLike[] = [...history];
      const latest = parseCheckpoint(rawCheckpoint);
      if (latest) {
        const latestId = latest.checkpointId ?? latest.id;
        if (!serverCheckpoints.some((c) => (c.checkpointId ?? c.id) === latestId)) {
          serverCheckpoints.push(latest);
        }
      }
      for (const collCp of collector.checkpoints) {
        const collId = collCp.checkpointId ?? collCp.id;
        const collSeq = typeof collCp.checkpointSeq === 'number' ? collCp.checkpointSeq : null;
        const byId = collId
          ? serverCheckpoints.find((c) => (c.checkpointId ?? c.id) === collId)
          : undefined;
        if (byId) {
          if (byId.headHash !== collCp.headHash ||
              Number(byId.rowCount) !== Number(collCp.rowCount) ||
              (collSeq !== null && Number(byId.checkpointSeq) !== collSeq)) {
            errors.push(`FORK collector checkpoint ${collId} differs from server export checkpoint`);
          }
          continue;
        }
        const bySeq = collSeq !== null
          ? serverCheckpoints.find((c) => typeof c.checkpointSeq === 'number' && c.checkpointSeq === collSeq)
          : undefined;
        if (bySeq) {
          errors.push(`FORK collector checkpoint seq ${collSeq} differs from server export checkpoint`);
        } else {
          errors.push(`ROLLBACK_OR_TRUNCATION collector checkpoint ${collId ?? 'unknown'} is missing from server export`);
        }
      }
    }
  }

  result.ok = errors.length === 0;
  return result;
}
