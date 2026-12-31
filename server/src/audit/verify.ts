/**
 * Offline audit-chain export verifier. No database or network access:
 * callers supply the pinned ML-DSA-65 public key and an exported bundle.
 */
import {
  verifyEntries, verifyCheckpoint, verifyCheckpointLinks,
} from './chain.js';
import type { AuditChainRow, CheckpointLike } from './chain.js';

export interface AuditExportBundle {
  format?: string;
  genesis?: string;
  chainId?: string;
  entries?: unknown;
  checkpoint?: unknown;
  checkpoints?: unknown;
  anchors?: unknown;
}

export interface VerifyExportOptions {
  publicKey: Uint8Array;
  expectedChainId?: string;
  /** Reject a non-empty chain with no signed checkpoint (default true). */
  requireCheckpoint?: boolean;
  /** Require full checkpoint history when the latest v2 checkpoint has a previous link (default true). */
  requireCheckpointLinks?: boolean;
}

export interface VerifyExportResult {
  ok: boolean;
  checked: number;
  chainId?: string;
  headHash: string | null;
  rowCount: number;
  checkpointVerified: boolean;
  linksVerified: boolean;
  errors: string[];
  warnings: string[];
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function parseEntry(raw: unknown): AuditChainRow | null {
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
  return {
    id: raw['id'], ts: ts as string | Date, actor: raw['actor'], action: raw['action'],
    target: raw['target'], detail: (detail ?? null) as Record<string, unknown> | null,
    prevHash, entryHash,
  };
}

function parseCheckpoint(raw: unknown): CheckpointLike | null {
  if (!isRecord(raw)) return null;
  if (typeof raw['headHash'] !== 'string' || typeof raw['rowCount'] !== 'number' ||
      typeof raw['signature'] !== 'string') return null;
  return raw as unknown as CheckpointLike;
}

export function verifyExportBundle(bundle: AuditExportBundle, opts: VerifyExportOptions): VerifyExportResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const result: VerifyExportResult = {
    ok: false, checked: 0, headHash: null, rowCount: 0,
    checkpointVerified: false, linksVerified: false, errors, warnings,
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
  const rows: AuditChainRow[] = [];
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
      if (!verifyCheckpoint(opts.publicKey, ckpt)) {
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

  const rawCheckpoints = bundle['checkpoints'];
  if (rawCheckpoints !== undefined) {
    if (!Array.isArray(rawCheckpoints)) {
      errors.push('checkpoints history must be an array');
    } else if (rawCheckpoints.length > 0) {
      const history: CheckpointLike[] = [];
      for (let i = 0; i < rawCheckpoints.length; i++) {
        const parsed = parseCheckpoint(rawCheckpoints[i]);
        if (!parsed) {
          errors.push(`checkpoint history ${i}: malformed checkpoint`);
        } else {
          history.push(parsed);
        }
      }
      if (history.length === rawCheckpoints.length) {
        const links = verifyCheckpointLinks(opts.publicKey, history);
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

  result.ok = errors.length === 0;
  return result;
}
