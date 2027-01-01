/**
 * Server-side client for the standalone append-only collector. Sends signed
 * audit batches/checkpoints over a strict base URL, rejects redirects and
 * oversized responses, and verifies the collector's ML-DSA-65 receipt with the
 * pinned public key before a delivery is recorded.
 */
import {
  parseCollectorReceipt, verifyCollectorReceiptWithKeys,
} from '../protocol.js';
import { auditKeyFingerprint } from '../core.js';
import type {
  AuditBatchEnvelope, CheckpointArtifact, CollectorReceipt,
} from '../protocol.js';

const MAX_RESPONSE_BYTES = 1024 * 1024;

export class CollectorDeliveryError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'CollectorDeliveryError';
    if (status !== undefined) this.status = status;
  }
}

export interface CollectorDeliveryResult {
  receipt: CollectorReceipt;
  duplicate: boolean;
}

type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

function safeErrorDetail(record: unknown): string {
  if (typeof record !== 'object' || record === null) return '';
  const error = (record as Record<string, unknown>)['error'];
  if (typeof error !== 'string') return '';
  return error.replace(/[\r\n]+/g, ' ').slice(0, 200);
}

async function readBounded(res: Response): Promise<string> {
  const header = res.headers.get('content-length');
  if (header && Number(header) > MAX_RESPONSE_BYTES) {
    throw new CollectorDeliveryError('collector response exceeds size limit', res.status);
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_RESPONSE_BYTES) {
      throw new CollectorDeliveryError('collector response exceeds size limit', res.status);
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        try { await reader.cancel(); } catch { /* ignore cancel errors */ }
        throw new CollectorDeliveryError('collector response exceeds size limit', res.status);
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export class CollectorClient {
  private readonly baseUrl: string;
  private readonly writeToken: string;
  private readonly collectorPublicKeys: Uint8Array[];
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;

  constructor(opts: {
    baseUrl: string;
    writeToken: string;
    collectorPublicKey?: Uint8Array;
    collectorPublicKeys?: Uint8Array[];
    timeoutMs: number;
    fetchImpl?: FetchLike;
  }) {
    const keys: Uint8Array[] = [];
    if (opts.collectorPublicKey) keys.push(opts.collectorPublicKey);
    for (const key of opts.collectorPublicKeys ?? []) keys.push(key);
    const seen = new Set<string>();
    this.collectorPublicKeys = keys.filter((key) => {
      const fp = auditKeyFingerprint(key);
      if (seen.has(fp)) return false;
      seen.add(fp);
      return true;
    });
    if (this.collectorPublicKeys.length === 0) {
      throw new Error('collector client: pinned collector public key required');
    }
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.writeToken = opts.writeToken;
    this.timeoutMs = opts.timeoutMs;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  private async postJson(path: string, body: unknown): Promise<{ status: number; record: Record<string, unknown> }> {
    let res: Response;
    try {
      res = await this.fetchImpl(this.baseUrl + path, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.writeToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const name = err instanceof Error ? err.name : '';
      if (name === 'TimeoutError' || name === 'AbortError') {
        throw new CollectorDeliveryError('collector request timed out');
      }
      throw new CollectorDeliveryError('collector request failed');
    }
    if (res.status >= 300 && res.status < 400) {
      throw new CollectorDeliveryError('collector redirect refused', res.status);
    }
    let text: string;
    try {
      text = await readBounded(res);
    } catch (err) {
      if (err instanceof CollectorDeliveryError) throw err;
      throw new CollectorDeliveryError('collector response read failed', res.status);
    }
    let parsed: unknown;
    try {
      parsed = text === '' ? {} : JSON.parse(text);
    } catch {
      throw new CollectorDeliveryError(`collector returned malformed JSON (${res.status})`, res.status);
    }
    const record = typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : {};
    if (!res.ok) {
      const detail = safeErrorDetail(record);
      throw new CollectorDeliveryError(
        `collector rejected delivery (${res.status})${detail ? `: ${detail}` : ''}`,
        res.status,
      );
    }
    return { status: res.status, record };
  }

  private parseAndVerifyReceipt(raw: unknown): CollectorReceipt {
    const receipt = parseCollectorReceipt(raw);
    if (!receipt || !verifyCollectorReceiptWithKeys(this.collectorPublicKeys, receipt)) {
      throw new CollectorDeliveryError('collector receipt signature or shape invalid');
    }
    return receipt;
  }

  async postEntries(batch: AuditBatchEnvelope): Promise<CollectorDeliveryResult> {
    const path = `/v1/chains/${encodeURIComponent(batch.chainId)}/entries`;
    const { status, record } = await this.postJson(path, batch);
    const receipt = this.parseAndVerifyReceipt(record['receipt']);
    if (receipt.kind !== 'entries' || receipt.chainId !== batch.chainId ||
        receipt.firstSeq !== batch.firstSeq || receipt.lastSeq !== batch.lastSeq ||
        receipt.headHash !== batch.lastEntryHash || receipt.rowCount < batch.rowCount) {
      throw new CollectorDeliveryError('collector receipt does not match submitted batch');
    }
    return { receipt, duplicate: record['duplicate'] === true || status === 200 };
  }

  async postCheckpoint(artifact: CheckpointArtifact): Promise<CollectorDeliveryResult> {
    const path = `/v1/chains/${encodeURIComponent(artifact.chainId)}/checkpoints`;
    const { status, record } = await this.postJson(path, artifact);
    const receipt = this.parseAndVerifyReceipt(record['receipt']);
    if (receipt.kind !== 'checkpoint' || receipt.chainId !== artifact.chainId ||
        receipt.checkpointId !== artifact.checkpointId ||
        receipt.headHash !== artifact.headHash || receipt.rowCount !== artifact.rowCount) {
      throw new CollectorDeliveryError('collector receipt does not match submitted checkpoint');
    }
    return { receipt, duplicate: record['duplicate'] === true || status === 200 };
  }
}
