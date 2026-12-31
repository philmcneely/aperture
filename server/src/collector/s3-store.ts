/**
 * S3 Object Lock backed append-only collector store.
 *
 * Objects are written once with conditional PutObject (IfNoneMatch: "*") and
 * Object Lock retention; existing objects are verified but never overwritten
 * or deleted. This module intentionally imports no DeleteObject command and
 * exposes no delete method. IAM credentials should be scoped to Put/Get/List
 * only on the configured bucket/prefix.
 */
import type {
  S3Client, PutObjectCommand, GetObjectCommand, ListObjectsV2Command,
} from '@aws-sdk/client-s3';
import { canonical } from '../audit/core.js';
import {
  normalizeCheckpointArtifact, parseAuditEntry, parseCheckpointArtifact,
  parseCollectorReceipt, safeChainId,
} from '../audit/protocol.js';
import type {
  AuditBatchEnvelope, AuditExportEntry, CheckpointArtifact, CollectorReceipt,
  StorageRef,
} from '../audit/protocol.js';
import type { CollectorStoreConfig } from './config.js';
import {
  StoreConflictError, StoreCorruptionError, StoreLimitError,
} from './store.js';
import type {
  ChainEntriesHead, CollectorStore, PaginatedCheckpoints, PaginatedEntries,
  ReceiptFactory, StoredCheckpoint, StoredEntriesBatch,
} from './store.js';

type S3Config = Extract<CollectorStoreConfig, { kind: 's3' }>;
type S3Sdk = {
  S3Client: typeof S3Client;
  PutObjectCommand: typeof PutObjectCommand;
  GetObjectCommand: typeof GetObjectCommand;
  ListObjectsV2Command: typeof ListObjectsV2Command;
};
export interface S3StoreClient {
  send(command: unknown): Promise<unknown>;
}

interface PutResponseLike { VersionId?: string; ETag?: string }
interface GetResponseLike {
  VersionId?: string;
  ETag?: string;
  ContentLength?: number;
  Body?: {
    transformToString?: (encoding?: string) => Promise<string>;
    [Symbol.asyncIterator]?: () => AsyncIterator<Uint8Array | string>;
  };
}
interface ListResponseLike {
  Contents?: { Key?: string }[];
  IsTruncated?: boolean;
  NextContinuationToken?: string;
}

const MAX_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES = 1024 * 1024;
const MAX_RECEIPT_BYTES = 64 * 1024;
const MAX_LIST_KEYS = 200_000;
const ENTRY_FILE = /^(\d+)-(\d+)-([0-9a-f]{64})\.ndjson$/;
const CHECKPOINT_FILE = /^(\d+)-([A-Za-z0-9_-]+)\.json$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

interface EntriesDescriptor {
  firstSeq: number;
  lastSeq: number;
  headHash: string;
  key: string;
}

interface CheckpointDescriptor {
  checkpointSeq: number;
  checkpointId: string;
  key: string;
}

function padSeq(n: number): string {
  return String(n).padStart(12, '0');
}

function safePrefix(prefix: string): string {
  const trimmed = prefix.replace(/^\/+|\/+$/g, '');
  if (trimmed === '') return '';
  for (const segment of trimmed.split('/')) {
    if (segment === '' || segment === '.' || segment === '..' || !/^[A-Za-z0-9._-]+$/.test(segment)) {
      throw new StoreConflictError('s3 collector prefix is not path-safe');
    }
  }
  return trimmed;
}

function sdkStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const rec = err as { $metadata?: { httpStatusCode?: number }; name?: string; Code?: string };
  if (rec.name === 'PreconditionFailed' || rec.Code === 'PreconditionFailed') return 412;
  if (rec.name === 'NoSuchKey' || rec.Code === 'NoSuchKey') return 404;
  return rec.$metadata?.httpStatusCode;
}

async function readBody(body: unknown, maxBytes: number): Promise<string> {
  if (!body || typeof body !== 'object') return '';
  const rec = body as GetResponseLike['Body'];
  if (rec && typeof rec.transformToString === 'function') {
    const text = await rec.transformToString('utf8');
    if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new StoreLimitError('stored object exceeds read limit');
    return text;
  }
  if (rec && typeof rec[Symbol.asyncIterator] === 'function') {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of rec as AsyncIterable<Uint8Array | string>) {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) throw new StoreLimitError('stored object exceeds read limit');
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  return '';
}

export class S3CollectorStore implements CollectorStore {
  readonly backend = 's3' as const;
  readonly uri: string;
  private readonly config: S3Config;
  private readonly prefix: string;
  private readonly injectedClient?: S3StoreClient;
  private readonly now: () => Date;
  private sdkPromise?: Promise<S3Sdk>;
  private clientPromise?: Promise<S3StoreClient>;

  constructor(config: S3Config, opts: { client?: S3StoreClient; now?: () => Date } = {}) {
    this.config = config;
    this.prefix = safePrefix(config.prefix);
    this.uri = `s3://${config.bucket}/${this.prefix}`.replace(/\/$/, '');
    this.injectedClient = opts.client;
    this.now = opts.now ?? (() => new Date());
  }

  private sdk(): Promise<S3Sdk> {
    if (!this.sdkPromise) this.sdkPromise = import('@aws-sdk/client-s3');
    return this.sdkPromise;
  }

  private async client(): Promise<S3StoreClient> {
    if (this.injectedClient) return this.injectedClient;
    if (this.clientPromise) return this.clientPromise;
    this.clientPromise = this.sdk().then((sdk) => new sdk.S3Client({
      region: this.config.region,
      ...(this.config.endpoint ? { endpoint: this.config.endpoint, forcePathStyle: true } : {}),
    }) as unknown as S3StoreClient);
    return this.clientPromise;
  }

  private rootPrefix(): string {
    return this.prefix ? `${this.prefix}/` : '';
  }

  private chainBase(chainId: string): string {
    if (!safeChainId(chainId)) throw new StoreConflictError('chainId is not path-safe');
    return `${this.rootPrefix()}${chainId}/`;
  }

  private storage(key: string, versionId?: string, etag?: string): StorageRef {
    const ref: StorageRef = { backend: 's3', uri: `s3://${this.config.bucket}/${key}` };
    if (versionId !== undefined && versionId !== '') ref.versionId = versionId;
    if (etag !== undefined && etag !== '') ref.etag = etag;
    return ref;
  }

  private async send(command: unknown): Promise<unknown> {
    const client = await this.client();
    return client.send(command);
  }

  private async listKeys(prefix: string, maxTotal = MAX_LIST_KEYS): Promise<string[]> {
    const sdk = await this.sdk();
    const keys: string[] = [];
    let token: string | undefined;
    for (;;) {
      const res = await this.send(new sdk.ListObjectsV2Command({
        Bucket: this.config.bucket,
        Prefix: prefix,
        MaxKeys: 1000,
        ...(token ? { ContinuationToken: token } : {}),
      })) as ListResponseLike;
      for (const item of res?.Contents ?? []) {
        if (typeof item.Key === 'string') keys.push(item.Key);
        if (keys.length > maxTotal) throw new StoreLimitError('stored object listing exceeds bound');
      }
      if (!res?.IsTruncated || !res.NextContinuationToken) break;
      token = res.NextContinuationToken;
    }
    return keys.sort();
  }

  private async hasAnyKey(prefix: string): Promise<boolean> {
    const sdk = await this.sdk();
    const res = await this.send(new sdk.ListObjectsV2Command({
      Bucket: this.config.bucket,
      Prefix: prefix,
      MaxKeys: 1,
    })) as ListResponseLike;
    return (res?.Contents ?? []).length > 0;
  }

  private async getObject(key: string, maxBytes: number): Promise<{ text: string; versionId?: string; etag?: string } | null> {
    const sdk = await this.sdk();
    let res: GetResponseLike;
    try {
      res = await this.send(new sdk.GetObjectCommand({
        Bucket: this.config.bucket,
        Key: key,
      })) as GetResponseLike;
    } catch (err) {
      const status = sdkStatus(err);
      if (status === 404) return null;
      throw new StoreCorruptionError(`s3 collector read failed (${status ?? 'unknown status'})`);
    }
    if (typeof res?.ContentLength === 'number' && res.ContentLength > maxBytes) {
      throw new StoreLimitError('stored object exceeds read limit');
    }
    const text = await readBody(res?.Body, maxBytes);
    return {
      text,
      ...(typeof res?.VersionId === 'string' ? { versionId: res.VersionId } : {}),
      ...(typeof res?.ETag === 'string' ? { etag: res.ETag } : {}),
    };
  }

  private async putIfAbsent(
    key: string,
    body: string,
    contentType = 'application/json',
  ): Promise<{ created: boolean; versionId?: string; etag?: string }> {
    const sdk = await this.sdk();
    const now = this.now();
    try {
      const res = await this.send(new sdk.PutObjectCommand({
        Bucket: this.config.bucket,
        Key: key,
        Body: body,
        ContentType: contentType,
        ServerSideEncryption: 'AES256',
        IfNoneMatch: '*',
        ObjectLockMode: this.config.objectLockMode === 'compliance' ? 'COMPLIANCE' : 'GOVERNANCE',
        ObjectLockRetainUntilDate: new Date(now.getTime() + this.config.retentionDays * 86_400_000),
      })) as PutResponseLike;
      return {
        created: true,
        ...(typeof res?.VersionId === 'string' ? { versionId: res.VersionId } : {}),
        ...(typeof res?.ETag === 'string' ? { etag: res.ETag } : {}),
      };
    } catch (err) {
      const status = sdkStatus(err);
      if (status === 412 || status === 409) return { created: false };
      throw new Error(`s3 collector write failed (${status ?? 'unknown status'})`);
    }
  }

  private parseEntriesText(text: string): AuditExportEntry[] {
    const out: AuditExportEntry[] = [];
    for (const line of text.split('\n')) {
      if (line === '') continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        throw new StoreCorruptionError('stored entries object is not valid JSONL');
      }
      const entry = parseAuditEntry(parsed);
      if (!entry) throw new StoreCorruptionError('stored entries object contains a malformed entry');
      out.push(entry);
    }
    if (out.length === 0) throw new StoreCorruptionError('stored entries batch is empty');
    return out;
  }

  private parseReceiptText(text: string): CollectorReceipt {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new StoreCorruptionError('stored receipt is not valid JSON');
    }
    const receipt = parseCollectorReceipt(parsed);
    if (!receipt) throw new StoreCorruptionError('stored receipt is malformed');
    return receipt;
  }

  private parseArtifactText(text: string): CheckpointArtifact {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new StoreCorruptionError('stored checkpoint is not valid JSON');
    }
    const checkpoint = parseCheckpointArtifact(parsed);
    if (!checkpoint) throw new StoreCorruptionError('stored checkpoint is malformed');
    return checkpoint;
  }

  private async entriesDescriptors(chainId: string): Promise<EntriesDescriptor[]> {
    const entriesPrefix = `${this.chainBase(chainId)}entries/`;
    const keys = await this.listKeys(entriesPrefix);
    const out: EntriesDescriptor[] = [];
    for (const key of keys) {
      const name = key.slice(key.lastIndexOf('/') + 1);
      const m = ENTRY_FILE.exec(name);
      if (!m) throw new StoreCorruptionError('unexpected object in entries prefix');
      const firstSeq = Number(m[1]);
      const lastSeq = Number(m[2]);
      if (!Number.isSafeInteger(firstSeq) || !Number.isSafeInteger(lastSeq) || lastSeq < firstSeq) {
        throw new StoreCorruptionError('invalid entries object filename range');
      }
      out.push({ firstSeq, lastSeq, headHash: m[3]!, key });
    }
    out.sort((a, b) => a.firstSeq - b.firstSeq || a.lastSeq - b.lastSeq || a.key.localeCompare(b.key));
    return out;
  }

  private async checkpointDescriptors(chainId: string): Promise<CheckpointDescriptor[]> {
    const cpPrefix = `${this.chainBase(chainId)}checkpoints/`;
    const keys = await this.listKeys(cpPrefix);
    const out: CheckpointDescriptor[] = [];
    for (const key of keys) {
      const name = key.slice(key.lastIndexOf('/') + 1);
      const m = CHECKPOINT_FILE.exec(name);
      if (!m) throw new StoreCorruptionError('unexpected object in checkpoints prefix');
      const checkpointSeq = Number(m[1]);
      if (!Number.isSafeInteger(checkpointSeq) || checkpointSeq < 1) {
        throw new StoreCorruptionError('invalid checkpoint object filename sequence');
      }
      out.push({ checkpointSeq, checkpointId: m[2]!, key });
    }
    out.sort((a, b) => a.checkpointSeq - b.checkpointSeq || a.key.localeCompare(b.key));
    return out;
  }

  private receiptKeyEntries(chainId: string, firstSeq: number, lastSeq: number, headHash: string): string {
    return `${this.chainBase(chainId)}receipts/entries-${padSeq(firstSeq)}-${padSeq(lastSeq)}-${headHash}.json`;
  }

  private receiptKeyCheckpoint(chainId: string, seq: number, checkpointId: string): string {
    return `${this.chainBase(chainId)}receipts/checkpoint-${padSeq(seq)}-${checkpointId}.json`;
  }

  private async readReceiptKey(key: string): Promise<CollectorReceipt | null> {
    const obj = await this.getObject(key, MAX_RECEIPT_BYTES);
    if (!obj) return null;
    return this.parseReceiptText(obj.text);
  }

  private async writeOrReadReceipt(
    key: string,
    makeReceipt: () => CollectorReceipt,
  ): Promise<CollectorReceipt> {
    const existing = await this.readReceiptKey(key);
    if (existing) return existing;
    const receipt = makeReceipt();
    const put = await this.putIfAbsent(key, `${JSON.stringify(receipt)}\n`);
    if (put.created) return receipt;
    const raced = await this.readReceiptKey(key);
    if (!raced) throw new StoreConflictError('receipt object appeared concurrently without readable content');
    return raced;
  }

  private async readEntriesObject(chainId: string, desc: EntriesDescriptor): Promise<StoredEntriesBatch> {
    const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
    if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
    const entries = this.parseEntriesText(obj.text);
    const first = entries[0]!;
    const last = entries[entries.length - 1]!;
    if (first.seq !== desc.firstSeq || last.seq !== desc.lastSeq || last.entryHash !== desc.headHash) {
      throw new StoreCorruptionError('stored entries batch does not match its object key metadata');
    }
    const receipt = await this.readReceiptKey(this.receiptKeyEntries(chainId, desc.firstSeq, desc.lastSeq, desc.headHash));
    return {
      firstSeq: desc.firstSeq,
      lastSeq: desc.lastSeq,
      headHash: desc.headHash,
      entries,
      receipt,
    };
  }

  private async readCheckpointObject(desc: CheckpointDescriptor): Promise<CheckpointArtifact> {
    const obj = await this.getObject(desc.key, MAX_CHECKPOINT_BYTES);
    if (!obj) throw new StoreCorruptionError('stored checkpoint object disappeared');
    const checkpoint = this.parseArtifactText(obj.text);
    if (checkpoint.checkpointSeq !== desc.checkpointSeq || checkpoint.checkpointId !== desc.checkpointId) {
      throw new StoreCorruptionError('stored checkpoint does not match its object key metadata');
    }
    return checkpoint;
  }

  async listChains(): Promise<string[]> {
    const keys = await this.listKeys(this.rootPrefix());
    const chains = new Set<string>();
    for (const key of keys) {
      const rest = key.slice(this.rootPrefix().length);
      const idx = rest.indexOf('/');
      if (idx <= 0) continue;
      const candidate = rest.slice(0, idx);
      if (safeChainId(candidate)) chains.add(candidate);
    }
    return [...chains].sort();
  }

  async chainExists(chainId: string): Promise<boolean> {
    if (!safeChainId(chainId)) return false;
    return this.hasAnyKey(`${this.rootPrefix()}${chainId}/`);
  }

  async getEntriesHead(chainId: string): Promise<ChainEntriesHead | null> {
    const descs = await this.entriesDescriptors(chainId);
    if (descs.length === 0) return null;
    const last = descs[descs.length - 1]!;
    const receipt = await this.readReceiptKey(this.receiptKeyEntries(chainId, last.firstSeq, last.lastSeq, last.headHash));
    let rowCount = receipt?.rowCount;
    if (rowCount === undefined) {
      rowCount = 0;
      for (const desc of descs) {
        const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
        if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
        rowCount += this.parseEntriesText(obj.text).length;
        if (rowCount > 10_000_000) throw new StoreLimitError('stored chain exceeds supported row bound');
      }
    }
    return {
      rowCount,
      lastSeq: last.lastSeq,
      firstSeq: descs[0]!.firstSeq,
      headHash: last.headHash,
      receipt,
    };
  }

  async getEntriesBatch(chainId: string, firstSeq: number, lastSeq: number, headHash: string): Promise<StoredEntriesBatch | null> {
    const key = `${this.chainBase(chainId)}entries/${padSeq(firstSeq)}-${padSeq(lastSeq)}-${headHash}.ndjson`;
    const obj = await this.getObject(key, MAX_ENTRY_BYTES);
    if (!obj) return null;
    return this.readEntriesObject(chainId, { firstSeq, lastSeq, headHash, key });
  }

  async findOverlappingBatch(chainId: string, firstSeq: number, lastSeq: number): Promise<{ firstSeq: number; lastSeq: number; headHash: string } | null> {
    for (const desc of await this.entriesDescriptors(chainId)) {
      if (desc.firstSeq <= lastSeq && desc.lastSeq >= firstSeq) {
        return { firstSeq: desc.firstSeq, lastSeq: desc.lastSeq, headHash: desc.headHash };
      }
    }
    return null;
  }

  private async rowsThroughSeq(chainId: string, lastSeq: number): Promise<number> {
    let total = 0;
    for (const desc of await this.entriesDescriptors(chainId)) {
      if (desc.lastSeq > lastSeq) break;
      const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
      if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
      total += this.parseEntriesText(obj.text).length;
    }
    return total;
  }

  async listEntries(chainId: string, afterSeq: number, limit: number): Promise<PaginatedEntries> {
    const out: AuditExportEntry[] = [];
    for (const desc of await this.entriesDescriptors(chainId)) {
      if (desc.lastSeq <= afterSeq) continue;
      const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
      if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
      const entries = this.parseEntriesText(obj.text);
      for (const entry of entries) {
        if (entry.seq <= afterSeq) continue;
        if (out.length >= limit) return { entries: out, hasMore: true };
        out.push(entry);
      }
    }
    return { entries: out, hasMore: false };
  }

  async appendEntries(
    chainId: string,
    batch: AuditBatchEnvelope,
    makeReceipt: ReceiptFactory,
  ): Promise<{ receipt: CollectorReceipt; duplicate: boolean }> {
    const key = `${this.chainBase(chainId)}entries/${padSeq(batch.firstSeq)}-${padSeq(batch.lastSeq)}-${batch.lastEntryHash}.ndjson`;
    const existing = await this.getObject(key, MAX_ENTRY_BYTES);
    if (existing) {
      if (canonical(this.parseEntriesText(existing.text)) !== canonical(batch.entries)) {
        throw new StoreConflictError('stored entries batch conflicts with retry content');
      }
      const total = await this.rowsThroughSeq(chainId, batch.lastSeq) || batch.entries.length;
      const storage = this.storage(key, existing.versionId, existing.etag);
      const receipt = await this.writeOrReadReceipt(
        this.receiptKeyEntries(chainId, batch.firstSeq, batch.lastSeq, batch.lastEntryHash),
        () => makeReceipt(storage, new Date().toISOString(), total),
      );
      return { receipt, duplicate: true };
    }
    const overlap = await this.findOverlappingBatch(chainId, batch.firstSeq, batch.lastSeq);
    if (overlap) {
      throw new StoreConflictError(`entries range overlaps stored batch ${overlap.firstSeq}-${overlap.lastSeq}`);
    }
    const head = await this.getEntriesHead(chainId);
    if (head && batch.firstSeq <= head.lastSeq) {
      throw new StoreConflictError('entries batch overlaps or rewinds stored head');
    }
    const totalRowCount = (head?.rowCount ?? 0) + batch.entries.length;
    const body = batch.entries.map((e) => JSON.stringify(e)).join('\n') + '\n';
    const put = await this.putIfAbsent(key, body, 'application/x-ndjson');
    if (!put.created) {
      const raced = await this.getObject(key, MAX_ENTRY_BYTES);
      if (!raced || canonical(this.parseEntriesText(raced.text)) !== canonical(batch.entries)) {
        throw new StoreConflictError('stored entries batch conflicts with concurrent write');
      }
    }
    const storage = this.storage(key, put.versionId, put.etag);
    const receipt = await this.writeOrReadReceipt(
      this.receiptKeyEntries(chainId, batch.firstSeq, batch.lastSeq, batch.lastEntryHash),
      () => makeReceipt(storage, new Date().toISOString(), totalRowCount),
    );
    return { receipt, duplicate: !put.created };
  }

  async listCheckpoints(chainId: string, afterSeq: number, limit: number): Promise<PaginatedCheckpoints> {
    const out: CheckpointArtifact[] = [];
    for (const desc of await this.checkpointDescriptors(chainId)) {
      if (desc.checkpointSeq <= afterSeq) continue;
      if (out.length >= limit) return { checkpoints: out, hasMore: true };
      out.push(await this.readCheckpointObject(desc));
    }
    return { checkpoints: out, hasMore: false };
  }

  async getLatestCheckpoint(chainId: string): Promise<StoredCheckpoint | null> {
    const descs = await this.checkpointDescriptors(chainId);
    if (descs.length === 0) return null;
    const desc = descs[descs.length - 1]!;
    return {
      checkpoint: await this.readCheckpointObject(desc),
      receipt: await this.readReceiptKey(this.receiptKeyCheckpoint(chainId, desc.checkpointSeq, desc.checkpointId)),
    };
  }

  async getCheckpoint(chainId: string, checkpointId: string): Promise<StoredCheckpoint | null> {
    if (!SAFE_ID.test(checkpointId)) return null;
    const desc = (await this.checkpointDescriptors(chainId)).find((d) => d.checkpointId === checkpointId);
    if (!desc) return null;
    return {
      checkpoint: await this.readCheckpointObject(desc),
      receipt: await this.readReceiptKey(this.receiptKeyCheckpoint(chainId, desc.checkpointSeq, desc.checkpointId)),
    };
  }

  async appendCheckpoint(
    chainId: string,
    checkpoint: CheckpointArtifact,
    makeReceipt: ReceiptFactory,
  ): Promise<{ receipt: CollectorReceipt; duplicate: boolean }> {
    const normalized = normalizeCheckpointArtifact(checkpoint);
    const key = `${this.chainBase(chainId)}checkpoints/${padSeq(checkpoint.checkpointSeq)}-${checkpoint.checkpointId}.json`;
    const existing = await this.getObject(key, MAX_CHECKPOINT_BYTES);
    if (existing) {
      const parsed = this.parseArtifactText(existing.text);
      if (canonical(normalizeCheckpointArtifact(parsed)) !== canonical(normalized)) {
        throw new StoreConflictError('stored checkpoint conflicts with retry content');
      }
      const storage = this.storage(key, existing.versionId, existing.etag);
      const receipt = await this.writeOrReadReceipt(
        this.receiptKeyCheckpoint(chainId, checkpoint.checkpointSeq, checkpoint.checkpointId),
        () => makeReceipt(storage, new Date().toISOString(), checkpoint.rowCount),
      );
      return { receipt, duplicate: true };
    }
    const latest = await this.getLatestCheckpoint(chainId);
    if (latest) {
      const latestSeq = latest.checkpoint.checkpointSeq;
      if (checkpoint.checkpointSeq <= latestSeq) {
        throw new StoreConflictError('checkpoint sequence is older than stored history');
      }
      if (checkpoint.checkpointSeq !== latestSeq + 1) {
        throw new StoreConflictError(`checkpoint sequence gap: expected ${latestSeq + 1}`);
      }
    }
    const put = await this.putIfAbsent(key, `${JSON.stringify(normalized)}\n`);
    if (!put.created) {
      const raced = await this.getObject(key, MAX_CHECKPOINT_BYTES);
      if (!raced || canonical(normalizeCheckpointArtifact(this.parseArtifactText(raced.text))) !== canonical(normalized)) {
        throw new StoreConflictError('stored checkpoint conflicts with concurrent write');
      }
    }
    const storage = this.storage(key, put.versionId, put.etag);
    const receipt = await this.writeOrReadReceipt(
      this.receiptKeyCheckpoint(chainId, checkpoint.checkpointSeq, checkpoint.checkpointId),
      () => makeReceipt(storage, new Date().toISOString(), checkpoint.rowCount),
    );
    return { receipt, duplicate: !put.created };
  }

  async checkpointMatchesEntries(
    chainId: string,
    headSeq: number,
    rowCount: number,
    headHash: string,
  ): Promise<{ ok: boolean; reason?: string }> {
    let count = 0;
    for (const desc of await this.entriesDescriptors(chainId)) {
      if (desc.firstSeq > headSeq) break;
      const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
      if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
      const entries = this.parseEntriesText(obj.text);
      for (const entry of entries) {
        if (entry.seq > headSeq) {
          return { ok: false, reason: 'checkpoint headSeq does not match a collected entry boundary' };
        }
        count++;
        if (entry.seq === headSeq) {
          if (count !== rowCount) return { ok: false, reason: 'checkpoint rowCount does not match collected prefix' };
          if (entry.entryHash !== headHash) return { ok: false, reason: 'checkpoint headHash does not match collected entry' };
          return { ok: true };
        }
      }
    }
    return { ok: false, reason: 'checkpoint entries have not been collected yet' };
  }

  async listAllEntries(chainId: string, maxRows: number): Promise<AuditExportEntry[]> {
    const out: AuditExportEntry[] = [];
    for (const desc of await this.entriesDescriptors(chainId)) {
      const obj = await this.getObject(desc.key, MAX_ENTRY_BYTES);
      if (!obj) throw new StoreCorruptionError('stored entries object disappeared');
      const entries = this.parseEntriesText(obj.text);
      if (out.length + entries.length > maxRows) {
        throw new StoreLimitError(`stored chain exceeds the ${maxRows}-row export limit`);
      }
      out.push(...entries);
    }
    return out;
  }

  async listAllCheckpoints(chainId: string, maxCheckpoints: number): Promise<CheckpointArtifact[]> {
    const descs = await this.checkpointDescriptors(chainId);
    if (descs.length > maxCheckpoints) {
      throw new StoreLimitError(`stored checkpoint history exceeds the ${maxCheckpoints}-checkpoint limit`);
    }
    const out: CheckpointArtifact[] = [];
    for (const desc of descs) out.push(await this.readCheckpointObject(desc));
    return out;
  }

  async listAllReceipts(chainId: string, maxReceipts: number): Promise<CollectorReceipt[]> {
    const keys = await this.listKeys(`${this.chainBase(chainId)}receipts/`);
    if (keys.length > maxReceipts) {
      throw new StoreLimitError(`stored receipts exceed the ${maxReceipts}-receipt limit`);
    }
    const out: CollectorReceipt[] = [];
    for (const key of keys) {
      const obj = await this.getObject(key, MAX_RECEIPT_BYTES);
      if (!obj) continue;
      out.push(this.parseReceiptText(obj.text));
    }
    return out;
  }
}

