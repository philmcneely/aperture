/**
 * External checkpoint sinks (S3 Object Lock and write-once directory) for the
 * server anchor worker. Both publish the same deterministic signed checkpoint
 * artifact keyed by chainId/checkpoint sequence/id, never overwrite, and never
 * expose delete operations. A directory on the same host/account is not an
 * independent trust boundary; rely on a separate WORM mount or S3 Object Lock
 * (and IAM without DeleteObject) for real protection.
 */
import {
  closeSync, constants, fsyncSync, linkSync, lstatSync, mkdirSync, openSync,
  readFileSync, unlinkSync, writeSync,
} from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { canonical, sha256Hex } from '../core.js';
import {
  normalizeCheckpointArtifact, parseCheckpointArtifact, safeChainId,
  ANCHOR_RECEIPT_FORMAT,
} from '../protocol.js';
import type { AnchorReceiptRecord, CheckpointArtifact, StorageRef } from '../protocol.js';
import type { S3SinkConfig } from './config.js';
import type { S3Client, PutObjectCommand, GetObjectCommand } from '@aws-sdk/client-s3';

export { ANCHOR_RECEIPT_FORMAT } from '../protocol.js';
export type { AnchorReceiptRecord } from '../protocol.js';

export interface PublishedAnchor {
  storage: StorageRef;
  receipt: AnchorReceiptRecord;
}

const SAFE_CHECKPOINT_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const MAX_ARTIFACT_BYTES = 1024 * 1024;

function padSeq(n: number): string {
  return String(n).padStart(12, '0');
}

function safePrefix(prefix: string): string {
  const trimmed = prefix.replace(/^\/+|\/+$/g, '');
  if (trimmed === '') return '';
  for (const segment of trimmed.split('/')) {
    if (segment === '' || segment === '.' || segment === '..' || !/^[A-Za-z0-9._-]+$/.test(segment)) {
      throw new Error('anchor sink prefix is not path-safe');
    }
  }
  return trimmed;
}

export function checkpointArtifactKey(prefix: string, chainId: string, artifact: CheckpointArtifact): string {
  if (!safeChainId(chainId)) throw new Error('chainId is not path-safe');
  if (!SAFE_CHECKPOINT_ID.test(artifact.checkpointId)) throw new Error('checkpointId is not path-safe');
  if (!Number.isInteger(artifact.checkpointSeq) || artifact.checkpointSeq < 1) {
    throw new Error('checkpointSeq must be a positive integer');
  }
  const safe = safePrefix(prefix);
  const name = `${padSeq(artifact.checkpointSeq)}-${artifact.checkpointId}.json`;
  return safe ? `${safe}/${chainId}/checkpoints/${name}` : `${chainId}/checkpoints/${name}`;
}

export function checkpointArtifactBody(artifact: CheckpointArtifact): string {
  return `${JSON.stringify(normalizeCheckpointArtifact(artifact))}\n`;
}

export function makeAnchorReceipt(
  sinkId: string,
  chainId: string,
  artifact: CheckpointArtifact,
  storage: StorageRef,
  storedAt: string,
): AnchorReceiptRecord {
  return {
    format: ANCHOR_RECEIPT_FORMAT,
    sinkId,
    chainId,
    checkpointId: artifact.checkpointId,
    checkpointSeq: artifact.checkpointSeq,
    headHash: artifact.headHash,
    rowCount: artifact.rowCount,
    storedAt,
    storage,
    artifactSha256: sha256Hex(canonical(normalizeCheckpointArtifact(artifact))),
  };
}

function isErrno(err: unknown, code: string): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === code;
}

function lstatExists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (err) {
    if (isErrno(err, 'ENOENT')) return false;
    throw err;
  }
}

function assertRealDir(path: string): void {
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error('anchor sink directory must be a real directory (symlinks refused)');
  }
}

function ensureDirNoSymlink(path: string): void {
  if (lstatExists(path)) {
    assertRealDir(path);
    return;
  }
  mkdirSync(path, { mode: 0o700 });
  assertRealDir(path);
}

function readExistingArtifact(path: string): CheckpointArtifact {
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('existing anchor artifact must be a regular file');
  }
  if (st.size > MAX_ARTIFACT_BYTES) throw new Error('existing anchor artifact exceeds size limit');
  const raw = readFileSync(path, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('existing anchor artifact is not valid JSON');
  }
  const parsedCheckpoint = parseCheckpointArtifact(parsed);
  if (!parsedCheckpoint) throw new Error('existing anchor artifact is malformed');
  return normalizeCheckpointArtifact(parsedCheckpoint);
}

function fsyncDir(dir: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dir, constants.O_RDONLY);
    fsyncSync(fd);
  } catch {
    // Ignore filesystems without directory fsync; file fsync still ran.
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function writeExclusive(finalPath: string, data: string, dir: string): boolean {
  const temp = join(dir, `.tmp-${process.pid}-${randomBytes(8).toString('hex')}`);
  const buf = Buffer.from(data, 'utf8');
  let fd: number | undefined;
  try {
    fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    let offset = 0;
    while (offset < buf.length) {
      offset += writeSync(fd, buf, offset, buf.length - offset);
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    try {
      linkSync(temp, finalPath);
    } catch (err) {
      if (isErrno(err, 'EEXIST')) return false;
      throw err;
    }
    fsyncDir(dir);
    return true;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    try { unlinkSync(temp); } catch { /* temp may be gone */ }
  }
}

export class DirectoryAnchorSink {
  private readonly root: string;
  private readonly sinkId: string;
  private readonly now: () => Date;

  constructor(opts: { dir: string; sinkId?: string; now?: () => Date }) {
    this.root = resolve(opts.dir);
    this.sinkId = opts.sinkId ?? 'directory';
    this.now = opts.now ?? (() => new Date());
    if (lstatExists(this.root)) assertRealDir(this.root);
  }

  async publishCheckpoint(chainId: string, artifact: CheckpointArtifact): Promise<PublishedAnchor> {
    const normalized = normalizeCheckpointArtifact(artifact);
    const key = checkpointArtifactKey('', chainId, normalized);
    const finalPath = join(this.root, key);
    ensureDirNoSymlink(this.root);
    const chainDir = dirname(dirname(finalPath));
    ensureDirNoSymlink(chainDir);
    const checkpointsDir = dirname(finalPath);
    ensureDirNoSymlink(checkpointsDir);
    const body = checkpointArtifactBody(normalized);
    if (lstatExists(finalPath)) {
      const existing = readExistingArtifact(finalPath);
      if (canonical(existing) !== canonical(normalized)) {
        throw new Error('anchor sink conflict: existing checkpoint object differs');
      }
    } else {
      const created = writeExclusive(finalPath, body, checkpointsDir);
      if (!created) {
        const existing = readExistingArtifact(finalPath);
        if (canonical(existing) !== canonical(normalized)) {
          throw new Error('anchor sink conflict: existing checkpoint object differs');
        }
      }
    }
    const storage: StorageRef = { backend: 'dir', uri: finalPath };
    const storedAt = this.now().toISOString();
    return {
      storage,
      receipt: makeAnchorReceipt(this.sinkId, chainId, normalized, storage, storedAt),
    };
  }
}

interface S3Sender {
  send(command: unknown): Promise<unknown>;
}

type S3Sdk = {
  S3Client: typeof S3Client;
  PutObjectCommand: typeof PutObjectCommand;
  GetObjectCommand: typeof GetObjectCommand;
};

interface PutResponseLike {
  VersionId?: string;
  ETag?: string;
}

interface GetResponseLike {
  VersionId?: string;
  ETag?: string;
  Body?: {
    transformToString?: (encoding?: string) => Promise<string>;
    [Symbol.asyncIterator]?: () => AsyncIterator<Uint8Array | string>;
  };
}

function sdkStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const rec = err as { $metadata?: { httpStatusCode?: number }; name?: string; Code?: string };
  if (rec.name === 'PreconditionFailed' || rec.Code === 'PreconditionFailed') return 412;
  return rec.$metadata?.httpStatusCode;
}

async function bodyText(body: unknown): Promise<string> {
  if (!body || typeof body !== 'object') return '';
  const rec = body as GetResponseLike['Body'];
  if (rec && typeof rec.transformToString === 'function') {
    return rec.transformToString('utf8');
  }
  if (rec && typeof rec[Symbol.asyncIterator] === 'function') {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of rec as AsyncIterable<Uint8Array | string>) {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_ARTIFACT_BYTES) throw new Error('anchor object exceeds size limit');
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  return '';
}

export class S3AnchorSink {
  private readonly config: S3SinkConfig;
  private readonly sinkId: string;
  private readonly now: () => Date;
  private readonly injectedClient?: S3Sender;
  private sdkPromise?: Promise<S3Sdk>;
  private clientPromise?: Promise<S3Sender>;

  constructor(opts: { config: S3SinkConfig; client?: S3Sender; now?: () => Date }) {
    this.config = opts.config;
    this.sinkId = opts.config.sinkId;
    this.now = opts.now ?? (() => new Date());
    this.injectedClient = opts.client;
  }

  private sdk(): Promise<S3Sdk> {
    if (!this.sdkPromise) this.sdkPromise = import('@aws-sdk/client-s3');
    return this.sdkPromise;
  }

  private async client(): Promise<S3Sender> {
    if (this.injectedClient) return this.injectedClient;
    if (this.clientPromise) return this.clientPromise;
    this.clientPromise = this.sdk().then((sdk) => new sdk.S3Client({
      region: this.config.region,
      ...(this.config.endpoint ? { endpoint: this.config.endpoint, forcePathStyle: true } : {}),
    }) as unknown as S3Sender);
    return this.clientPromise;
  }

  async publishCheckpoint(chainId: string, artifact: CheckpointArtifact): Promise<PublishedAnchor> {
    const normalized = normalizeCheckpointArtifact(artifact);
    const key = checkpointArtifactKey(this.config.prefix, chainId, normalized);
    const body = checkpointArtifactBody(normalized);
    const sdk = await this.sdk();
    const client = await this.client();
    const now = this.now();
    const uri = `s3://${this.config.bucket}/${key}`;
    let storage: StorageRef = { backend: 's3', uri };
    try {
      const res = await client.send(new sdk.PutObjectCommand({
        Bucket: this.config.bucket,
        Key: key,
        Body: body,
        ContentType: 'application/json',
        ServerSideEncryption: 'AES256',
        IfNoneMatch: '*',
        ObjectLockMode: this.config.objectLockMode === 'compliance' ? 'COMPLIANCE' : 'GOVERNANCE',
        ObjectLockRetainUntilDate: new Date(now.getTime() + this.config.retentionDays * 86_400_000),
      })) as PutResponseLike;
      if (typeof res?.VersionId === 'string' && res.VersionId !== '') {
        storage = { ...storage, versionId: res.VersionId };
      }
      if (typeof res?.ETag === 'string' && res.ETag !== '') {
        storage = { ...storage, etag: res.ETag };
      }
    } catch (err) {
      const status = sdkStatus(err);
      if (status !== 412 && status !== 409) {
        throw new Error(`s3 anchor publish failed (${status ?? 'unknown status'})`);
      }
      const existingRes = await client.send(new sdk.GetObjectCommand({
        Bucket: this.config.bucket,
        Key: key,
      })) as GetResponseLike;
      const text = await bodyText(existingRes?.Body);
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error('existing s3 anchor object is not valid JSON');
      }
      const existing = parseCheckpointArtifact(parsed);
      if (!existing || canonical(normalizeCheckpointArtifact(existing)) !== canonical(normalized)) {
        throw new Error('anchor sink conflict: existing checkpoint object differs');
      }
      if (typeof existingRes?.VersionId === 'string' && existingRes.VersionId !== '') {
        storage = { ...storage, versionId: existingRes.VersionId };
      }
      if (typeof existingRes?.ETag === 'string' && existingRes.ETag !== '') {
        storage = { ...storage, etag: existingRes.ETag };
      }
    }
    const storedAt = now.toISOString();
    return {
      storage,
      receipt: makeAnchorReceipt(this.sinkId, chainId, normalized, storage, storedAt),
    };
  }
}
