/**
 * Directory-backed append-only collector store.
 *
 * Files are written once via temp-file + fsync + exclusive hardlink, then
 * directory-fsynced. Existing objects are never overwritten or deleted;
 * identical retries are idempotent and conflicting ranges return 409.
 * Symlinks/non-regular paths are refused. A directory on the same host or
 * account is not an independent trust boundary; mount it on separate WORM
 * storage for real protection.
 */
import {
  closeSync, constants, fsyncSync, fstatSync, linkSync, lstatSync, mkdirSync,
  openSync, readFileSync, readdirSync, unlinkSync, writeSync,
} from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import type { Stats } from 'node:fs';
import { canonical } from '../audit/core.js';
import {
  parseAuditEntry, parseCheckpointArtifact, parseCollectorReceipt, safeChainId,
} from '../audit/protocol.js';
import {
  normalizeCheckpointArtifact,
} from '../audit/protocol.js';
import type {
  AuditBatchEnvelope, AuditExportEntry, CheckpointArtifact, CollectorReceipt,
  StorageRef,
} from '../audit/protocol.js';
import {
  StoreConflictError, StoreCorruptionError, StoreLimitError,
} from './store.js';
import type {
  ChainEntriesHead, CollectorStore, PaginatedCheckpoints, PaginatedEntries,
  ReceiptFactory, StoredCheckpoint, StoredEntriesBatch,
} from './store.js';

const MAX_ENTRY_FILE_BYTES = 64 * 1024 * 1024;
const MAX_CHECKPOINT_FILE_BYTES = 1024 * 1024;
const MAX_RECEIPT_FILE_BYTES = 64 * 1024;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const ENTRY_FILE = /^(\d+)-(\d+)-([0-9a-f]{64})\.ndjson$/;
const CHECKPOINT_FILE = /^(\d+)-([A-Za-z0-9_-]+)\.json$/;

interface EntriesDescriptor {
  firstSeq: number;
  lastSeq: number;
  headHash: string;
  path: string;
  name: string;
}

interface CheckpointDescriptor {
  checkpointSeq: number;
  checkpointId: string;
  path: string;
  name: string;
}

function padSeq(n: number): string {
  return String(n).padStart(12, '0');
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

export class DirCollectorStore implements CollectorStore {
  readonly backend = 'dir' as const;
  readonly uri: string;
  private readonly root: string;

  constructor(dir: string) {
    this.root = resolve(dir);
    this.uri = this.root;
    this.ensureRoot();
  }

  private ensureRoot(): void {
    if (!lstatExists(this.root)) {
      mkdirSync(this.root, { recursive: true, mode: 0o700 });
    }
    this.assertRealDir(this.root, 'collector root');
  }

  private assertRealDir(path: string, label: string): void {
    let st: Stats;
    try {
      st = lstatSync(path);
    } catch {
      throw new StoreCorruptionError(`${label} is missing`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new StoreCorruptionError(`${label} must be a real directory (symlinks are refused)`);
    }
  }

  private ensureSubdir(path: string, label: string): void {
    try {
      this.assertRealDir(path, label);
      return;
    } catch (err) {
      if (!(err instanceof StoreCorruptionError) || lstatExists(path)) throw err;
    }
    mkdirSync(path, { mode: 0o700 });
    this.assertRealDir(path, label);
  }

  private assertExistingRealDir(path: string, label: string): void {
    if (!lstatExists(path)) return;
    this.assertRealDir(path, label);
  }

  private chainPaths(chainId: string, create: boolean): {
    chainDir: string; entriesDir: string; checkpointsDir: string; receiptsDir: string;
  } {
    if (!safeChainId(chainId)) throw new StoreConflictError('chainId is not path-safe');
    const chainDir = join(this.root, chainId);
    if (create) {
      this.ensureSubdir(chainDir, 'chain directory');
      const entriesDir = join(chainDir, 'entries');
      const checkpointsDir = join(chainDir, 'checkpoints');
      const receiptsDir = join(chainDir, 'receipts');
      this.ensureSubdir(entriesDir, 'entries directory');
      this.ensureSubdir(checkpointsDir, 'checkpoints directory');
      this.ensureSubdir(receiptsDir, 'receipts directory');
      return { chainDir, entriesDir, checkpointsDir, receiptsDir };
    }
    const entriesDir = join(chainDir, 'entries');
    const checkpointsDir = join(chainDir, 'checkpoints');
    const receiptsDir = join(chainDir, 'receipts');
    this.assertExistingRealDir(chainDir, 'chain directory');
    this.assertExistingRealDir(entriesDir, 'entries directory');
    this.assertExistingRealDir(checkpointsDir, 'checkpoints directory');
    this.assertExistingRealDir(receiptsDir, 'receipts directory');
    return { chainDir, entriesDir, checkpointsDir, receiptsDir };
  }

  private readBounded(path: string, maxBytes: number): Buffer {
    let st: Stats;
    try {
      st = lstatSync(path);
    } catch (err) {
      if (isErrno(err, 'ENOENT')) throw err;
      throw new StoreCorruptionError('stored file is unreadable');
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new StoreCorruptionError('stored path must be a regular file (symlinks are refused)');
    }
    if (st.size > maxBytes) throw new StoreLimitError('stored file exceeds read limit');
    const nofollow = constants.O_NOFOLLOW ?? 0;
    let fd: number;
    try {
      fd = openSync(path, constants.O_RDONLY | nofollow);
    } catch {
      throw new StoreCorruptionError('stored file could not be opened safely');
    }
    try {
      const fst = fstatSync(fd);
      if (!fst.isFile() || fst.size > maxBytes) throw new StoreCorruptionError('stored path changed while reading');
      return readFileSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  private fsyncDir(dir: string): void {
    let fd: number | undefined;
    try {
      fd = openSync(dir, constants.O_RDONLY);
      fsyncSync(fd);
    } catch {
      // Some filesystems/OSes do not support directory fsync; file fsync
      // still ran before the atomic link.
    } finally {
      if (fd !== undefined) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  /** Atomically create a final path without overwriting; false means it existed. */
  private writeExclusive(finalPath: string, data: string, dir: string): boolean {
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
      this.fsyncDir(dir);
      return true;
    } finally {
      if (fd !== undefined) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
      try { unlinkSync(temp); } catch { /* temp may already be gone */ }
    }
  }

  private entryDescriptors(entriesDir: string): EntriesDescriptor[] {
    let names: string[];
    try {
      names = readdirSync(entriesDir);
    } catch (err) {
      if (isErrno(err, 'ENOENT')) return [];
      throw err;
    }
    const out: EntriesDescriptor[] = [];
    for (const name of names) {
      const m = ENTRY_FILE.exec(name);
      if (!m) {
        if (name.startsWith('.tmp-')) continue;
        throw new StoreCorruptionError('unexpected file in entries directory');
      }
      const firstSeq = Number(m[1]);
      const lastSeq = Number(m[2]);
      if (!Number.isSafeInteger(firstSeq) || !Number.isSafeInteger(lastSeq) || lastSeq < firstSeq) {
        throw new StoreCorruptionError('invalid entries filename range');
      }
      out.push({ firstSeq, lastSeq, headHash: m[3]!, path: join(entriesDir, name), name });
    }
    out.sort((a, b) => a.firstSeq - b.firstSeq || a.lastSeq - b.lastSeq || a.name.localeCompare(b.name));
    return out;
  }

  private checkpointDescriptors(checkpointsDir: string): CheckpointDescriptor[] {
    let names: string[];
    try {
      names = readdirSync(checkpointsDir);
    } catch (err) {
      if (isErrno(err, 'ENOENT')) return [];
      throw err;
    }
    const out: CheckpointDescriptor[] = [];
    for (const name of names) {
      const m = CHECKPOINT_FILE.exec(name);
      if (!m) {
        if (name.startsWith('.tmp-')) continue;
        throw new StoreCorruptionError('unexpected file in checkpoints directory');
      }
      const checkpointSeq = Number(m[1]);
      if (!Number.isSafeInteger(checkpointSeq) || checkpointSeq < 1) {
        throw new StoreCorruptionError('invalid checkpoint filename sequence');
      }
      out.push({ checkpointSeq, checkpointId: m[2]!, path: join(checkpointsDir, name), name });
    }
    out.sort((a, b) => a.checkpointSeq - b.checkpointSeq || a.name.localeCompare(b.name));
    return out;
  }

  private parseEntriesFile(path: string): AuditExportEntry[] {
    const raw = this.readBounded(path, MAX_ENTRY_FILE_BYTES).toString('utf8');
    const lines = raw.split('\n');
    const out: AuditExportEntry[] = [];
    for (const line of lines) {
      if (line === '') continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        throw new StoreCorruptionError('stored entries file is not valid JSONL');
      }
      const entry = parseAuditEntry(parsed);
      if (!entry) throw new StoreCorruptionError('stored entries file contains a malformed entry');
      out.push(entry);
    }
    if (out.length === 0) throw new StoreCorruptionError('stored entries batch is empty');
    return out;
  }

  private readEntriesDescriptor(desc: EntriesDescriptor): StoredEntriesBatch {
    const entries = this.parseEntriesFile(desc.path);
    const first = entries[0]!;
    const last = entries[entries.length - 1]!;
    if (first.seq !== desc.firstSeq || last.seq !== desc.lastSeq || last.entryHash !== desc.headHash) {
      throw new StoreCorruptionError('stored entries batch does not match its filename metadata');
    }
    const receipt = this.readReceipt(desc.firstSeq, desc.lastSeq, desc.headHash, this.chainPathsForDescriptor(desc).receiptsDir);
    return {
      firstSeq: desc.firstSeq,
      lastSeq: desc.lastSeq,
      headHash: desc.headHash,
      entries,
      receipt,
    };
  }

  private chainPathsForDescriptor(desc: EntriesDescriptor): { receiptsDir: string } {
    return { receiptsDir: join(dirname(dirname(desc.path)), 'receipts') };
  }

  private receiptPathForEntries(receiptsDir: string, firstSeq: number, lastSeq: number, headHash: string): string {
    return join(receiptsDir, `entries-${padSeq(firstSeq)}-${padSeq(lastSeq)}-${headHash}.json`);
  }

  private receiptPathForCheckpoint(receiptsDir: string, seq: number, checkpointId: string): string {
    return join(receiptsDir, `checkpoint-${padSeq(seq)}-${checkpointId}.json`);
  }

  private parseReceiptFile(path: string): CollectorReceipt {
    const raw = this.readBounded(path, MAX_RECEIPT_FILE_BYTES).toString('utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new StoreCorruptionError('stored receipt is not valid JSON');
    }
    const receipt = parseCollectorReceipt(parsed);
    if (!receipt) throw new StoreCorruptionError('stored receipt is malformed');
    return receipt;
  }

  private readReceipt(firstSeq: number, lastSeq: number, headHash: string, receiptsDir: string): CollectorReceipt | null {
    const path = this.receiptPathForEntries(receiptsDir, firstSeq, lastSeq, headHash);
    if (!lstatExists(path)) return null;
    return this.parseReceiptFile(path);
  }

  private writeOrReadReceipt(
    path: string,
    makeReceipt: () => CollectorReceipt,
  ): CollectorReceipt {
    if (lstatExists(path)) return this.parseReceiptFile(path);
    const receipt = makeReceipt();
    const created = this.writeExclusive(path, JSON.stringify(receipt) + '\n', dirname(path));
    if (!created) return this.parseReceiptFile(path);
    return receipt;
  }

  async listChains(): Promise<string[]> {
    const out: string[] = [];
    for (const name of readdirSync(this.root)) {
      if (name.startsWith('.')) continue;
      if (!safeChainId(name)) continue;
      const st = lstatSync(join(this.root, name));
      if (st.isSymbolicLink()) throw new StoreCorruptionError('symlinked chain directory refused');
      if (st.isDirectory()) out.push(name);
    }
    return out.sort();
  }

  async chainExists(chainId: string): Promise<boolean> {
    if (!safeChainId(chainId)) return false;
    const path = join(this.root, chainId);
    try {
      const st = lstatSync(path);
      if (st.isSymbolicLink()) throw new StoreCorruptionError('symlinked chain directory refused');
      return st.isDirectory();
    } catch (err) {
      if (isErrno(err, 'ENOENT')) return false;
      throw err;
    }
  }

  async getEntriesHead(chainId: string): Promise<ChainEntriesHead | null> {
    const { entriesDir, receiptsDir } = this.chainPaths(chainId, false);
    const descs = this.entryDescriptors(entriesDir);
    if (descs.length === 0) return null;
    const last = descs[descs.length - 1]!;
    const receipt = this.readReceipt(last.firstSeq, last.lastSeq, last.headHash, receiptsDir);
    let rowCount = receipt?.rowCount;
    if (rowCount === undefined) {
      rowCount = 0;
      for (const d of descs) {
        const entries = this.parseEntriesFile(d.path);
        rowCount += entries.length;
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
    const { entriesDir } = this.chainPaths(chainId, false);
    const name = `${padSeq(firstSeq)}-${padSeq(lastSeq)}-${headHash}.ndjson`;
    const path = join(entriesDir, name);
    if (!lstatExists(path)) return null;
    const desc: EntriesDescriptor = { firstSeq, lastSeq, headHash, path, name };
    const batch = this.readEntriesDescriptor(desc);
    return batch;
  }

  async findOverlappingBatch(chainId: string, firstSeq: number, lastSeq: number): Promise<{ firstSeq: number; lastSeq: number; headHash: string } | null> {
    const { entriesDir } = this.chainPaths(chainId, false);
    for (const desc of this.entryDescriptors(entriesDir)) {
      if (desc.firstSeq <= lastSeq && desc.lastSeq >= firstSeq) {
        return { firstSeq: desc.firstSeq, lastSeq: desc.lastSeq, headHash: desc.headHash };
      }
    }
    return null;
  }

  async listEntries(chainId: string, afterSeq: number, limit: number): Promise<PaginatedEntries> {
    const { entriesDir } = this.chainPaths(chainId, false);
    const out: AuditExportEntry[] = [];
    for (const desc of this.entryDescriptors(entriesDir)) {
      if (desc.lastSeq <= afterSeq) continue;
      const entries = this.parseEntriesFile(desc.path);
      for (const entry of entries) {
        if (entry.seq <= afterSeq) continue;
        if (out.length >= limit) return { entries: out, hasMore: true };
        out.push(entry);
      }
    }
    return { entries: out, hasMore: false };
  }

  private rowsThroughSeq(entriesDir: string, lastSeq: number): number {
    let total = 0;
    for (const desc of this.entryDescriptors(entriesDir)) {
      if (desc.lastSeq > lastSeq) break;
      total += this.parseEntriesFile(desc.path).length;
    }
    return total;
  }

  async appendEntries(
    chainId: string,
    batch: AuditBatchEnvelope,
    makeReceipt: ReceiptFactory,
  ): Promise<{ receipt: CollectorReceipt; duplicate: boolean }> {
    const { entriesDir, receiptsDir } = this.chainPaths(chainId, true);
    const existingPath = join(entriesDir, `${padSeq(batch.firstSeq)}-${padSeq(batch.lastSeq)}-${batch.lastEntryHash}.ndjson`);
    if (lstatExists(existingPath)) {
      const desc: EntriesDescriptor = {
        firstSeq: batch.firstSeq, lastSeq: batch.lastSeq, headHash: batch.lastEntryHash,
        path: existingPath, name: existingPath.slice(existingPath.lastIndexOf('/') + 1),
      };
      if (canonical(this.parseEntriesFile(existingPath)) !== canonical(batch.entries)) {
        throw new StoreConflictError('stored entries batch conflicts with retry content');
      }
      const total = this.rowsThroughSeq(entriesDir, batch.lastSeq) || batch.entries.length;
      const storage: StorageRef = { backend: 'dir', uri: existingPath };
      const receiptPath = this.receiptPathForEntries(receiptsDir, batch.firstSeq, batch.lastSeq, batch.lastEntryHash);
      const receipt = this.writeOrReadReceipt(receiptPath, () =>
        makeReceipt(storage, new Date().toISOString(), total));
      void desc;
      return { receipt, duplicate: true };
    }
    const overlap = await this.findOverlappingBatch(chainId, batch.firstSeq, batch.lastSeq);
    if (overlap) {
      throw new StoreConflictError(`entries range overlaps stored batch ${overlap.firstSeq}-${overlap.lastSeq}`);
    }
    const head = await this.getEntriesHead(chainId);
    if (head && batch.firstSeq !== head.lastSeq + 1) {
      throw new StoreConflictError(`entries batch must continue at sequence ${head.lastSeq + 1}`);
    }
    const totalRowCount = (head?.rowCount ?? 0) + batch.entries.length;
    const data = batch.entries.map((e) => JSON.stringify(e)).join('\n') + '\n';
    const created = this.writeExclusive(existingPath, data, entriesDir);
    if (!created) {
      if (canonical(this.parseEntriesFile(existingPath)) !== canonical(batch.entries)) {
        throw new StoreConflictError('stored entries batch conflicts with concurrent write');
      }
    }
    const storage: StorageRef = { backend: 'dir', uri: existingPath };
    const receiptPath = this.receiptPathForEntries(receiptsDir, batch.firstSeq, batch.lastSeq, batch.lastEntryHash);
    const receipt = this.writeOrReadReceipt(receiptPath, () =>
      makeReceipt(storage, new Date().toISOString(), totalRowCount));
    return { receipt, duplicate: !created };
  }

  async listCheckpoints(chainId: string, afterSeq: number, limit: number): Promise<PaginatedCheckpoints> {
    const { checkpointsDir } = this.chainPaths(chainId, false);
    const out: CheckpointArtifact[] = [];
    for (const desc of this.checkpointDescriptors(checkpointsDir)) {
      if (desc.checkpointSeq <= afterSeq) continue;
      if (out.length >= limit) return { checkpoints: out, hasMore: true };
      out.push(this.readCheckpointDescriptor(desc));
    }
    return { checkpoints: out, hasMore: false };
  }

  private readCheckpointDescriptor(desc: CheckpointDescriptor): CheckpointArtifact {
    const raw = this.readBounded(desc.path, MAX_CHECKPOINT_FILE_BYTES).toString('utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new StoreCorruptionError('stored checkpoint is not valid JSON');
    }
    const checkpoint = parseCheckpointArtifact(parsed);
    if (!checkpoint || checkpoint.checkpointSeq !== desc.checkpointSeq ||
        checkpoint.checkpointId !== desc.checkpointId) {
      throw new StoreCorruptionError('stored checkpoint does not match its filename metadata');
    }
    return checkpoint;
  }

  private readCheckpointReceipt(desc: CheckpointDescriptor, receiptsDir: string): CollectorReceipt | null {
    const path = this.receiptPathForCheckpoint(receiptsDir, desc.checkpointSeq, desc.checkpointId);
    if (!lstatExists(path)) return null;
    return this.parseReceiptFile(path);
  }

  async getLatestCheckpoint(chainId: string): Promise<StoredCheckpoint | null> {
    const { checkpointsDir, receiptsDir } = this.chainPaths(chainId, false);
    const descs = this.checkpointDescriptors(checkpointsDir);
    if (descs.length === 0) return null;
    const desc = descs[descs.length - 1]!;
    return {
      checkpoint: this.readCheckpointDescriptor(desc),
      receipt: this.readCheckpointReceipt(desc, receiptsDir),
    };
  }

  async getCheckpoint(chainId: string, checkpointId: string): Promise<StoredCheckpoint | null> {
    if (!SAFE_ID.test(checkpointId)) return null;
    const { checkpointsDir, receiptsDir } = this.chainPaths(chainId, false);
    const desc = this.checkpointDescriptors(checkpointsDir).find((d) => d.checkpointId === checkpointId);
    if (!desc) return null;
    return {
      checkpoint: this.readCheckpointDescriptor(desc),
      receipt: this.readCheckpointReceipt(desc, receiptsDir),
    };
  }

  async checkpointMatchesEntries(
    chainId: string,
    headSeq: number,
    rowCount: number,
    headHash: string,
  ): Promise<{ ok: boolean; reason?: string }> {
    const { entriesDir } = this.chainPaths(chainId, false);
    let count = 0;
    for (const desc of this.entryDescriptors(entriesDir)) {
      if (desc.firstSeq > headSeq) break;
      const entries = this.parseEntriesFile(desc.path);
      for (const entry of entries) {
        if (entry.seq > headSeq) {
          return count === rowCount && entry.seq > headSeq
            ? { ok: false, reason: 'checkpoint headSeq does not match a collected entry boundary' }
            : { ok: false, reason: 'checkpoint head does not match collected entries' };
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

  async appendCheckpoint(
    chainId: string,
    checkpoint: CheckpointArtifact,
    makeReceipt: ReceiptFactory,
  ): Promise<{ receipt: CollectorReceipt; duplicate: boolean }> {
    const { checkpointsDir, receiptsDir } = this.chainPaths(chainId, true);
    const normalized = normalizeCheckpointArtifact(checkpoint);
    const path = join(checkpointsDir, `${padSeq(checkpoint.checkpointSeq)}-${checkpoint.checkpointId}.json`);
    const storage: StorageRef = { backend: 'dir', uri: path };
    const receiptPath = this.receiptPathForCheckpoint(receiptsDir, checkpoint.checkpointSeq, checkpoint.checkpointId);
    if (lstatExists(path)) {
      const existing = this.readCheckpointDescriptor({
        checkpointSeq: checkpoint.checkpointSeq,
        checkpointId: checkpoint.checkpointId,
        path,
        name: path.slice(path.lastIndexOf('/') + 1),
      });
      if (canonical(normalizeCheckpointArtifact(existing)) !== canonical(normalized)) {
        throw new StoreConflictError('stored checkpoint conflicts with retry content');
      }
      const receipt = this.writeOrReadReceipt(receiptPath, () =>
        makeReceipt(storage, new Date().toISOString(), checkpoint.rowCount));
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
    const created = this.writeExclusive(path, JSON.stringify(normalized) + '\n', checkpointsDir);
    if (!created) {
      const existing = this.readCheckpointDescriptor({
        checkpointSeq: checkpoint.checkpointSeq,
        checkpointId: checkpoint.checkpointId,
        path,
        name: path.slice(path.lastIndexOf('/') + 1),
      });
      if (canonical(normalizeCheckpointArtifact(existing)) !== canonical(normalized)) {
        throw new StoreConflictError('stored checkpoint conflicts with concurrent write');
      }
    }
    const receipt = this.writeOrReadReceipt(receiptPath, () =>
      makeReceipt(storage, new Date().toISOString(), checkpoint.rowCount));
    return { receipt, duplicate: !created };
  }

  async listAllEntries(chainId: string, maxRows: number): Promise<AuditExportEntry[]> {
    const { entriesDir } = this.chainPaths(chainId, false);
    const out: AuditExportEntry[] = [];
    for (const desc of this.entryDescriptors(entriesDir)) {
      const entries = this.parseEntriesFile(desc.path);
      if (out.length + entries.length > maxRows) {
        throw new StoreLimitError(`stored chain exceeds the ${maxRows}-row export limit`);
      }
      out.push(...entries);
    }
    return out;
  }

  async listAllCheckpoints(chainId: string, maxCheckpoints: number): Promise<CheckpointArtifact[]> {
    const { checkpointsDir } = this.chainPaths(chainId, false);
    const descs = this.checkpointDescriptors(checkpointsDir);
    if (descs.length > maxCheckpoints) {
      throw new StoreLimitError(`stored checkpoint history exceeds the ${maxCheckpoints}-checkpoint limit`);
    }
    return descs.map((d) => this.readCheckpointDescriptor(d));
  }

  async listAllReceipts(chainId: string, maxReceipts: number): Promise<CollectorReceipt[]> {
    const { receiptsDir } = this.chainPaths(chainId, false);
    let names: string[];
    try {
      names = readdirSync(receiptsDir).filter((n) => !n.startsWith('.')).sort();
    } catch (err) {
      if (isErrno(err, 'ENOENT')) return [];
      throw err;
    }
    if (names.length > maxReceipts) {
      throw new StoreLimitError(`stored receipts exceed the ${maxReceipts}-receipt limit`);
    }
    return names.map((name) => this.parseReceiptFile(join(receiptsDir, name)));
  }
}
