/**
 * External audit anchoring worker: creates v2 checkpoints, streams signed
 * audit entry batches and pending v2 checkpoints to the standalone collector,
 * persists immutable delivery receipts + cursors, and retries with bounded
 * exponential backoff/jitter. Never mutates audit_log/audit_checkpoints.
 *
 * Cursor advancement is receipt-gated: a collector receipt is verified and
 * stored in audit_anchor_deliveries before the cursor moves. Replaying after
 * a crash is safe because collector acceptance is idempotent.
 */
import { and, asc, eq, gt, isNotNull } from 'drizzle-orm';
import type { Db } from '../../db/client.js';
import { auditLog } from '../../db/schema2.js';
import { auditCheckpoints } from '../../db/schema9.js';
import { auditAnchorCursors, auditAnchorDeliveries } from '../../db/schema19.js';
import { signPublicKey } from '../../crypto/sign.js';
import { GENESIS, sha256Hex, auditKeyFingerprint } from '../core.js';
import {
  AUDIT_CHECKPOINT_FORMAT, signAuditBatch, verifyAuditEntryLink,
} from '../protocol.js';
import type {
  AuditExportEntry, CheckpointArtifact, CollectorReceipt,
} from '../protocol.js';
import { checkpointChain, getAuditChainId } from '../chain.js';
import type { Logger } from '../../observability/logger.js';
import type { AnchorSinkConfig, AuditAnchorConfig, CollectorSinkConfig } from './config.js';
import { CollectorClient, CollectorDeliveryError } from './collector-client.js';
import { DirectoryAnchorSink, S3AnchorSink } from './sinks.js';
import type { PublishedAnchor } from './sinks.js';


const WORKER_LOCK = 7241902;
const DEFAULT_MAX_BATCHES = 100;
const DEFAULT_MAX_CHECKPOINTS = 100;
const DEFAULT_MAX_CHECKPOINT_ROWS = 5000;
const DEFAULT_BACKOFF_BASE_MS = 5_000;
const DEFAULT_BACKOFF_MAX_MS = 10 * 60_000;

interface Reserved {
  (strings: TemplateStringsArray, ...values: unknown[]): Promise<unknown[]> & { values?: unknown };
  <T>(strings: TemplateStringsArray, ...values: unknown[]): Promise<T>;
  release: () => void;
}

type FetchLike = ConstructorParameters<typeof CollectorClient>[0]['fetchImpl'];

export interface AnchorWorkerOptions {
  db: Db;
  signingSeed?: Uint8Array;
  config: AuditAnchorConfig;
  log?: Logger;
  now?: () => number;
  fetchImpl?: FetchLike;
  clientFactory?: (sink: CollectorSinkConfig) => CollectorClient;
  s3Client?: { send(command: unknown): Promise<unknown> };
  maxBatchesPerRun?: number;
  maxCheckpointsPerRun?: number;
  maxCheckpointRows?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
}

export interface AnchorSinkSummary {
  sinkId: string;
  entriesDelivered: number;
  batches: number;
  checkpointsDelivered: number;
  skipped?: 'backoff';
  errors: string[];
}

export interface AnchorRunSummary {
  configured: boolean;
  skipped?: 'locked' | 'no-signing-seed';
  checkpoint?: {
    created: boolean;
    id?: string;
    rows?: number;
    checkpointSeq?: number;
    error?: string;
  };
  sinks: AnchorSinkSummary[];
  errors: string[];
}

function errorMessage(err: unknown): string {
  if (err instanceof CollectorDeliveryError) return err.message.slice(0, 240);
  if (err instanceof Error) return err.message.replace(/[\r\n]+/g, ' ').slice(0, 240);
  return 'anchor operation failed';
}

function deliveryId(parts: string[]): string {
  return 'del_' + sha256Hex(parts.join('|')).slice(0, 32);
}

function toAuditEntry(row: typeof auditLog.$inferSelect): AuditExportEntry | null {
  if (!row.entryHash || !row.prevHash) return null;
  const ts = row.ts instanceof Date ? row.ts.toISOString() : new Date(row.ts).toISOString();
  return {
    seq: row.seq,
    id: row.id,
    ts,
    actor: row.actor,
    action: row.action,
    target: row.target,
    detail: (row.detail ?? null) as Record<string, unknown> | null,
    prevHash: row.prevHash,
    entryHash: row.entryHash,
  };
}

function toCheckpointArtifact(row: typeof auditCheckpoints.$inferSelect): CheckpointArtifact | null {
  if (row.version !== 2 || !row.chainId || row.checkpointSeq == null || row.headSeq == null ||
      !row.keyFingerprint) return null;
  return {
    format: AUDIT_CHECKPOINT_FORMAT,
    version: 2,
    chainId: row.chainId,
    checkpointSeq: row.checkpointSeq,
    checkpointId: row.id,
    headHash: row.headHash,
    headSeq: row.headSeq,
    rowCount: row.rowCount,
    previousCheckpointId: row.previousCheckpointId ?? null,
    previousHeadHash: row.previousHeadHash ?? null,
    previousRowCount: row.previousRowCount ?? null,
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : new Date(row.createdAt).toISOString(),
    keyFingerprint: row.keyFingerprint,
    algorithm: 'ML-DSA-65',
    signature: row.signature,
  };
}

export class AuditAnchorWorker {
  private readonly db: Db;
  private readonly signingSeed?: Uint8Array;
  private readonly config: AuditAnchorConfig;
  private readonly log?: Logger;
  private readonly now: () => number;
  private readonly clients = new Map<string, CollectorClient>();
  private readonly checkpointSinks = new Map<string, DirectoryAnchorSink | S3AnchorSink>();
  private readonly maxBatches: number;
  private readonly maxCheckpoints: number;
  private readonly maxCheckpointRows: number;
  private readonly backoffBaseMs: number;
  private readonly backoffMaxMs: number;
  private readonly serverKeyFingerprint?: string;

  constructor(opts: AnchorWorkerOptions) {
    this.db = opts.db;
    this.signingSeed = opts.signingSeed;
    this.config = opts.config;
    this.log = opts.log;
    this.now = opts.now ?? (() => Date.now());
    this.maxBatches = opts.maxBatchesPerRun ?? DEFAULT_MAX_BATCHES;
    this.maxCheckpoints = opts.maxCheckpointsPerRun ?? DEFAULT_MAX_CHECKPOINTS;
    this.maxCheckpointRows = opts.maxCheckpointRows ?? DEFAULT_MAX_CHECKPOINT_ROWS;
    this.backoffBaseMs = opts.backoffBaseMs ?? DEFAULT_BACKOFF_BASE_MS;
    this.backoffMaxMs = opts.backoffMaxMs ?? DEFAULT_BACKOFF_MAX_MS;
    if (this.signingSeed) {
      this.serverKeyFingerprint = auditKeyFingerprint(signPublicKey(65, this.signingSeed));
    }
    for (const sink of this.config.sinks) {
      if (sink.kind === 'collector') {
        const client = opts.clientFactory?.(sink) ?? new CollectorClient({
          baseUrl: sink.url,
          writeToken: sink.writeToken,
          collectorPublicKey: sink.collectorPublicKey,
          collectorPublicKeys: sink.collectorPublicKeys,
          timeoutMs: sink.timeoutMs,
          ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
        });
        this.clients.set(sink.sinkId, client);
      } else if (sink.kind === 'directory') {
        this.checkpointSinks.set(sink.sinkId, new DirectoryAnchorSink({
          dir: sink.dir, sinkId: sink.sinkId, now: () => new Date(this.now()),
        }));
      } else {
        this.checkpointSinks.set(sink.sinkId, new S3AnchorSink({
          config: sink,
          ...(opts.s3Client ? { client: opts.s3Client } : {}),
          now: () => new Date(this.now()),
        }));
      }
    }
  }

  isConfigured(): boolean {
    return Boolean(this.signingSeed) && this.config.sinks.length > 0;
  }

  configuredSinkIds(): string[] {
    return this.config.sinks.map((s) => s.sinkId);
  }

  private async withWorkerLock<T>(fn: () => Promise<T>, wait = false): Promise<T | null> {
    const client = (this.db as unknown as { $client: { reserve: () => Promise<Reserved> } }).$client;
    const conn = await client.reserve();
    try {
      if (wait) {
        await conn`SELECT pg_advisory_lock(${WORKER_LOCK})`;
      } else {
        const rows = await conn<{ ok: boolean }[]>`SELECT pg_try_advisory_lock(${WORKER_LOCK}) AS ok`;
        if (!rows[0]?.ok) return null;
      }
      try {
        return await fn();
      } finally {
        await conn`SELECT pg_advisory_unlock(${WORKER_LOCK})`;
      }
    } finally {
      conn.release();
    }
  }

  private async ensureCursor(sinkId: string, chainId: string): Promise<typeof auditAnchorCursors.$inferSelect> {
    const [existing] = await this.db.select().from(auditAnchorCursors)
      .where(eq(auditAnchorCursors.sinkId, sinkId)).limit(1);
    if (existing) {
      if (existing.chainId !== chainId) {
        throw new Error('anchor cursor chainId mismatch (database restored or reinitialized?)');
      }
      return existing;
    }
    await this.db.insert(auditAnchorCursors).values({ sinkId, chainId }).onConflictDoNothing();
    const [row] = await this.db.select().from(auditAnchorCursors)
      .where(eq(auditAnchorCursors.sinkId, sinkId)).limit(1);
    if (!row) throw new Error('failed to initialize anchor cursor');
    if (row.chainId !== chainId) {
      throw new Error('anchor cursor chainId mismatch (database restored or reinitialized?)');
    }
    return row;
  }

  private async recordEntriesSuccess(
    sinkId: string,
    chainId: string,
    batch: { firstSeq: number; lastSeq: number; lastEntryHash: string; rowCount: number },
    receipt: CollectorReceipt,
  ): Promise<void> {
    const now = new Date(this.now());
    const id = deliveryId(['entries', sinkId, chainId, String(batch.firstSeq), String(batch.lastSeq), batch.lastEntryHash]);
    await this.db.transaction(async (tx) => {
      await tx.insert(auditAnchorDeliveries).values({
        id,
        sinkId,
        chainId,
        kind: 'entries',
        checkpointId: null,
        firstSeq: batch.firstSeq,
        lastSeq: batch.lastSeq,
        headHash: batch.lastEntryHash,
        rowCount: receipt.rowCount,
        externalRef: receipt.storage.uri,
        receipt: receipt as unknown as Record<string, unknown>,
      }).onConflictDoNothing();
      await tx.insert(auditAnchorCursors).values({
        sinkId,
        chainId,
        lastCollectedSeq: batch.lastSeq,
        lastCollectedHeadHash: batch.lastEntryHash,
        consecutiveFailures: 0,
        lastError: null,
        nextAttemptAt: null,
        updatedAt: now,
      }).onConflictDoUpdate({
        target: auditAnchorCursors.sinkId,
        set: {
          chainId,
          lastCollectedSeq: batch.lastSeq,
          lastCollectedHeadHash: batch.lastEntryHash,
          consecutiveFailures: 0,
          lastError: null,
          nextAttemptAt: null,
          updatedAt: now,
        },
      });
    });
  }

  private async recordCheckpointSuccess(
    sinkId: string,
    chainId: string,
    checkpointId: string,
    headHash: string,
    rowCount: number,
    receipt: Record<string, unknown>,
    externalRef: string,
  ): Promise<void> {
    const now = new Date(this.now());
    const id = deliveryId(['checkpoint', sinkId, chainId, checkpointId]);
    await this.db.transaction(async (tx) => {
      await tx.insert(auditAnchorDeliveries).values({
        id,
        sinkId,
        chainId,
        kind: 'checkpoint',
        checkpointId,
        firstSeq: null,
        lastSeq: null,
        headHash,
        rowCount,
        externalRef,
        receipt,
      }).onConflictDoNothing();
      await tx.insert(auditAnchorCursors).values({
        sinkId,
        chainId,
        lastAnchorCheckpointId: checkpointId,
        consecutiveFailures: 0,
        lastError: null,
        nextAttemptAt: null,
        updatedAt: now,
      }).onConflictDoUpdate({
        target: auditAnchorCursors.sinkId,
        set: {
          chainId,
          lastAnchorCheckpointId: checkpointId,
          consecutiveFailures: 0,
          lastError: null,
          nextAttemptAt: null,
          updatedAt: now,
        },
      });
    });
  }

  private async recordFailure(sinkId: string, chainId: string, message: string): Promise<void> {
    const nowMs = this.now();
    const safeMessage = message.replace(/[\r\n]+/g, ' ').slice(0, 240);
    const [existing] = await this.db.select().from(auditAnchorCursors)
      .where(eq(auditAnchorCursors.sinkId, sinkId)).limit(1);
    const failures = (existing?.consecutiveFailures ?? 0) + 1;
    const exp = Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** Math.min(failures - 1, 20));
    const jitter = 0.5 + Math.random();
    const delay = Math.max(1, Math.min(this.backoffMaxMs, Math.floor(exp * jitter)));
    const nextAttemptAt = new Date(nowMs + delay);
    const updatedAt = new Date(nowMs);
    await this.db.insert(auditAnchorCursors).values({
      sinkId,
      chainId,
      consecutiveFailures: failures,
      lastError: safeMessage,
      nextAttemptAt,
      updatedAt,
    }).onConflictDoUpdate({
      target: auditAnchorCursors.sinkId,
      set: {
        consecutiveFailures: failures,
        lastError: safeMessage,
        nextAttemptAt,
        updatedAt,
      },
    });
  }

  private async syncCollectorSink(
    sink: CollectorSinkConfig,
    chainId: string,
    force: boolean,
  ): Promise<AnchorSinkSummary> {
    const summary: AnchorSinkSummary = {
      sinkId: sink.sinkId,
      entriesDelivered: 0,
      batches: 0,
      checkpointsDelivered: 0,
      errors: [],
    };
    if (!this.signingSeed || !this.serverKeyFingerprint) {
      summary.errors.push('audit signing seed not configured');
      return summary;
    }
    const client = this.clients.get(sink.sinkId);
    if (!client) {
      summary.errors.push('collector client not configured');
      return summary;
    }
    let cursor = await this.ensureCursor(sink.sinkId, chainId);
    const nowMs = this.now();
    if (!force && cursor.nextAttemptAt && cursor.nextAttemptAt.getTime() > nowMs) {
      summary.skipped = 'backoff';
      return summary;
    }

    for (let batchNo = 0; batchNo < this.maxBatches; batchNo++) {
      const rows = await this.db.select().from(auditLog)
        .where(and(
          isNotNull(auditLog.entryHash),
          isNotNull(auditLog.prevHash),
          gt(auditLog.seq, cursor.lastCollectedSeq),
        ))
        .orderBy(asc(auditLog.seq))
        .limit(sink.batchRows);
      if (rows.length === 0) break;
      const entries: AuditExportEntry[] = [];
      for (const row of rows) {
        const entry = toAuditEntry(row);
        if (!entry) throw new Error('audit chain contains an incomplete chained row');
        entries.push(entry);
      }
      const expectedFirstPrev = cursor.lastCollectedSeq === 0
        ? GENESIS
        : cursor.lastCollectedHeadHash;
      if (!expectedFirstPrev) throw new Error('anchor cursor has no collected head hash');
      if (cursor.lastCollectedSeq > 0 && entries[0]!.seq <= cursor.lastCollectedSeq) {
        throw new Error('local audit chain sequence did not advance after collected cursor');
      }
      let prev = expectedFirstPrev;
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i]!;
        if (i > 0 && entry.seq <= entries[i - 1]!.seq) {
          throw new Error('local audit chain sequence order invalid inside batch');
        }
        if (!verifyAuditEntryLink(entry, prev)) {
          throw new Error('local audit chain hash verification failed during anchoring');
        }
        prev = entry.entryHash;
      }
      const first = entries[0]!;
      const last = entries[entries.length - 1]!;
      const batch = signAuditBatch(this.signingSeed, {
        chainId,
        firstSeq: first.seq,
        lastSeq: last.seq,
        firstPrevHash: first.prevHash,
        lastEntryHash: last.entryHash,
        rowCount: entries.length,
        entries,
        serverKeyFingerprint: this.serverKeyFingerprint,
      });
      let receipt: CollectorReceipt;
      let duplicate = false;
      try {
        const result = await client.postEntries(batch);
        receipt = result.receipt;
        duplicate = result.duplicate;
      } catch (err) {
        const message = errorMessage(err);
        await this.recordFailure(sink.sinkId, chainId, message);
        summary.errors.push(message);
        this.log?.warn('audit.anchor_delivery_failed', {
          sinkId: sink.sinkId, kind: 'entries', firstSeq: first.seq, lastSeq: last.seq, error: message,
        });
        return summary;
      }
      await this.recordEntriesSuccess(sink.sinkId, chainId, {
        firstSeq: first.seq,
        lastSeq: last.seq,
        lastEntryHash: last.entryHash,
        rowCount: entries.length,
      }, receipt);
      cursor = {
        ...cursor,
        lastCollectedSeq: last.seq,
        lastCollectedHeadHash: last.entryHash,
        consecutiveFailures: 0,
        lastError: null,
        nextAttemptAt: null,
      };
      summary.entriesDelivered += entries.length;
      summary.batches++;
      this.log?.info('audit.anchor_entries_delivered', {
        sinkId: sink.sinkId, firstSeq: first.seq, lastSeq: last.seq,
        rowCount: entries.length, duplicate,
      });
      if (rows.length < sink.batchRows) {
        // Continue looping so a concurrent writer's later rows can catch up
        // in the same cycle; the next select determines whether anything is left.
        continue;
      }
    }

    const checkpoints = await this.db.select().from(auditCheckpoints)
      .where(and(eq(auditCheckpoints.version, 2), eq(auditCheckpoints.chainId, chainId)))
      .orderBy(asc(auditCheckpoints.checkpointSeq))
      .limit(this.maxCheckpointRows);
    const deliveredRows = await this.db.select({ checkpointId: auditAnchorDeliveries.checkpointId })
      .from(auditAnchorDeliveries)
      .where(and(
        eq(auditAnchorDeliveries.sinkId, sink.sinkId),
        eq(auditAnchorDeliveries.chainId, chainId),
        eq(auditAnchorDeliveries.kind, 'checkpoint'),
      ))
      .limit(this.maxCheckpointRows);
    const delivered = new Set(deliveredRows.map((r) => r.checkpointId).filter((id): id is string => Boolean(id)));
    let deliveredThisRun = 0;
    for (const cp of checkpoints) {
      if (delivered.has(cp.id)) continue;
      const artifact = toCheckpointArtifact(cp);
      if (!artifact) {
        summary.errors.push(`checkpoint ${cp.id} is missing v2 fields`);
        break;
      }
      if (artifact.headSeq > cursor.lastCollectedSeq) break;
      let receipt: CollectorReceipt;
      let duplicate = false;
      try {
        const result = await client.postCheckpoint(artifact);
        receipt = result.receipt;
        duplicate = result.duplicate;
      } catch (err) {
        const message = errorMessage(err);
        await this.recordFailure(sink.sinkId, chainId, message);
        summary.errors.push(message);
        this.log?.warn('audit.anchor_delivery_failed', {
          sinkId: sink.sinkId, kind: 'checkpoint', checkpointId: cp.id, error: message,
        });
        break;
      }
      await this.recordCheckpointSuccess(
        sink.sinkId, chainId, cp.id, receipt.headHash, receipt.rowCount,
        receipt as unknown as Record<string, unknown>, receipt.storage.uri,
      );
      cursor = {
        ...cursor,
        lastAnchorCheckpointId: cp.id,
        consecutiveFailures: 0,
        lastError: null,
        nextAttemptAt: null,
      };
      summary.checkpointsDelivered++;
      deliveredThisRun++;
      this.log?.info('audit.anchor_checkpoint_delivered', {
        sinkId: sink.sinkId, checkpointId: cp.id, checkpointSeq: cp.checkpointSeq, duplicate,
      });
      if (deliveredThisRun >= this.maxCheckpoints) break;
    }
    return summary;
  }

  private async syncCheckpointSink(
    sink: Exclude<AnchorSinkConfig, CollectorSinkConfig>,
    chainId: string,
    force: boolean,
  ): Promise<AnchorSinkSummary> {
    const summary: AnchorSinkSummary = {
      sinkId: sink.sinkId,
      entriesDelivered: 0,
      batches: 0,
      checkpointsDelivered: 0,
      errors: [],
    };
    const emitter = this.checkpointSinks.get(sink.sinkId);
    if (!emitter) {
      summary.errors.push('checkpoint sink not initialized');
      return summary;
    }
    let cursor = await this.ensureCursor(sink.sinkId, chainId);
    const nowMs = this.now();
    if (!force && cursor.nextAttemptAt && cursor.nextAttemptAt.getTime() > nowMs) {
      summary.skipped = 'backoff';
      return summary;
    }
    const checkpoints = await this.db.select().from(auditCheckpoints)
      .where(and(eq(auditCheckpoints.version, 2), eq(auditCheckpoints.chainId, chainId)))
      .orderBy(asc(auditCheckpoints.checkpointSeq))
      .limit(this.maxCheckpointRows);
    const deliveredRows = await this.db.select({ checkpointId: auditAnchorDeliveries.checkpointId })
      .from(auditAnchorDeliveries)
      .where(and(
        eq(auditAnchorDeliveries.sinkId, sink.sinkId),
        eq(auditAnchorDeliveries.chainId, chainId),
        eq(auditAnchorDeliveries.kind, 'checkpoint'),
      ))
      .limit(this.maxCheckpointRows);
    const delivered = new Set(deliveredRows.map((r) => r.checkpointId).filter((id): id is string => Boolean(id)));
    let deliveredThisRun = 0;
    for (const cp of checkpoints) {
      if (delivered.has(cp.id)) continue;
      const artifact = toCheckpointArtifact(cp);
      if (!artifact) {
        summary.errors.push(`checkpoint ${cp.id} is missing v2 fields`);
        break;
      }
      let published: PublishedAnchor;
      try {
        published = await emitter.publishCheckpoint(chainId, artifact);
      } catch (err) {
        const message = errorMessage(err);
        await this.recordFailure(sink.sinkId, chainId, message);
        summary.errors.push(message);
        this.log?.warn('audit.anchor_delivery_failed', {
          sinkId: sink.sinkId, kind: 'checkpoint', checkpointId: cp.id, error: message,
        });
        break;
      }
      await this.recordCheckpointSuccess(
        sink.sinkId, chainId, cp.id, artifact.headHash, artifact.rowCount,
        published.receipt as unknown as Record<string, unknown>, published.storage.uri,
      );
      cursor = {
        ...cursor,
        lastAnchorCheckpointId: cp.id,
        consecutiveFailures: 0,
        lastError: null,
        nextAttemptAt: null,
      };
      summary.checkpointsDelivered++;
      deliveredThisRun++;
      this.log?.info('audit.anchor_checkpoint_delivered', {
        sinkId: sink.sinkId, checkpointId: cp.id, checkpointSeq: cp.checkpointSeq,
      });
      if (deliveredThisRun >= this.maxCheckpoints) break;
    }
    return summary;
  }

  async runOnce(opts: { checkpoint?: boolean; force?: boolean; waitForLock?: boolean } = {}): Promise<AnchorRunSummary> {
    if (!this.signingSeed) {
      return {
        configured: false,
        skipped: 'no-signing-seed',
        sinks: [],
        errors: ['audit signing seed not configured'],
      };
    }
    const locked = await this.withWorkerLock(async (): Promise<AnchorRunSummary> => {
      const summary: AnchorRunSummary = {
        configured: this.config.sinks.length > 0,
        sinks: [],
        errors: [],
      };
      if (opts.checkpoint) {
        try {
          const ckpt = await checkpointChain(this.db, this.signingSeed!);
          if (ckpt) {
            summary.checkpoint = {
              created: true, id: ckpt.id, rows: ckpt.rows, checkpointSeq: ckpt.checkpointSeq,
            };
            this.log?.info('audit.checkpoint_created', {
              checkpointId: ckpt.id, rows: ckpt.rows, checkpointSeq: ckpt.checkpointSeq,
            });
          } else {
            summary.checkpoint = { created: false };
          }
        } catch (err) {
          const message = errorMessage(err);
          summary.checkpoint = { created: false, error: message };
          summary.errors.push(message);
          this.log?.error('audit.checkpoint_failed', { error: message });
        }
      }
      if (this.config.sinks.length === 0) return summary;
      try {
        const chainId = await getAuditChainId(this.db);
        for (const sink of this.config.sinks) {
          try {
            const sinkSummary = sink.kind === 'collector'
              ? await this.syncCollectorSink(sink, chainId, opts.force ?? false)
              : await this.syncCheckpointSink(sink, chainId, opts.force ?? false);
            summary.sinks.push(sinkSummary);
            if (sinkSummary.errors.length > 0) summary.errors.push(...sinkSummary.errors);
          } catch (err) {
            const message = errorMessage(err);
            await this.recordFailure(sink.sinkId, chainId, message);
            summary.sinks.push({
              sinkId: sink.sinkId, entriesDelivered: 0, batches: 0, checkpointsDelivered: 0,
              errors: [message],
            });
            summary.errors.push(message);
            this.log?.warn('audit.anchor_sync_failed', { sinkId: sink.sinkId, error: message });
          }
        }
      } catch (err) {
        const message = errorMessage(err);
        summary.errors.push(message);
        this.log?.error('audit.anchor_run_failed', { error: message });
      }
      return summary;
    }, opts.waitForLock === true);
    if (locked === null) {
      return {
        configured: this.config.sinks.length > 0,
        skipped: 'locked',
        sinks: [],
        errors: [],
      };
    }
    return locked;
  }
}

export interface StartedAnchorWorker {
  worker: AuditAnchorWorker;
  stop: () => void;
}

export function startAuditAnchorWorker(opts: AnchorWorkerOptions): StartedAnchorWorker {
  const worker = new AuditAnchorWorker(opts);
  const timers: ReturnType<typeof setInterval>[] = [];
  const log = opts.log;
  if (worker.isConfigured() || opts.signingSeed) {
    const run = (label: string, checkpoint: boolean): void => {
      void worker.runOnce({ checkpoint, force: false }).then((summary) => {
        if (summary.skipped === 'locked') return;
        const delivered = summary.sinks.reduce(
          (n, s) => n + s.entriesDelivered + s.checkpointsDelivered, 0,
        );
        if (summary.errors.length > 0 || summary.sinks.some((s) => s.errors.length > 0)) {
          log?.warn('audit.anchor_cycle_errors', {
            label, sinkErrors: summary.sinks.reduce((n, s) => n + s.errors.length, 0),
            checkpointError: Boolean(summary.checkpoint?.error),
          });
        } else if (delivered > 0 || summary.checkpoint?.created) {
          log?.info('audit.anchor_cycle', {
            label, delivered, checkpointCreated: summary.checkpoint?.created === true,
          });
        }
      }).catch((err: unknown) => {
        log?.error('audit.anchor_cycle_failed', { label, error: errorMessage(err) });
      });
    };
    // Startup catch-up for pending entries/checkpoints and initial checkpoint.
    run('startup', true);
    timers.push(setInterval(() => run('checkpoint-interval', true), opts.config.checkpointIntervalMs));
    timers.push(setInterval(() => run('sync-interval', false), opts.config.syncIntervalMs));
    for (const timer of timers) timer.unref();
  } else if (opts.config.enabled) {
    log?.warn('audit.anchor_disabled', { reason: 'audit signing seed not configured' });
  }
  return {
    worker,
    stop: () => {
      for (const timer of timers) clearInterval(timer);
      timers.length = 0;
    },
  };
}
