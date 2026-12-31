/**
 * Append-only collector storage contract. Implementations only expose
 * append/read operations; there is deliberately no update or delete method.
 */
import type {
  AuditBatchEnvelope, AuditExportEntry, CheckpointArtifact, CollectorReceipt,
  StorageBackend, StorageRef,
} from '../audit/protocol.js';
import type { CollectorStoreConfig } from './config.js';

export class StoreConflictError extends Error {
  readonly status = 409;
  constructor(message: string) {
    super(message);
    this.name = 'StoreConflictError';
  }
}

export class StoreLimitError extends Error {
  readonly status = 413;
  constructor(message: string) {
    super(message);
    this.name = 'StoreLimitError';
  }
}

export class StoreCorruptionError extends Error {
  readonly status = 500;
  constructor(message: string) {
    super(message);
    this.name = 'StoreCorruptionError';
  }
}

export interface StoredEntriesBatch {
  firstSeq: number;
  lastSeq: number;
  headHash: string;
  entries: AuditExportEntry[];
  receipt: CollectorReceipt | null;
}

export interface ChainEntriesHead {
  rowCount: number;
  lastSeq: number;
  firstSeq: number;
  headHash: string;
  receipt: CollectorReceipt | null;
}

export interface StoredCheckpoint {
  checkpoint: CheckpointArtifact;
  receipt: CollectorReceipt | null;
}

export interface PaginatedEntries {
  entries: AuditExportEntry[];
  hasMore: boolean;
}

export interface PaginatedCheckpoints {
  checkpoints: CheckpointArtifact[];
  hasMore: boolean;
}

export type ReceiptFactory = (
  storage: StorageRef,
  storedAt: string,
  totalRowCount: number,
) => CollectorReceipt;

export interface CollectorStore {
  readonly backend: StorageBackend;
  readonly uri: string;
  listChains(): Promise<string[]>;
  chainExists(chainId: string): Promise<boolean>;
  getEntriesHead(chainId: string): Promise<ChainEntriesHead | null>;
  getEntriesBatch(chainId: string, firstSeq: number, lastSeq: number, headHash: string): Promise<StoredEntriesBatch | null>;
  findOverlappingBatch(chainId: string, firstSeq: number, lastSeq: number): Promise<{ firstSeq: number; lastSeq: number; headHash: string } | null>;
  listEntries(chainId: string, afterSeq: number, limit: number): Promise<PaginatedEntries>;
  appendEntries(chainId: string, batch: AuditBatchEnvelope, makeReceipt: ReceiptFactory): Promise<{ receipt: CollectorReceipt; duplicate: boolean }>;
  listCheckpoints(chainId: string, afterSeq: number, limit: number): Promise<PaginatedCheckpoints>;
  getLatestCheckpoint(chainId: string): Promise<StoredCheckpoint | null>;
  getCheckpoint(chainId: string, checkpointId: string): Promise<StoredCheckpoint | null>;
  checkpointMatchesEntries(chainId: string, headSeq: number, rowCount: number, headHash: string): Promise<{ ok: boolean; reason?: string }>;
  appendCheckpoint(chainId: string, checkpoint: CheckpointArtifact, makeReceipt: ReceiptFactory): Promise<{ receipt: CollectorReceipt; duplicate: boolean }>;
  listAllEntries(chainId: string, maxRows: number): Promise<AuditExportEntry[]>;
  listAllCheckpoints(chainId: string, maxCheckpoints: number): Promise<CheckpointArtifact[]>;
  listAllReceipts(chainId: string, maxReceipts: number): Promise<CollectorReceipt[]>;
}

export function storeUri(config: CollectorStoreConfig): string {
  if (config.kind === 'dir') return config.dir;
  return `s3://${config.bucket}/${config.prefix}`;
}
