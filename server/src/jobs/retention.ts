/**
 * Retention — bounded storage growth (plan: retention job).
 *
 * Policy: raw action events, turns, transient policy decisions, derived
 * indicators, and the ingest batch ledger age out; sessions, findings,
 * audit log, and governance records are kept (findings/audit are evidence;
 * sessions are small). Retention is configurable (defaults + env), runs on
 * a schedule, deletes in bounded batches to avoid long locks/memory spikes,
 * and reports what it pruned — silent deletion is not acceptable for a
 * security tool, so every run writes an audit row.
 */
import { inArray, sql } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import type { AnyPgTable, PgColumn, PgTable } from 'drizzle-orm/pg-core';
import type { Db } from '../db/client.js';
import { actionEvents, turns, ingestBatches } from '../db/schema.js';
import { policyDecisions } from '../db/schema3.js';
import { indicators } from '../db/schema13.js';
import { appendAudit } from '../audit/chain.js';

export interface RetentionConfig {
  actionDays: number; // default 90
  turnDays: number; // default 90
  decisionDays: number; // default 30 (observe projections are transient)
  indicatorDays?: number; // default 90 (derived indicators are rebuildable)
  batchDays?: number; // default 180 (ingest dedup ledger window)
}

export const DEFAULT_RETENTION: Required<RetentionConfig> = {
  actionDays: 90,
  turnDays: 90,
  decisionDays: 30,
  indicatorDays: 90,
  batchDays: 180,
};

export interface RetentionOptions {
  /** Delete batch size per statement (default 500, max 5000). */
  batchSize?: number;
  /** Per-table row cap per invocation (default 50_000, max 1_000_000). */
  maxRowsPerTable?: number;
  /** Clock override for deterministic tests. */
  nowMs?: number;
}

export interface RetentionStats {
  actionsPruned: number;
  turnsPruned: number;
  decisionsPruned: number;
  indicatorsPruned: number;
  batchesPruned: number;
  /** Tables that hit maxRowsPerTable and have more aged rows remaining. */
  truncatedTables: string[];
}

function envDay(env: Record<string, string | undefined>, key: string, def: number): number {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(Math.trunc(n), 1), 3650);
}

function envBounded(env: Record<string, string | undefined>, key: string, def: number, min: number, max: number): number {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(Math.trunc(n), min), max);
}

/** Parse retention windows from APERTURE_RETENTION_* env vars. */
export function retentionConfigFromEnv(env: Record<string, string | undefined> = process.env): Required<RetentionConfig> {
  return {
    actionDays: envDay(env, 'APERTURE_RETENTION_ACTION_DAYS', DEFAULT_RETENTION.actionDays),
    turnDays: envDay(env, 'APERTURE_RETENTION_TURN_DAYS', DEFAULT_RETENTION.turnDays),
    decisionDays: envDay(env, 'APERTURE_RETENTION_DECISION_DAYS', DEFAULT_RETENTION.decisionDays),
    indicatorDays: envDay(env, 'APERTURE_RETENTION_INDICATOR_DAYS', DEFAULT_RETENTION.indicatorDays),
    batchDays: envDay(env, 'APERTURE_RETENTION_BATCH_DAYS', DEFAULT_RETENTION.batchDays),
  };
}

/** Parse bounded retention execution options from env. */
export function retentionOptionsFromEnv(env: Record<string, string | undefined> = process.env): RetentionOptions {
  return {
    batchSize: envBounded(env, 'APERTURE_RETENTION_BATCH_SIZE', 500, 1, 5000),
    maxRowsPerTable: envBounded(env, 'APERTURE_RETENTION_MAX_ROWS_PER_TABLE', 50_000, 1, 1_000_000),
  };
}

interface PruneResult {
  deleted: number;
  capped: boolean;
}

async function pruneBatched<T extends PgTable>(
  db: Db,
  table: T,
  idCol: PgColumn,
  tsCol: PgColumn,
  cutoffISO: string,
  batchSize: number,
  maxRows: number,
): Promise<PruneResult> {
  let deleted = 0;
  while (deleted < maxRows) {
    const limit = Math.min(batchSize, maxRows - deleted);
    const rows = await db.select({ id: idCol }).from(table as AnyPgTable)
      .where(sql`${tsCol} < ${cutoffISO}`)
      .orderBy(tsCol)
      .limit(limit);
    if (rows.length === 0) return { deleted, capped: false };
    const ids = rows.map((row) => String((row as { id: unknown }).id));
    const removed = await db.delete(table as AnyPgTable).where(inArray(idCol, ids)).returning({ id: idCol });
    deleted += removed.length;
    if (rows.length < limit) return { deleted, capped: false };
  }
  const remaining = await db.select({ id: idCol }).from(table as AnyPgTable)
    .where(sql`${tsCol} < ${cutoffISO}`)
    .limit(1);
  return { deleted, capped: remaining.length > 0 };
}

export async function runRetention(
  db: Db,
  cfg: RetentionConfig = DEFAULT_RETENTION,
  opts: RetentionOptions = {},
): Promise<RetentionStats> {
  const effective: Required<RetentionConfig> = {
    ...DEFAULT_RETENTION,
    ...cfg,
    actionDays: cfg.actionDays ?? DEFAULT_RETENTION.actionDays,
    turnDays: cfg.turnDays ?? DEFAULT_RETENTION.turnDays,
    decisionDays: cfg.decisionDays ?? DEFAULT_RETENTION.decisionDays,
    indicatorDays: cfg.indicatorDays ?? DEFAULT_RETENTION.indicatorDays,
    batchDays: cfg.batchDays ?? DEFAULT_RETENTION.batchDays,
  };
  const batchSize = Math.min(Math.max(Math.trunc(opts.batchSize ?? 500), 1), 5000);
  const maxRows = Math.min(Math.max(Math.trunc(opts.maxRowsPerTable ?? 50_000), 1), 1_000_000);
  const nowMs = opts.nowMs ?? Date.now();
  const cutoff = (days: number): string => new Date(nowMs - days * 86_400_000).toISOString();

  const actions = await pruneBatched(
    db, actionEvents, actionEvents.id, actionEvents.ts,
    cutoff(effective.actionDays), batchSize, maxRows,
  );
  const turnResult = await pruneBatched(
    db, turns, turns.id, turns.ts,
    cutoff(effective.turnDays), batchSize, maxRows,
  );
  const decisions = await pruneBatched(
    db, policyDecisions, policyDecisions.id, policyDecisions.ts,
    cutoff(effective.decisionDays), batchSize, maxRows,
  );
  const indicatorResult = await pruneBatched(
    db, indicators, indicators.id, indicators.lastSeenAt,
    cutoff(effective.indicatorDays), batchSize, maxRows,
  );
  const batchResult = await pruneBatched(
    db, ingestBatches, ingestBatches.batchId, ingestBatches.receivedAt,
    cutoff(effective.batchDays), batchSize, maxRows,
  );

  const stats: RetentionStats = {
    actionsPruned: actions.deleted,
    turnsPruned: turnResult.deleted,
    decisionsPruned: decisions.deleted,
    indicatorsPruned: indicatorResult.deleted,
    batchesPruned: batchResult.deleted,
    truncatedTables: [],
  };
  if (actions.capped) stats.truncatedTables.push('action_events');
  if (turnResult.capped) stats.truncatedTables.push('turns');
  if (decisions.capped) stats.truncatedTables.push('policy_decisions');
  if (indicatorResult.capped) stats.truncatedTables.push('indicators');
  if (batchResult.capped) stats.truncatedTables.push('ingest_batches');

  const total = stats.actionsPruned + stats.turnsPruned + stats.decisionsPruned +
    stats.indicatorsPruned + stats.batchesPruned;
  if (total > 0) {
    await appendAudit(db, {
      id: randomUUID(), actor: 'system', action: 'retention.run', target: 'db',
      detail: { ...stats, config: effective, execution: { batchSize, maxRowsPerTable: maxRows } },
    });
  }
  return stats;
}
