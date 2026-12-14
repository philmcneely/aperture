/**
 * Retention — bounded storage growth (plan: retention job).
 *
 * Policy: raw action events and turns age out; sessions, findings,
 * audit log, and the batch ledger are kept (findings/audit are evidence;
 * sessions are small). Retention is configurable, runs on a schedule,
 * and reports what it pruned — silent deletion is not acceptable for a
 * security tool, so every run writes an audit row.
 */
import { sql } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import type { Db } from '../db/client.js';
import { actionEvents, turns } from '../db/schema.js';
import { policyDecisions } from '../db/schema3.js';
import { appendAudit } from '../audit/chain.js';

export interface RetentionConfig {
  actionDays: number; // default 90
  turnDays: number; // default 90
  decisionDays: number; // default 30 (observe projections are transient)
}

export const DEFAULT_RETENTION: RetentionConfig = { actionDays: 90, turnDays: 90, decisionDays: 30 };

export interface RetentionStats {
  actionsPruned: number;
  turnsPruned: number;
  decisionsPruned: number;
}

export async function runRetention(db: Db, cfg: RetentionConfig = DEFAULT_RETENTION): Promise<RetentionStats> {
  const stats: RetentionStats = { actionsPruned: 0, turnsPruned: 0, decisionsPruned: 0 };
  // Raw sql`` params bypass Drizzle's timestamp mapping — pass ISO strings.
  const cutoff = (days: number): string => new Date(Date.now() - days * 86_400_000).toISOString();

  const a = await db.delete(actionEvents).where(sql`${actionEvents.ts} < ${cutoff(cfg.actionDays)}`).returning({ id: actionEvents.id });
  stats.actionsPruned = a.length;
  const t = await db.delete(turns).where(sql`${turns.ts} < ${cutoff(cfg.turnDays)}`).returning({ id: turns.id });
  stats.turnsPruned = t.length;
  const d = await db.delete(policyDecisions).where(sql`${policyDecisions.ts} < ${cutoff(cfg.decisionDays)}`).returning({ id: policyDecisions.id });
  stats.decisionsPruned = d.length;

  if (stats.actionsPruned + stats.turnsPruned + stats.decisionsPruned > 0) {
    await appendAudit(db, {
      id: randomUUID(), actor: 'system', action: 'retention.run', target: 'db',
      detail: { ...stats, config: cfg },
    });
  }
  return stats;
}
