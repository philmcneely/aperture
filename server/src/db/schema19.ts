/**
 * External audit anchoring delivery state (plan: checkpoint anchoring +
 * append-only collector). Operational cursors/status plus immutable delivery
 * receipts; never mutates audit_log/audit_checkpoints.
 */
import {
  pgTable, text, timestamp, integer, jsonb, index, uniqueIndex,
} from 'drizzle-orm/pg-core';

export const auditAnchorCursors = pgTable('audit_anchor_cursors', {
  sinkId: text('sink_id').primaryKey(),
  chainId: text('chain_id').notNull(),
  lastCollectedSeq: integer('last_collected_seq').notNull().default(0),
  lastCollectedHeadHash: text('last_collected_head_hash'),
  lastAnchorCheckpointId: text('last_anchor_checkpoint_id'),
  consecutiveFailures: integer('consecutive_failures').notNull().default(0),
  lastError: text('last_error'),
  nextAttemptAt: timestamp('next_attempt_at', { withTimezone: true }),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const auditAnchorDeliveries = pgTable(
  'audit_anchor_deliveries',
  {
    id: text('id').primaryKey(),
    sinkId: text('sink_id').notNull(),
    chainId: text('chain_id').notNull(),
    kind: text('kind').notNull(), // entries | checkpoint
    checkpointId: text('checkpoint_id'),
    firstSeq: integer('first_seq'),
    lastSeq: integer('last_seq'),
    headHash: text('head_hash').notNull(),
    rowCount: integer('row_count').notNull(),
    externalRef: text('external_ref'),
    receipt: jsonb('receipt').$type<Record<string, unknown>>().notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('audit_anchor_deliveries_sink_chain_idx').on(t.sinkId, t.chainId, t.kind),
    uniqueIndex('audit_anchor_deliveries_unique_idx').on(
      t.sinkId, t.chainId, t.kind, t.checkpointId, t.firstSeq, t.lastSeq, t.headHash,
    ),
  ],
);
