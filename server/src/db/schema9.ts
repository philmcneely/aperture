/**
 * Audit-chain checkpoints (plan E6): periodic ML-DSA-65 signatures over
 * the hash-linked audit log head. Verifiable offline with the committed
 * operational public key.
 */
import { pgTable, text, timestamp, integer, index, uniqueIndex } from 'drizzle-orm/pg-core';

export const auditCheckpoints = pgTable(
  'audit_checkpoints',
  {
    id: text('id').primaryKey(), // v1: ckpt_<hash(headHash)>; v2: ckpt_<hash(chain|seq|head|rows)>
    headHash: text('head_hash').notNull(),
    rowCount: integer('row_count').notNull(),
    signature: text('signature').notNull(), // base64 ML-DSA-65
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    version: integer('version').notNull().default(1),
    chainId: text('chain_id'),
    checkpointSeq: integer('checkpoint_seq'),
    headSeq: integer('head_seq'),
    previousCheckpointId: text('previous_checkpoint_id'),
    previousHeadHash: text('previous_head_hash'),
    previousRowCount: integer('previous_row_count'),
    keyFingerprint: text('key_fingerprint'),
  },
  (t) => [
    index('audit_checkpoints_created_idx').on(t.createdAt),
    uniqueIndex('audit_checkpoints_chain_seq_uq').on(t.chainId, t.checkpointSeq),
  ],
);
