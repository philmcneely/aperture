/**
 * Audit-chain checkpoints (plan E6): periodic ML-DSA-65 signatures over
 * the hash-linked audit log head. Verifiable offline with the committed
 * operational public key.
 */
import { pgTable, text, timestamp, integer, index } from 'drizzle-orm/pg-core';

export const auditCheckpoints = pgTable(
  'audit_checkpoints',
  {
    id: text('id').primaryKey(), // ckpt_<hash(headHash)>
    headHash: text('head_hash').notNull(),
    rowCount: integer('row_count').notNull(),
    signature: text('signature').notNull(), // base64 ML-DSA-65
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('audit_checkpoints_created_idx').on(t.createdAt)],
);
