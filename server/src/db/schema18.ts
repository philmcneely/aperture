/**
 * Audit chain identity: a single stable chain id per server database so
 * external checkpoints/collectors cannot be mixed with a reinitialized DB.
 */
import { pgTable, integer, text, timestamp } from 'drizzle-orm/pg-core';

export const auditChainMeta = pgTable('audit_chain_meta', {
  id: integer('id').primaryKey(),
  chainId: text('chain_id').notNull().unique(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});
