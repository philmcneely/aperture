/**
 * Shared authentication-failure buckets. Client keys contain only an
 * address; credential keys contain only a SHA-256 fingerprint. Expired
 * rows are pruned opportunistically by each server replica.
 */
import { pgTable, text, integer, timestamp, index } from 'drizzle-orm/pg-core';

export const authFailureBuckets = pgTable(
  'auth_failure_buckets',
  {
    bucketKey: text('bucket_key').primaryKey(), // client:<ip> | credential:<sha256>
    failureCount: integer('failure_count').notNull().default(0),
    windowStartedAt: timestamp('window_started_at', { withTimezone: true }).notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (t) => [index('auth_failure_buckets_expiry_idx').on(t.expiresAt)],
);
