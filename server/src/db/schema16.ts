/**
 * Signed rule catalog distribution: staged/active/rolled-back signed rule
 * bundles with monotonic generations. The server signs bundles with the
 * operational ML-DSA-65 key hierarchy; sensors verify against the trusted
 * public key and reject stale generation rollbacks.
 */
import {
  pgTable,
  text,
  integer,
  timestamp,
  jsonb,
  index,
  uniqueIndex,
} from 'drizzle-orm/pg-core';
import type { Rule } from '../rules/schema.js';

export const ruleCatalogBundles = pgTable(
  'rule_catalog_bundles',
  {
    id: text('id').primaryKey(), // rb_<hash(generation|digest)>
    format: text('format').notNull().default('aperture-rule-bundle-v1'),
    generation: integer('generation').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull(),
    uploadedAt: timestamp('uploaded_at', { withTimezone: true }).notNull().defaultNow(),
    uploadedBy: text('uploaded_by').notNull(),
    status: text('status').notNull().default('staged'), // staged | active | superseded
    rules: jsonb('rules').$type<Rule[]>().notNull(),
    ruleCount: integer('rule_count').notNull(),
    enabledCount: integer('enabled_count').notNull(),
    enforceCount: integer('enforce_count').notNull(),
    digest: text('digest').notNull(),
    signature: text('signature').notNull(),
    note: text('note').notNull().default(''),
    rollbackOf: text('rollback_of'),
    activatedAt: timestamp('activated_at', { withTimezone: true }),
    activatedBy: text('activated_by'),
  },
  (t) => [
    uniqueIndex('rule_catalog_generation_uq').on(t.generation),
    index('rule_catalog_status_idx').on(t.status),
    index('rule_catalog_created_idx').on(t.createdAt),
  ],
);
