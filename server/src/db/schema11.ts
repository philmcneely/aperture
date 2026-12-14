/**
 * Browser AI-chat usage metadata (plan G): allowlisted domains, visit
 * counts, first/last visit day per browser. Never URLs/titles/content.
 * Dedup: (machine, browser, domain).
 */
import { pgTable, text, timestamp, integer, uniqueIndex, index } from 'drizzle-orm/pg-core';

export const browserUsage = pgTable(
  'browser_usage',
  {
    id: text('id').primaryKey(), // bu_<hash(machine, browser, domain)>
    machineId: text('machine_id').notNull(),
    browser: text('browser').notNull(),
    domain: text('domain').notNull(),
    visits: integer('visits').notNull().default(0),
    firstDay: text('first_day').notNull(),
    lastDay: text('last_day').notNull(),
    source: text('source').notNull(),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('browser_usage_uq').on(t.machineId, t.browser, t.domain),
    index('browser_usage_machine_idx').on(t.machineId),
  ],
);

/** OS-assistant usage (macOS knowledgeC.db): allowlisted bundle ids,
 * event counts, first/last use day. Dedup: (machine, bundle). */
export const assistantUsage = pgTable(
  'assistant_usage',
  {
    id: text('id').primaryKey(), // au_<hash(machine, bundleId)>
    machineId: text('machine_id').notNull(),
    bundleId: text('bundle_id').notNull(),
    uses: integer('uses').notNull().default(0),
    firstDay: text('first_day').notNull(),
    lastDay: text('last_day').notNull(),
    source: text('source').notNull(),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('assistant_usage_uq').on(t.machineId, t.bundleId),
    index('assistant_usage_machine_idx').on(t.machineId),
  ],
);
