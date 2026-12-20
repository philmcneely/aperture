/**
 * Operator review labels for historical rule dry-runs (false-positive
 * calibration). One current label per (rule, matched event); updates upsert
 * and record the reviewing analyst + timestamp.
 */
import {
  pgTable,
  text,
  timestamp,
  primaryKey,
  index,
} from 'drizzle-orm/pg-core';

export const ruleDryRunReviews = pgTable(
  'rule_dryrun_reviews',
  {
    ruleId: text('rule_id').notNull(),
    eventId: text('event_id').notNull(),
    ruleVersion: text('rule_version').notNull(),
    sessionId: text('session_id').notNull(),
    machineId: text('machine_id').notNull(),
    label: text('label').notNull(), // false_positive | true_positive
    note: text('note').notNull().default(''),
    reviewedBy: text('reviewed_by').notNull(),
    reviewedAt: timestamp('reviewed_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ columns: [t.ruleId, t.eventId] }),
    index('rule_reviews_label_idx').on(t.label),
    index('rule_reviews_rule_idx').on(t.ruleId),
    index('rule_reviews_reviewed_idx').on(t.reviewedAt),
  ],
);
