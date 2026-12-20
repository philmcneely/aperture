/**
 * Derived indicator index: normalized/defanged observables extracted from
 * redacted action events. Rows are scoped by machine + owner email for
 * viewer row-scoping; sample pivots are bounded references, never content.
 */
import { pgTable, text, integer, timestamp, jsonb, index } from 'drizzle-orm/pg-core';

export interface IndicatorPivot {
  eventId?: string;
  sessionId?: string;
  agentId?: string;
  subAgentId?: string;
  toolSlug?: string;
  machineId?: string;
}

export const indicators = pgTable(
  'indicators',
  {
    id: text('id').primaryKey(), // ind_<hash(machine, owner, type, value)>
    type: text('type').notNull(), // domain | url | ipv4 | ipv6 | email | hash
    value: text('value').notNull(), // normalized + defanged
    machineId: text('machine_id').notNull(),
    ownerEmail: text('owner_email').notNull(),
    count: integer('count').notNull().default(1),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull(),
    samplePivots: jsonb('sample_pivots').$type<IndicatorPivot[]>().notNull(),
  },
  (t) => [
    index('indicators_type_idx').on(t.type),
    index('indicators_value_idx').on(t.value),
    index('indicators_machine_idx').on(t.machineId),
    index('indicators_owner_idx').on(t.ownerEmail),
    index('indicators_last_seen_idx').on(t.lastSeenAt),
  ],
);
