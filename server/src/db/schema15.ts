/**
 * Per-machine integration coverage telemetry reported in checkins:
 * source presence, session/event counts, last observed timestamp, hook
 * install state, and bounded content-free parser diagnostics.
 */
import {
  pgTable,
  text,
  integer,
  boolean,
  timestamp,
  jsonb,
  primaryKey,
  index,
} from 'drizzle-orm/pg-core';

export interface CoverageDiagnostic {
  kind: string;
  count: number;
  message?: string;
}

export const machineCoverage = pgTable(
  'machine_coverage',
  {
    machineId: text('machine_id').notNull(),
    agent: text('agent').notNull(),
    detected: boolean('detected').notNull().default(false),
    sessions: integer('sessions').notNull().default(0),
    events: integer('events').notNull().default(0),
    lastObservedAt: timestamp('last_observed_at', { withTimezone: true }),
    hookInstalled: boolean('hook_installed').notNull().default(false),
    diagnostics: jsonb('diagnostics').$type<CoverageDiagnostic[]>().notNull(),
    reportedAt: timestamp('reported_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ columns: [t.machineId, t.agent] }),
    index('machine_coverage_agent_idx').on(t.agent),
    index('machine_coverage_last_idx').on(t.lastObservedAt),
  ],
);
