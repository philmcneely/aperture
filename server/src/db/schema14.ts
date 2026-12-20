/**
 * Investigation cases — scoped collections of server records/audit events
 * for analyst review and signed portable export. Case access is scoped by
 * ownerEmail (viewers see their own cases; analysts/admins see all).
 */
import { pgTable, text, integer, timestamp, jsonb, index } from 'drizzle-orm/pg-core';

export interface CaseScope {
  sessionIds: string[];
}

export const cases = pgTable(
  'cases',
  {
    id: text('id').primaryKey(), // user-facing case id (validated caseId pattern)
    title: text('title').notNull(),
    description: text('description').notNull().default(''),
    status: text('status').notNull().default('open'), // open | closed
    ownerEmail: text('owner_email').notNull(),
    createdBy: text('created_by').notNull(),
    scope: jsonb('scope').$type<CaseScope>().notNull(),
    sessionCount: integer('session_count').notNull().default(0),
    eventCount: integer('event_count').notNull().default(0),
    findingCount: integer('finding_count').notNull().default(0),
    indicatorCount: integer('indicator_count').notNull().default(0),
    source: text('source').notNull().default('server'), // server | imported
    exportCount: integer('export_count').notNull().default(0),
    lastExportedAt: timestamp('last_exported_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('cases_owner_idx').on(t.ownerEmail),
    index('cases_status_idx').on(t.status),
    index('cases_created_idx').on(t.createdAt),
  ],
);
