/**
 * Session capabilities table (plan E4). The SIGNED token is what the
 * sensor enforces; this row is the server's record for listing/revoking.
 * Revocation propagates via the policy bundle (revokedCapabilities).
 */
import { pgTable, text, timestamp, jsonb, boolean, index } from 'drizzle-orm/pg-core';

export const sessionCapabilities = pgTable(
  'session_capabilities',
  {
    id: text('id').primaryKey(), // cap_<hash(agentId, sessionId, issuedAt)>
    agentId: text('agent_id').notNull(),
    sessionId: text('session_id').notNull(),
    machineId: text('machine_id'),
    classes: jsonb('classes').$type<string[]>().notNull(),
    hosts: jsonb('hosts').$type<string[]>().notNull(),
    signature: text('signature').notNull(), // base64 ML-DSA-65
    issuedBy: text('issued_by').notNull(),
    issuedAt: timestamp('issued_at', { withTimezone: true }).notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revoked: boolean('revoked').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('session_caps_agent_idx').on(t.agentId),
    index('session_caps_session_idx').on(t.sessionId),
  ],
);
