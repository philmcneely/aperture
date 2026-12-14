/**
 * Phase-2 schema additions: first-class agents, the identity/reach graph,
 * and durable fingerprinted findings.
 *
 * Findings contract (house rules): fingerprint sha256(rule|anchor) is
 * UNIQUE — re-scans are idempotent; recurrence updates last_seen_at /
 * occurrence_count on the same row, never floods. Evidence is bounded
 * and redacted. Findings are leads for a human, not proof.
 */
import {
  pgTable,
  text,
  integer,
  timestamp,
  jsonb,
  uniqueIndex,
  index,
} from 'drizzle-orm/pg-core';

// ── agents (first-class identity) ──────────────────────────────────────

export const agents = pgTable(
  'agents',
  {
    id: text('id').primaryKey(), // agent_<hash(machine, agent_id)>
    agentId: text('agent_id').notNull(), // harness slug + profile
    toolSlug: text('tool_slug').notNull(),
    machineId: text('machine_id').notNull(),
    hostname: text('hostname').notNull(),
    ownerEmail: text('owner_email').notNull(), // resolved human owner
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
    sessionCount: integer('session_count').notNull().default(0),
    actionCount: integer('action_count').notNull().default(0),
  },
  (t) => [uniqueIndex('agents_machine_agent_uq').on(t.machineId, t.agentId)],
);

// ── identity / reach graph ─────────────────────────────────────────────

export const identityEdges = pgTable(
  'identity_edges',
  {
    id: text('id').primaryKey(), // edge_<hash(kind, from, to)>
    kind: text('kind').notNull(), // owns | runs_on | uses_mcp | holds_credential | touches_host
    fromId: text('from_id').notNull(),
    toId: text('to_id').notNull(),
    method: text('method').notNull(), // attribution | config | action-trail
    confidence: text('confidence').notNull().default('high'), // high | medium | low
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('identity_edges_kind_from_to_uq').on(t.kind, t.fromId, t.toId),
    index('identity_edges_from_idx').on(t.fromId),
  ],
);

// ── findings ───────────────────────────────────────────────────────────

export const findings = pgTable(
  'findings',
  {
    id: text('id').primaryKey(), // sha256(rule|anchor)
    rule: text('rule').notNull(),
    severity: text('severity').notNull(), // info | warn | high | critical
    anchor: text('anchor').notNull(), // durable dedup anchor (machine, agent, path…)
    machineId: text('machine_id'),
    agentId: text('agent_id'),
    ownerEmail: text('owner_email'),
    title: text('title').notNull(),
    evidence: jsonb('evidence').$type<Record<string, unknown>>().notNull(),
    status: text('status').notNull().default('open'), // open | acknowledged | resolved | ignored
    occurrenceCount: integer('occurrence_count').notNull().default(1),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('findings_status_idx').on(t.status),
    index('findings_severity_idx').on(t.severity),
    index('findings_machine_idx').on(t.machineId),
  ],
);

// ── audit log (append-only, hash-chained — plan E6) ───────────────────
// Writes MUST go through audit/chain.ts appendAudit: seq orders the
// chain, prevHash links to the preceding entryHash, entryHash commits
// to the row content. Edits/deletions break verification.

export const auditLog = pgTable(
  'audit_log',
  {
    id: text('id').primaryKey(),
    seq: integer('seq').generatedAlwaysAsIdentity(),
    ts: timestamp('ts', { withTimezone: true }).notNull().defaultNow(),
    actor: text('actor').notNull(), // user email or 'system'
    action: text('action').notNull(), // finding.acknowledge | finding.resolve | …
    target: text('target').notNull(),
    detail: jsonb('detail').$type<Record<string, unknown>>(),
    prevHash: text('prev_hash'),
    entryHash: text('entry_hash'),
  },
  (t) => [index('audit_log_ts_idx').on(t.ts)],
);
