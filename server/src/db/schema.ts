/**
 * Aperture DB schema — per-domain files, append-only migrations
 * (house rule: a shipped migration is never deleted/renumbered/edited).
 *
 * Dedup-by-design: every row has a deterministic id derived from the
 * source's own identifiers; re-pushes upsert/merge, never duplicate.
 */
import {
  pgTable,
  text,
  integer,
  bigint,
  boolean,
  timestamp,
  jsonb,
  uniqueIndex,
  index,
} from 'drizzle-orm/pg-core';

// ── sessions / turns / actions ─────────────────────────────────────────

export const sessions = pgTable(
  'sessions',
  {
    id: text('id').primaryKey(), // sess_<hash(tool, external)>
    externalSessionId: text('external_session_id').notNull(),
    toolSlug: text('tool_slug').notNull(),
    agentId: text('agent_id').notNull(),
    userEmail: text('user_email').notNull(),
    machineId: text('machine_id').notNull(),
    hostname: text('hostname').notNull(),
    startedAt: timestamp('started_at', { withTimezone: true }).notNull(),
    endedAt: timestamp('ended_at', { withTimezone: true }),
    repoRemote: text('repo_remote'),
    gitBranch: text('git_branch'),
    parentSessionId: text('parent_session_id'),
    sessionTreeId: text('session_tree_id'),
    subAgentId: text('sub_agent_id'),
    tags: jsonb('tags').$type<string[]>(),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('sessions_tool_external_uq').on(t.toolSlug, t.externalSessionId),
    index('sessions_parent_idx').on(t.parentSessionId),
    index('sessions_tree_idx').on(t.sessionTreeId),
  ],
);

export const turns = pgTable(
  'turns',
  {
    id: text('id').primaryKey(), // turn_<hash(session, turn)>
    sessionId: text('session_id').notNull(),
    externalTurnId: text('external_turn_id').notNull(),
    ts: timestamp('ts', { withTimezone: true }).notNull(),
    modelProvider: text('model_provider'),
    modelSlug: text('model_slug'),
    // bigint: cache-token totals overflow int4 within one power user.
    inputTokens: bigint('input_tokens', { mode: 'number' }).notNull().default(0),
    outputTokens: bigint('output_tokens', { mode: 'number' }).notNull().default(0),
    cacheReadTokens: bigint('cache_read_tokens', { mode: 'number' }).notNull().default(0),
    cacheWriteTokens: bigint('cache_write_tokens', { mode: 'number' }).notNull().default(0),
    toolCallCount: integer('tool_call_count'),
  },
  (t) => [
    uniqueIndex('turns_session_external_uq').on(t.sessionId, t.externalTurnId),
    index('turns_ts_idx').on(t.ts),
  ],
);

export const actionEvents = pgTable(
  'action_events',
  {
    id: text('id').primaryKey(), // evt_<hash(session, turn, seq)>
    sessionId: text('session_id').notNull(),
    turnId: text('turn_id'),
    seq: integer('seq').notNull(),
    ts: timestamp('ts', { withTimezone: true }).notNull(),
    toolName: text('tool_name').notNull(),
    kind: text('kind').notNull(),
    toolClass: text('tool_class').notNull(),
    input: text('input'), // redacted + capped on device
    targetHost: text('target_host'),
    targetPath: text('target_path'),
    riskSignals: jsonb('risk_signals').$type<string[]>(),
    // Schema v2 normalized activity/correlation/outcome/provenance.
    eventType: text('event_type'),
    toolCallId: text('tool_call_id'),
    subAgentId: text('sub_agent_id'),
    sourceType: text('source_type'),
    sourcePath: text('source_path'),
    sourceRecordIndex: integer('source_record_index'),
    sourceRecordSha256: text('source_record_sha256'),
    confidence: text('confidence'),
    commandDialect: text('command_dialect'),
    decision: text('decision'),
    exitCode: integer('exit_code'),
    // bigint: long-running commands and diff sizes may exceed int4.
    durationMs: bigint('duration_ms', { mode: 'number' }),
    diffSha256: text('diff_sha256'),
    diffBytes: bigint('diff_bytes', { mode: 'number' }),
    userEmail: text('user_email').notNull(),
    machineId: text('machine_id').notNull(),
    agentId: text('agent_id').notNull(),
  },
  (t) => [
    index('action_events_session_idx').on(t.sessionId),
    index('action_events_ts_idx').on(t.ts),
    index('action_events_class_idx').on(t.toolClass),
    index('action_events_tool_call_idx').on(t.toolCallId),
    index('action_events_event_type_idx').on(t.eventType),
  ],
);

// ── discovery surfaces ─────────────────────────────────────────────────

export const mcpServers = pgTable(
  'mcp_servers',
  {
    id: text('id').primaryKey(), // mcp_<hash(machine, tool, name, transport, cmd, host)>
    machineId: text('machine_id').notNull(),
    tool: text('tool').notNull(),
    name: text('name').notNull(),
    transport: text('transport').notNull(),
    command: text('command'),
    urlHost: text('url_host'),
    envKeys: jsonb('env_keys').$type<string[]>(),
    hasInlineSecret: boolean('has_inline_secret').notNull().default(false),
    source: text('source').notNull(),
    binaryPath: text('binary_path'),
    binaryHash: text('binary_hash'),
    prevBinaryHash: text('prev_binary_hash'),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('mcp_servers_machine_idx').on(t.machineId)],
);

export const credentialFindings = pgTable(
  'credential_findings',
  {
    id: text('id').primaryKey(), // cred_<hash(machine, source, pattern, redacted)>
    machineId: text('machine_id').notNull(),
    source: text('source').notNull(),
    pattern: text('pattern').notNull(),
    redacted: text('redacted').notNull(), // masked — never the value
    worldReadable: boolean('world_readable').notNull().default(false),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
    occurrenceCount: integer('occurrence_count').notNull().default(1),
  },
  (t) => [index('credential_findings_machine_idx').on(t.machineId)],
);

export const machineTools = pgTable(
  'machine_tools',
  {
    id: text('id').primaryKey(), // inv_<hash(machine, slug, via, detail)>
    machineId: text('machine_id').notNull(),
    toolSlug: text('tool_slug').notNull(),
    detectedVia: text('detected_via').notNull(),
    detail: text('detail').notNull(),
    version: text('version'),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('machine_tools_machine_idx').on(t.machineId)],
);

export const agentHooks = pgTable(
  'agent_hooks',
  {
    id: text('id').primaryKey(), // hook_<hash(machine, tool, event, command)>
    machineId: text('machine_id').notNull(),
    tool: text('tool').notNull(),
    event: text('event').notNull(),
    matcher: text('matcher'),
    command: text('command').notNull(), // redacted; part of identity
    remoteScript: boolean('remote_script').notNull().default(false),
    worldReadable: boolean('world_readable').notNull().default(false),
    source: text('source').notNull(),
    contentHash: text('content_hash'),
    prevContentHash: text('prev_content_hash'),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('agent_hooks_machine_idx').on(t.machineId)],
);

export const agentSkills = pgTable(
  'agent_skills',
  {
    id: text('id').primaryKey(), // skill_<hash(machine, tool, path)>
    machineId: text('machine_id').notNull(),
    tool: text('tool').notNull(),
    name: text('name').notNull(),
    path: text('path').notNull(),
    hasSkillMd: boolean('has_skill_md').notNull().default(false),
    kind: text('kind').notNull().default('skill'),
    description: text('description'),
    contentHash: text('content_hash'),
    prevContentHash: text('prev_content_hash'),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('agent_skills_machine_idx').on(t.machineId)],
);

// ── fleet ──────────────────────────────────────────────────────────────

export const machines = pgTable('machines', {
  machineId: text('machine_id').primaryKey(),
  hostname: text('hostname').notNull(),
  userEmail: text('user_email').notNull(),
  intervalMinutes: integer('interval_minutes').notNull().default(30),
  lastCheckin: timestamp('last_checkin', { withTimezone: true }),
  batchesAcked: integer('batches_acked').notNull().default(0),
  sessionsShipped: integer('sessions_shipped').notNull().default(0),
  durationMs: integer('duration_ms').notNull().default(0),
  sourceErrors: jsonb('source_errors').$type<string[]>(),
  sourcesPresent: jsonb('sources_present').$type<string[]>(),
});

export const ingestBatches = pgTable('ingest_batches', {
  batchId: text('batch_id').primaryKey(),
  machineId: text('machine_id').notNull(),
  sessionCount: integer('session_count').notNull(),
  receivedAt: timestamp('received_at', { withTimezone: true }).notNull().defaultNow(),
});
