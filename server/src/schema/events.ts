/**
 * Aperture normalized event schema v1 — the single source of truth for
 * API/ingest shapes (house rule). The Go sensor mirrors these in
 * sensor/contract/types.go; shared fixtures in contract/events/ are
 * validated by BOTH pipelines. Schema changes update fixtures + both
 * sides in the same commit.
 *
 * Security-first design: the action event is first-class.
 *
 * Privacy invariants encoded here:
 *  - tool-call input is REDACTED and length-capped on device (≤500 chars)
 *  - no raw prompt text field exists; only bounded features/hashes
 *  - credential evidence is pattern + masked excerpt, never the value
 */
import { z } from 'zod';

/** Coarse action kind. */
export const ActionKindSchema = z.enum([
  'bash', 'edit', 'write', 'read', 'search', 'fetch', 'mcp', 'agent', 'other',
]);
export type ActionKind = z.infer<typeof ActionKindSchema>;

/** Consequence class (five-class taxonomy; org-overridable catalog). */
export const ToolClassSchema = z.enum([
  'read', 'write', 'destructive', 'sensitive', 'dangerous',
]);
export type ToolClass = z.infer<typeof ToolClassSchema>;

/** Lethal-trifecta signals observable on device (plan §7). */
export const RiskSignalSchema = z.enum([
  'private_data_reach', 'untrusted_content', 'egress_path',
  'secret_shaped_input', 'sensitive_path', 'remote_script_pipe',
]);
export type RiskSignal = z.infer<typeof RiskSignalSchema>;

/** Closed normalized activity vocabulary (schema v2). */
export const EventTypeSchema = z.enum([
  'session.start', 'session.end',
  'prompt.user',
  'command.exec', 'command.result',
  'file.read', 'file.write', 'file.delete',
  'network.indicator',
  'tool.call', 'tool.result',
  'permission.requested', 'permission.approved', 'permission.denied',
  'config.mcp',
]);
export type EventType = z.infer<typeof EventTypeSchema>;

export const SourceTypeSchema = z.enum(['artifact', 'hook', 'otel']);
export type SourceType = z.infer<typeof SourceTypeSchema>;

export const ConfidenceSchema = z.enum(['high', 'medium', 'low']);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const CommandDialectSchema = z.enum(['posix', 'powershell', 'cmd']);
export type CommandDialect = z.infer<typeof CommandDialectSchema>;

export const DecisionSchema = z.enum(['allow', 'deny', 'ask', 'hold', 'block']);
export type Decision = z.infer<typeof DecisionSchema>;

/** Native source provenance for an event. Paths are metadata; content is
 * never stored here. */
export const SourceRefSchema = z.object({
  sourcePath: z.string().min(1).max(1024).optional(),
  recordIndex: z.number().int().nonnegative().max(10_000_000).optional(),
  recordSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
}).strict();
export type SourceRef = z.infer<typeof SourceRefSchema>;

/**
 * One agent tool invocation — the action-grain audit trail. Redacted and
 * bounded ON DEVICE so raw secrets never ship or persist.
 */
export const ActionEventSchema = z.object({
  /** Deterministic id: evt_<hash(session, turn, seq)> — dedup by design. */
  eventId: z.string().regex(/^evt_[0-9a-f]{16,64}$/),
  sessionId: z.string().min(1).max(200),
  turnId: z.string().max(200).optional(),
  /** Sequence within the turn (dedup key component). */
  seq: z.number().int().nonnegative(),
  ts: z.string().datetime({ offset: true }),
  /** Tool name as the harness reports it (Bash, Edit, mcp__github__…). */
  toolName: z.string().min(1).max(200),
  kind: ActionKindSchema.default('other'),
  toolClass: ToolClassSchema.default('read'),
  /** Redacted, bounded primary argument (command line / path / host). */
  input: z.string().max(500).optional(),
  /** Egress target host when the action reaches the network (no path/query). */
  targetHost: z.string().max(253).optional(),
  /** File path touched, when applicable (bounded). */
  targetPath: z.string().max(1024).optional(),
  riskSignals: z.array(RiskSignalSchema).max(8).optional(),
  /** Normalized event category. Required for schema v2; optional in v1. */
  eventType: EventTypeSchema.optional(),
  /** Correlates request, result, and permission records for one action. */
  toolCallId: z.string().min(1).max(200).optional(),
  /** Stable child identity when a source reports per-event attribution. */
  subAgentId: z.string().min(1).max(200).optional(),
  sourceType: SourceTypeSchema.optional(),
  sourceRef: SourceRefSchema.optional(),
  confidence: ConfidenceSchema.optional(),
  commandDialect: CommandDialectSchema.optional(),
  decision: DecisionSchema.optional(),
  exitCode: z.number().int().min(-2_147_483_648).max(2_147_483_647).optional(),
  durationMs: z.number().int().nonnegative().max(31_536_000_000).optional(),
  diffSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  diffBytes: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional(),
});
export type ActionEvent = z.infer<typeof ActionEventSchema>;

/** Attribution stamped by the sensor at push time. */
export const AttributionSchema = z.object({
  userEmail: z.string().email(),
  machineId: z.string().min(1).max(128),
  hostname: z.string().min(1).max(253),
  /** First-class agent identity: harness slug + instance/profile. */
  agentId: z.string().min(1).max(200),
  toolSlug: z.string().min(1).max(100),
});
export type Attribution = z.infer<typeof AttributionSchema>;

/** Secret hit in a user prompt — REDACTED evidence only, scanned in
 * memory on device. The prompt text itself never ships (privacy
 * invariant); only pattern + masked excerpt. */
export const PromptSecretHitSchema = z.object({
  pattern: z.string().max(100),
  redacted: z.string().max(64).refine((s) => s.includes('…'), 'must be masked'),
});
export type PromptSecretHit = z.infer<typeof PromptSecretHitSchema>;

/** Per-turn model usage (no prompt text — privacy invariant). */
export const TurnSchema = z.object({
  turnId: z.string().min(1).max(200),
  ts: z.string().datetime({ offset: true }),
  modelProvider: z.string().max(100).optional(),
  modelSlug: z.string().max(120).optional(),
  inputTokens: z.number().int().nonnegative().default(0),
  outputTokens: z.number().int().nonnegative().default(0),
  cacheReadTokens: z.number().int().nonnegative().default(0),
  cacheWriteTokens: z.number().int().nonnegative().default(0),
  toolCallCount: z.number().int().nonnegative().optional(),
});
export type Turn = z.infer<typeof TurnSchema>;

/**
 * A session observed on device. Prompt content NEVER appears here —
 * only non-reversible features when the adapter derives them.
 */
export const SessionSchema = z.object({
  /** Stable id: sess_<hash(tool, external_id)> — upsert/merge on conflict. */
  sessionId: z.string().regex(/^sess_[0-9a-f]{16,64}$/),
  externalSessionId: z.string().min(1).max(200),
  attribution: AttributionSchema,
  startedAt: z.string().datetime({ offset: true }),
  endedAt: z.string().datetime({ offset: true }).optional(),
  repoRemote: z.string().max(500).optional(),
  gitBranch: z.string().max(250).optional(),
  /** Source-reported session lineage; absent means unknown, never inferred. */
  parentSessionId: z.string().min(1).max(200).optional(),
  sessionTreeId: z.string().min(1).max(200).optional(),
  subAgentId: z.string().min(1).max(200).optional(),
  turns: z.array(TurnSchema).max(2000),
  actions: z.array(ActionEventSchema).max(5000),
  tags: z.array(z.string().max(200)).max(50).optional(),
  /** Secrets detected in user prompts (in-memory on-device scan). */
  promptSecrets: z.array(PromptSecretHitSchema).max(10).optional(),
});
export type Session = z.infer<typeof SessionSchema>;

/** MCP server observation — names/hosts/env KEYS, never values. */
export const McpServerObservationSchema = z.object({
  tool: z.string().min(1).max(100),
  name: z.string().min(1).max(200),
  transport: z.enum(['stdio', 'http', 'sse', 'unknown']),
  command: z.string().max(200).optional(),
  urlHost: z.string().max(253).optional(),
  envKeys: z.array(z.string().max(200)).max(50).optional(),
  hasInlineSecret: z.boolean(),
  source: z.string().max(1024),
  /** Resolved executable provenance (metadata only). */
  binaryPath: z.string().max(1024).optional(),
  binaryHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type McpServerObservation = z.infer<typeof McpServerObservationSchema>;

/** Credential exposure — REDACTED evidence only, never the raw secret. */
export const SecretExposureSchema = z.object({
  source: z.string().max(1024),
  pattern: z.string().max(100),
  /** Masked excerpt like `ghp_…a4f2` — bounded, never the value. */
  redacted: z
    .string()
    .max(64)
    // Privacy canary: a masked excerpt always carries the ellipsis marker.
    // A "redacted" field without it is presumed raw and rejected.
    .refine((s) => s.includes('…'), 'redacted evidence must be masked (contain …)'),
  worldReadable: z.boolean(),
});
export type SecretExposure = z.infer<typeof SecretExposureSchema>;

/** App account observation — IDENTITY metadata only (which account an
 * AI app is signed into). Never tokens or secret material. */
export const AppAccountSchema = z.object({
  app: z.string().min(1).max(100),
  accountEmail: z.string().email().max(200),
  plan: z.string().max(50).optional(),
  orgId: z.string().max(200).optional(),
  source: z.string().max(1024),
});
export type AppAccount = z.infer<typeof AppAccountSchema>;

/** Installed-tool observation (presence metadata only). */
export const InventoryItemSchema = z.object({
  toolSlug: z.string().min(1).max(100),
  detectedVia: z.enum([
    'binary', 'app_bundle', 'vscode_extension', 'ide_extension',
    'browser_extension', 'data_path', 'config_path',
  ]),
  detail: z.string().max(1024),
  version: z.string().max(128).optional(),
  lastActivityAt: z.string().datetime({ offset: true }).optional(),
});
export type InventoryItem = z.infer<typeof InventoryItemSchema>;

/** Agent hook observation — config-level automation visibility. Commands
 * are REDACTED on device; remoteScript marks a remote payload piped into
 * a shell (the classic escalation pattern). */
export const HookObservationSchema = z.object({
  tool: z.string().min(1).max(100),
  event: z.string().min(1).max(100),
  matcher: z.string().max(200).optional(),
  /** Redacted, capped command — never raw secrets. */
  command: z.string().min(1).max(300),
  remoteScript: z.boolean(),
  worldReadable: z.boolean(),
  source: z.string().max(1024),
  /** sha256 of the local script file (drift detection; hash only). */
  contentHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type HookObservation = z.infer<typeof HookObservationSchema>;

/** Installed agent skill — names/paths only, never full body text. */
export const SkillObservationSchema = z.object({
  tool: z.string().min(1).max(100),
  name: z.string().min(1).max(200),
  path: z.string().max(1024),
  hasSkillMd: z.boolean(),
  kind: z.enum(['skill', 'command']).default('skill'),
  description: z.string().max(300).optional(),
  /** sha256 of SKILL.md / command file (drift detection; hash only). */
  contentHash: z.string().regex(/^[0-9a-f]{64}$/).optional(),
});
export type SkillObservation = z.infer<typeof SkillObservationSchema>;

/** AI-web-chat usage metadata — allowlisted domains, visit counts,
 * first/last visit DAY. Never URLs, paths, titles, or content. */
export const BrowserUseObservationSchema = z.object({
  browser: z.string().min(1).max(50),
  source: z.string().max(1024),
  domains: z.array(z.object({
    domain: z.string().min(1).max(253),
    visits: z.number().int().min(0).max(1_000_000),
    firstDay: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    lastDay: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  })).max(20),
});
export type BrowserUseObservation = z.infer<typeof BrowserUseObservationSchema>;

/** macOS assistant / Apple Intelligence usage metadata (knowledgeC.db,
 * TCC Full Disk Access gated). Allowlisted bundle ids + event counts +
 * first/last use DAY. Never content. */
export const AssistantUseObservationSchema = z.object({
  source: z.string().max(1024),
  bundles: z.array(z.object({
    bundleId: z.string().min(1).max(253),
    uses: z.number().int().min(0).max(1_000_000),
    firstDay: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    lastDay: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  })).max(20),
});
export type AssistantUseObservation = z.infer<typeof AssistantUseObservationSchema>;

/** One push batch from a sensor. Every payload is ALSO sealed (ML-KEM).
 * v1 remains accepted for rolling upgrades; v2 requires normalized event
 * types while adding optional correlation, outcome, lineage, and evidence
 * metadata. */
const IngestBatchBaseSchema = z.object({
  batchId: z.string().min(1).max(128),
  attribution: AttributionSchema,
  pushedAt: z.string().datetime({ offset: true }),
  sessions: z.array(SessionSchema).max(500),
  mcpServers: z.array(McpServerObservationSchema).max(200).optional(),
  secretExposures: z.array(SecretExposureSchema).max(200).optional(),
  inventory: z.array(InventoryItemSchema).max(500).optional(),
  hooks: z.array(HookObservationSchema).max(100).optional(),
  skills: z.array(SkillObservationSchema).max(200).optional(),
  appAccounts: z.array(AppAccountSchema).max(50).optional(),
  browserUse: z.array(BrowserUseObservationSchema).max(20).optional(),
  assistantUse: z.array(AssistantUseObservationSchema).max(5).optional(),
});

export const IngestBatchV1Schema = IngestBatchBaseSchema.extend({
  schemaVersion: z.literal(1),
});
export const IngestBatchV2Schema = IngestBatchBaseSchema.extend({
  schemaVersion: z.literal(2),
}).superRefine((batch, ctx) => {
  batch.sessions.forEach((session, si) => {
    session.actions.forEach((action, ai) => {
      if (!action.eventType) {
        ctx.addIssue({
          code: 'custom',
          path: ['sessions', si, 'actions', ai, 'eventType'],
          message: 'schema v2 requires eventType on every action',
        });
      }
    });
  });
});
export const IngestBatchSchema = z.union([IngestBatchV1Schema, IngestBatchV2Schema]);
export type IngestBatchV1 = z.infer<typeof IngestBatchV1Schema>;
export type IngestBatchV2 = z.infer<typeof IngestBatchV2Schema>;
export type IngestBatch = z.infer<typeof IngestBatchSchema>;
