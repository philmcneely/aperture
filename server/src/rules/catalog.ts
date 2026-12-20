/**
 * Rule catalog persistence, signed bundle lifecycle, and observe-only
 * historical preview. Generations are strictly monotonic; rollback creates
 * a NEW higher-generation bundle from the target rules so sensors' rollback
 * protection can remain strict.
 */
import { createHash } from 'node:crypto';
import { and, desc, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { ruleCatalogBundles } from '../db/schema16.js';
import { actionEvents } from '../db/schema.js';
import type { Rule } from './schema.js';
import { RuleEngine } from './evaluate.js';
import {
  buildSignedRuleBundle,
  canonicalBundleTime,
  diffRuleSets,
  RULE_BUNDLE_FORMAT,
  signingPublicKey,
  sortRulesById,
  validateRuleBundleRules,
  verifySignedRuleBundle,
} from './bundle.js';

export type RuleBundleRow = typeof ruleCatalogBundles.$inferSelect;

export class CatalogError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function bundleMetadata(row: RuleBundleRow) {
  return {
    id: row.id,
    format: row.format,
    generation: row.generation,
    createdAt: row.createdAt.toISOString(),
    uploadedAt: row.uploadedAt.toISOString(),
    uploadedBy: row.uploadedBy,
    status: row.status,
    ruleCount: row.ruleCount,
    enabledCount: row.enabledCount,
    enforceCount: row.enforceCount,
    digest: row.digest,
    signature: row.signature,
    note: row.note,
    rollbackOf: row.rollbackOf,
    activatedAt: row.activatedAt?.toISOString() ?? null,
    activatedBy: row.activatedBy,
  };
}

export function signedBundleResponse(row: RuleBundleRow) {
  return {
    format: row.format,
    generation: row.generation,
    createdAt: row.createdAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    rules: row.rules,
    digest: row.digest,
    signature: row.signature,
  };
}

export function ruleSummary(rules: readonly Rule[]) {
  return {
    ruleCount: rules.length,
    enabledCount: rules.filter((r) => r.enabled).length,
    enforceCount: rules.filter((r) => r.enforce).length,
    sequenceCount: rules.filter((r) => r.sequence !== undefined).length,
  };
}

export async function diffForRules(db: Db, rules: readonly Rule[]) {
  const active = await loadActiveBundle(db);
  return diffRuleSets(active?.rules ?? [], rules);
}

export async function loadActiveBundle(db: Db): Promise<RuleBundleRow | undefined> {
  const [row] = await db.select().from(ruleCatalogBundles)
    .where(eq(ruleCatalogBundles.status, 'active'))
    .orderBy(desc(ruleCatalogBundles.generation))
    .limit(1);
  return row;
}

export async function loadBundleById(db: Db, id: string): Promise<RuleBundleRow | undefined> {
  const [row] = await db.select().from(ruleCatalogBundles).where(eq(ruleCatalogBundles.id, id)).limit(1);
  return row;
}

async function nextGeneration(db: Db): Promise<number> {
  const [row] = await db.select({ max: sql<number>`coalesce(max(${ruleCatalogBundles.generation}), 0)::int` })
    .from(ruleCatalogBundles);
  const next = (row?.max ?? 0) + 1;
  if (next > 2_147_483_647) throw new CatalogError(409, 'rule catalog generation exhausted');
  return next;
}

function bundleId(generation: number, digest: string): string {
  return 'rb_' + createHash('sha256').update(`${generation}|${digest}`).digest('hex').slice(0, 24);
}

export interface CreateBundleInput {
  rules: unknown;
  note?: string;
  generation?: unknown;
  createdAt?: unknown;
  signature?: unknown;
  digest?: unknown;
}

export async function createStagedBundle(
  db: Db,
  signingSeed: Uint8Array,
  uploadedBy: string,
  input: CreateBundleInput,
): Promise<RuleBundleRow> {
  if (signingSeed.length !== 32) throw new CatalogError(503, 'rule signing not configured');
  const expected = await nextGeneration(db);
  const generation = input.generation === undefined ? expected : input.generation;
  if (generation !== expected) {
    throw new CatalogError(409, `generation must be the next monotonic generation (${expected})`);
  }
  const createdAt = canonicalBundleTime(
    typeof input.createdAt === 'string' ? input.createdAt : new Date().toISOString(),
  );
  let signed;
  if (input.signature !== undefined) {
    // Externally signed upload: exact payload/signature must match the
    // server's operational ML-DSA-65 key before staging.
    if (typeof input.signature !== 'string') throw new CatalogError(422, 'signature must be a string');
    try {
      const publicKey = signingPublicKey(signingSeed);
      signed = verifySignedRuleBundle({
        format: RULE_BUNDLE_FORMAT,
        generation,
        createdAt,
        rules: input.rules,
        digest: input.digest,
        signature: input.signature,
      }, publicKey);
    } catch (err) {
      throw new CatalogError(422, err instanceof Error ? err.message : 'invalid signed rule bundle');
    }
  } else {
    try {
      signed = buildSignedRuleBundle(signingSeed, { generation, createdAt, rules: input.rules });
    } catch (err) {
      throw new CatalogError(422, err instanceof Error ? err.message : 'invalid rule bundle');
    }
  }
  const counts = ruleSummary(signed.rules);
  const id = bundleId(generation, signed.digest);
  try {
    const [row] = await db.insert(ruleCatalogBundles).values({
      id,
      format: RULE_BUNDLE_FORMAT,
      generation,
      createdAt: new Date(signed.createdAt),
      uploadedBy,
      status: 'staged',
      rules: signed.rules,
      ruleCount: counts.ruleCount,
      enabledCount: counts.enabledCount,
      enforceCount: counts.enforceCount,
      digest: signed.digest,
      signature: signed.signature,
      note: (input.note ?? '').slice(0, 500),
    }).returning();
    return row!;
  } catch (err) {
    if ((err as { code?: string }).code === '23505') {
      throw new CatalogError(409, 'rule bundle generation already exists');
    }
    throw err;
  }
}

export async function rolloutBundle(
  db: Db,
  id: string,
  actor: string,
): Promise<{ bundle: RuleBundleRow; previous: RuleBundleRow | undefined }> {
  const target = await loadBundleById(db, id);
  if (!target) throw new CatalogError(404, 'rule bundle not found');
  if (target.status !== 'staged') {
    throw new CatalogError(409, `only staged bundles can be rolled out (status=${target.status})`);
  }
  const active = await loadActiveBundle(db);
  const now = new Date();
  await db.transaction(async (tx) => {
    if (active) {
      await tx.update(ruleCatalogBundles)
        .set({ status: 'superseded' })
        .where(eq(ruleCatalogBundles.id, active.id));
    }
    await tx.update(ruleCatalogBundles)
      .set({ status: 'active', activatedAt: now, activatedBy: actor })
      .where(eq(ruleCatalogBundles.id, target.id));
  });
  const updated = await loadBundleById(db, target.id);
  return { bundle: updated!, previous: active };
}

export async function rollbackCatalog(
  db: Db,
  signingSeed: Uint8Array,
  actor: string,
  opts: { to?: string; note?: string } = {},
): Promise<{ bundle: RuleBundleRow; rolledBackTo: RuleBundleRow; previous: RuleBundleRow }> {
  if (signingSeed.length !== 32) throw new CatalogError(503, 'rule signing not configured');
  const active = await loadActiveBundle(db);
  if (!active) throw new CatalogError(409, 'no active rule catalog to roll back');
  let target: RuleBundleRow | undefined;
  if (opts.to) {
    target = await loadBundleById(db, opts.to);
    if (!target) throw new CatalogError(404, 'rollback target bundle not found');
    if (target.id === active.id) throw new CatalogError(409, 'rollback target is already active');
  } else {
    const [prior] = await db.select().from(ruleCatalogBundles)
      .where(and(eq(ruleCatalogBundles.status, 'superseded')))
      .orderBy(desc(ruleCatalogBundles.generation))
      .limit(1);
    target = prior;
    if (!target) throw new CatalogError(404, 'no previous rule bundle to roll back to');
  }
  const generation = await nextGeneration(db);
  const createdAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  let signed;
  try {
    signed = buildSignedRuleBundle(signingSeed, {
      generation,
      createdAt,
      rules: target.rules,
    });
  } catch (err) {
    throw new CatalogError(422, err instanceof Error ? err.message : 'invalid rollback bundle');
  }
  const counts = ruleSummary(signed.rules);
  const id = bundleId(generation, signed.digest);
  const now = new Date();
  try {
    await db.transaction(async (tx) => {
      await tx.update(ruleCatalogBundles)
        .set({ status: 'superseded' })
        .where(eq(ruleCatalogBundles.id, active.id));
      await tx.insert(ruleCatalogBundles).values({
        id,
        format: RULE_BUNDLE_FORMAT,
        generation,
        createdAt: new Date(signed.createdAt),
        uploadedBy: actor,
        status: 'active',
        rules: signed.rules,
        ruleCount: counts.ruleCount,
        enabledCount: counts.enabledCount,
        enforceCount: counts.enforceCount,
        digest: signed.digest,
        signature: signed.signature,
        note: (opts.note ?? `rollback to generation ${target.generation} (${target.id})`).slice(0, 500),
        rollbackOf: target.id,
        activatedAt: now,
        activatedBy: actor,
      });
    });
  } catch (err) {
    if ((err as { code?: string }).code === '23505') {
      throw new CatalogError(409, 'rule bundle generation conflict; retry rollback');
    }
    throw err;
  }
  const created = await loadBundleById(db, id);
  return { bundle: created!, rolledBackTo: target, previous: active };
}

export function actionRuleEvent(row: typeof actionEvents.$inferSelect): Record<string, unknown> {
  return {
    eventId: row.id,
    sessionId: row.sessionId,
    ...(row.turnId ? { turnId: row.turnId } : {}),
    seq: row.seq,
    ts: row.ts.toISOString(),
    toolName: row.toolName,
    kind: row.kind,
    toolClass: row.toolClass,
    ...(row.input !== null && row.input !== undefined ? { input: row.input } : {}),
    ...(row.targetHost ? { targetHost: row.targetHost } : {}),
    ...(row.targetPath ? { targetPath: row.targetPath } : {}),
    ...(row.riskSignals ? { riskSignals: row.riskSignals } : {}),
    ...(row.eventType ? { eventType: row.eventType } : {}),
    ...(row.toolCallId ? { toolCallId: row.toolCallId } : {}),
    ...(row.subAgentId ? { subAgentId: row.subAgentId } : {}),
    ...(row.sourceType ? { sourceType: row.sourceType } : {}),
    ...((row.sourcePath || row.sourceRecordIndex !== null || row.sourceRecordSha256)
      ? {
        sourceRef: {
          ...(row.sourcePath ? { sourcePath: row.sourcePath } : {}),
          ...(row.sourceRecordIndex !== null ? { recordIndex: row.sourceRecordIndex } : {}),
          ...(row.sourceRecordSha256 ? { recordSha256: row.sourceRecordSha256 } : {}),
        },
      }
      : {}),
    ...(row.confidence ? { confidence: row.confidence } : {}),
    ...(row.commandDialect ? { commandDialect: row.commandDialect } : {}),
    ...(row.decision ? { decision: row.decision } : {}),
    ...(row.exitCode !== null ? { exitCode: row.exitCode } : {}),
    ...(row.durationMs !== null ? { durationMs: row.durationMs } : {}),
    ...(row.diffSha256 ? { diffSha256: row.diffSha256 } : {}),
    ...(row.diffBytes !== null ? { diffBytes: row.diffBytes } : {}),
    machineId: row.machineId,
    agentId: row.agentId,
    userEmail: row.userEmail,
  };
}

export interface CatalogPreview {
  summary: ReturnType<typeof ruleSummary>;
  diff: ReturnType<typeof diffRuleSets>;
  matches: {
    ruleId: string;
    severity: string;
    enforce: boolean;
    matches: number;
    sessions: number;
    projectedEnforcementMatches: number;
  }[];
  sample: {
    eventsEvaluated: number;
    sessionsEvaluated: number;
    windowStart: string | null;
    windowEnd: string | null;
  };
  enforcementProjection: {
    mode: 'observe-preview';
    enforceEnabledRules: number;
    enforceRuleMatches: number;
    note: string;
  };
}

export async function previewRuleSet(
  db: Db,
  rules: Rule[],
  opts: { sampleLimit?: number } = {},
): Promise<CatalogPreview> {
  const active = await loadActiveBundle(db);
  const sorted = sortRulesById(validateRuleBundleRules(rules));
  const summary = ruleSummary(sorted);
  const diff = diffRuleSets(active?.rules ?? [], sorted);
  const sampleLimit = Math.min(Math.max(opts.sampleLimit ?? 1000, 1), 2000);
  const rows = await db.select().from(actionEvents)
    .orderBy(desc(actionEvents.ts), desc(actionEvents.id))
    .limit(sampleLimit);
  const bySession = new Map<string, Record<string, unknown>[]>();
  let windowStart: string | null = null;
  let windowEnd: string | null = null;
  for (const row of rows) {
    const ts = row.ts.toISOString();
    if (!windowStart || ts < windowStart) windowStart = ts;
    if (!windowEnd || ts > windowEnd) windowEnd = ts;
    const list = bySession.get(row.sessionId) ?? [];
    list.push(actionRuleEvent(row));
    bySession.set(row.sessionId, list);
  }
  for (const events of bySession.values()) {
    events.sort((a, b) => {
      const tsA = String(a['ts'] ?? '');
      const tsB = String(b['ts'] ?? '');
      if (tsA !== tsB) return tsA < tsB ? -1 : 1;
      return Number(a['seq'] ?? 0) - Number(b['seq'] ?? 0);
    });
  }
  const engine = new RuleEngine(sorted);
  const matches: CatalogPreview['matches'] = [];
  let enforceRuleMatches = 0;
  for (const ruleId of engine.listEnabledIds()) {
    const rule = engine.getRule(ruleId)!;
    let totalMatches = 0;
    let sessions = 0;
    for (const events of bySession.values()) {
      if (rule.match) {
        let hits = 0;
        for (const event of events) {
          if (engine.matchEvent(ruleId, event)) hits++;
        }
        if (hits > 0) sessions++;
        totalMatches += hits;
      } else {
        const result = engine.matchStream(ruleId, events);
        if (result.matched) sessions++;
        totalMatches += result.sequences.length;
      }
    }
    if (rule.enforce) enforceRuleMatches += totalMatches;
    matches.push({
      ruleId,
      severity: rule.severity,
      enforce: rule.enforce,
      matches: totalMatches,
      sessions,
      projectedEnforcementMatches: rule.enforce ? totalMatches : 0,
    });
  }
  matches.sort((a, b) => b.matches - a.matches || a.ruleId.localeCompare(b.ruleId));
  return {
    summary,
    diff,
    matches,
    sample: {
      eventsEvaluated: rows.length,
      sessionsEvaluated: bySession.size,
      windowStart,
      windowEnd,
    },
    enforcementProjection: {
      mode: 'observe-preview',
      enforceEnabledRules: summary.enforceCount,
      enforceRuleMatches,
      note: 'Preview only: enforcement is opt-in and never applied by catalog upload, rollout, or preview. Sensors apply detection rules observe-only unless a signed policy and local hook select enforcement.',
    },
  };
}


