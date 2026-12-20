/**
 * Historical rule dry-run + false-positive review labels.
 *
 * Dry-run evaluates candidate rules over a bounded, filtered sample of
 * historical action events in session order and returns redacted event
 * metadata for operator review. It is observe-only: no enforcement, no
 * findings, and no mutations. Review labels are persisted separately and
 * joined back into each dry-run response.
 */
import { and, desc, eq, gte, inArray, lt } from 'drizzle-orm';
import { z } from 'zod';
import type { Db } from '../db/client.js';
import { actionEvents } from '../db/schema.js';
import { ruleDryRunReviews } from '../db/schema17.js';
import { parseDateRange } from '../api/pagination.js';
import { RuleEngine } from './evaluate.js';
import type { Rule } from './schema.js';
import { actionRuleEvent } from './catalog.js';

export type ReviewLabel = 'false_positive' | 'true_positive';
export const REVIEW_LABELS: ReviewLabel[] = ['false_positive', 'true_positive'];

export class DryRunError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export const DryRunFiltersSchema = z.object({
  machine: z.string().min(1).max(128).optional(),
  tool: z.string().min(1).max(200).optional(),
  user: z.string().min(1).max(200).optional(),
  agent: z.string().min(1).max(200).optional(),
  session: z.string().min(1).max(200).optional(),
  from: z.string().regex(DATE_RE).optional(),
  to: z.string().regex(DATE_RE).optional(),
}).strict();

export type DryRunFilters = z.infer<typeof DryRunFiltersSchema>;

export interface DryRunMatch {
  ruleId: string;
  ruleVersion: string;
  severity: string;
  enforce: boolean;
  eventId: string;
  eventIds: string[];
  sessionId: string;
  machineId: string;
  agentId: string;
  userEmail: string;
  ts: string;
  toolName: string;
  toolClass: string;
  eventType: string | null;
  targetHost: string | null;
  targetPath: string | null;
  inputPreview: string | null;
  sourcePath: string | null;
  sourceRecordIndex: number | null;
  label: ReviewLabel | null;
  note: string | null;
  reviewedBy: string | null;
  reviewedAt: string | null;
}

export interface DryRunRuleSummary {
  ruleId: string;
  ruleVersion: string;
  severity: string;
  enforce: boolean;
  matches: number;
  sessions: number;
  falsePositive: number;
  truePositive: number;
  unreviewed: number;
}

export interface DryRunResult {
  sample: {
    eventsScanned: number;
    sessionsScanned: number;
    windowStart: string | null;
    windowEnd: string | null;
    sampleLimit: number;
    matchesTruncated: boolean;
    filters: DryRunFilters;
  };
  summary: {
    ruleCount: number;
    enabledCount: number;
    evaluatedCount: number;
    enforceCount: number;
    totalMatches: number;
    falsePositive: number;
    truePositive: number;
    unreviewed: number;
  };
  rules: DryRunRuleSummary[];
  matches: DryRunMatch[];
  enforcementProjection: {
    mode: 'observe-dry-run';
    enforceEnabledRules: number;
    enforceRuleMatches: number;
    note: string;
  };
}

export interface DryRunOptions {
  rules: Rule[];
  ruleIds?: string[];
  filters?: DryRunFilters;
  /** Maximum match rows returned (1..200). */
  limit?: number;
  /** Maximum historical events scanned (1..5000). */
  sampleLimit?: number;
}

const MAX_COLLECTED_MATCHES = 5000;
const MAX_REVIEW_LABELS = 20_000;

export async function runRuleDryRun(db: Db, opts: DryRunOptions): Promise<DryRunResult> {
  const filters = opts.filters ?? {};
  const range = parseDateRange(filters.from, filters.to);
  if (!range.ok) throw new DryRunError(422, 'invalid date range');
  const sampleLimit = Math.min(Math.max(Math.trunc(opts.sampleLimit ?? 2000), 1), 5000);
  const resultLimit = Math.min(Math.max(Math.trunc(opts.limit ?? 100), 1), 200);

  let engine: RuleEngine;
  try {
    engine = new RuleEngine(opts.rules);
  } catch (err) {
    throw new DryRunError(422, err instanceof Error ? err.message : 'invalid rule set');
  }
  const allEnabled = engine.listEnabledIds();
  let activeRuleIds = allEnabled;
  if (opts.ruleIds && opts.ruleIds.length > 0) {
    const requested = [...new Set(opts.ruleIds)];
    for (const id of requested) {
      const rule = engine.getRule(id);
      if (!rule || !rule.enabled) throw new DryRunError(422, `rule ${JSON.stringify(id)} not found or disabled`);
    }
    const set = new Set(requested);
    activeRuleIds = allEnabled.filter((id) => set.has(id));
  }

  let q = db.select().from(actionEvents).$dynamic();
  const conditions = [];
  if (filters.machine) conditions.push(eq(actionEvents.machineId, filters.machine));
  if (filters.tool) conditions.push(eq(actionEvents.toolName, filters.tool));
  if (filters.user) conditions.push(eq(actionEvents.userEmail, filters.user));
  if (filters.agent) conditions.push(eq(actionEvents.agentId, filters.agent));
  if (filters.session) conditions.push(eq(actionEvents.sessionId, filters.session));
  if (range.from) conditions.push(gte(actionEvents.ts, range.from));
  if (range.before) conditions.push(lt(actionEvents.ts, range.before));
  if (conditions.length > 0) q = q.where(and(...conditions));
  const rows = await q
    .orderBy(desc(actionEvents.ts), desc(actionEvents.id))
    .limit(sampleLimit);

  interface SessionStream {
    sessionId: string;
    rows: typeof rows;
    views: Record<string, unknown>[];
  }
  const grouped = new Map<string, typeof rows>();
  let windowStart: string | null = null;
  let windowEnd: string | null = null;
  for (const row of rows) {
    const list = grouped.get(row.sessionId) ?? [];
    list.push(row);
    grouped.set(row.sessionId, list);
    const ts = row.ts.toISOString();
    if (!windowStart || ts < windowStart) windowStart = ts;
    if (!windowEnd || ts > windowEnd) windowEnd = ts;
  }
  const streams: SessionStream[] = [];
  for (const [sessionId, list] of grouped) {
    list.sort((a, b) => {
      const ta = a.ts.getTime();
      const tb = b.ts.getTime();
      if (ta !== tb) return ta - tb;
      if (a.seq !== b.seq) return a.seq - b.seq;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    streams.push({ sessionId, rows: list, views: list.map((r) => actionRuleEvent(r)) });
  }

  const labels = new Map<string, typeof ruleDryRunReviews.$inferSelect>();
  if (activeRuleIds.length > 0) {
    const reviewRows = await db.select().from(ruleDryRunReviews)
      .where(inArray(ruleDryRunReviews.ruleId, activeRuleIds))
      .orderBy(desc(ruleDryRunReviews.reviewedAt))
      .limit(MAX_REVIEW_LABELS);
    for (const review of reviewRows) labels.set(`${review.ruleId}|${review.eventId}`, review);
  }

  const totals = new Map<string, {
    matches: number;
    sessions: Set<string>;
    falsePositive: number;
    truePositive: number;
    unreviewed: number;
  }>();
  for (const id of activeRuleIds) {
    totals.set(id, { matches: 0, sessions: new Set(), falsePositive: 0, truePositive: 0, unreviewed: 0 });
  }
  const collected: DryRunMatch[] = [];
  let totalMatches = 0;

  const recordMatch = (
    rule: Rule,
    sessionId: string,
    row: typeof rows[number],
    eventIds: string[],
  ): void => {
    const total = totals.get(rule.id)!;
    total.matches++;
    total.sessions.add(sessionId);
    const review = labels.get(`${rule.id}|${row.id}`);
    if (review?.label === 'false_positive') total.falsePositive++;
    else if (review?.label === 'true_positive') total.truePositive++;
    else total.unreviewed++;
    totalMatches++;
    if (collected.length >= MAX_COLLECTED_MATCHES) return;
    collected.push({
      ruleId: rule.id,
      ruleVersion: rule.version,
      severity: rule.severity,
      enforce: rule.enforce,
      eventId: row.id,
      eventIds,
      sessionId: row.sessionId,
      machineId: row.machineId,
      agentId: row.agentId,
      userEmail: row.userEmail,
      ts: row.ts.toISOString(),
      toolName: row.toolName,
      toolClass: row.toolClass,
      eventType: row.eventType ?? null,
      targetHost: row.targetHost ?? null,
      targetPath: row.targetPath ?? null,
      inputPreview: row.input ? row.input.slice(0, 240) : null,
      sourcePath: row.sourcePath ?? null,
      sourceRecordIndex: row.sourceRecordIndex ?? null,
      label: review?.label === 'false_positive' || review?.label === 'true_positive' ? review.label : null,
      note: review?.note ? review.note : null,
      reviewedBy: review?.reviewedBy ?? null,
      reviewedAt: review?.reviewedAt.toISOString() ?? null,
    });
  };

  for (const ruleId of activeRuleIds) {
    const rule = engine.getRule(ruleId)!;
    for (const stream of streams) {
      if (rule.match) {
        for (let i = 0; i < stream.views.length; i++) {
          if (engine.matchEvent(ruleId, stream.views[i]!)) {
            const row = stream.rows[i]!;
            recordMatch(rule, stream.sessionId, row, [row.id]);
          }
        }
      } else if (rule.sequence) {
        const result = engine.matchStream(ruleId, stream.views);
        for (const seq of result.sequences) {
          const finalIndex = seq.eventIndexes[seq.eventIndexes.length - 1];
          if (finalIndex === undefined) continue;
          const row = stream.rows[finalIndex];
          if (!row) continue;
          const eventIds = seq.eventIndexes
            .map((index) => stream.rows[index]?.id)
            .filter((id): id is string => typeof id === 'string');
          recordMatch(rule, stream.sessionId, row, eventIds);
        }
      }
    }
  }

  collected.sort((a, b) => {
    if (a.ts !== b.ts) return a.ts < b.ts ? 1 : -1;
    if (a.ruleId !== b.ruleId) return a.ruleId.localeCompare(b.ruleId);
    return a.eventId.localeCompare(b.eventId);
  });
  const returned = collected.slice(0, resultLimit);

  const ruleSummaries: DryRunRuleSummary[] = activeRuleIds.map((id) => {
    const rule = engine.getRule(id)!;
    const total = totals.get(id)!;
    return {
      ruleId: rule.id,
      ruleVersion: rule.version,
      severity: rule.severity,
      enforce: rule.enforce,
      matches: total.matches,
      sessions: total.sessions.size,
      falsePositive: total.falsePositive,
      truePositive: total.truePositive,
      unreviewed: total.unreviewed,
    };
  }).sort((a, b) => b.matches - a.matches || a.ruleId.localeCompare(b.ruleId));

  const evaluatedRules = activeRuleIds.map((id) => engine.getRule(id)!);
  const enforceEnabledRules = evaluatedRules.filter((r) => r.enforce).length;
  const enforceRuleMatches = ruleSummaries
    .filter((r) => r.enforce)
    .reduce((sum, r) => sum + r.matches, 0);
  const falsePositive = ruleSummaries.reduce((sum, r) => sum + r.falsePositive, 0);
  const truePositive = ruleSummaries.reduce((sum, r) => sum + r.truePositive, 0);
  const unreviewed = ruleSummaries.reduce((sum, r) => sum + r.unreviewed, 0);

  return {
    sample: {
      eventsScanned: rows.length,
      sessionsScanned: streams.length,
      windowStart,
      windowEnd,
      sampleLimit,
      matchesTruncated: totalMatches > returned.length,
      filters,
    },
    summary: {
      ruleCount: opts.rules.length,
      enabledCount: allEnabled.length,
      evaluatedCount: activeRuleIds.length,
      enforceCount: opts.rules.filter((r) => r.enabled && r.enforce).length,
      totalMatches,
      falsePositive,
      truePositive,
      unreviewed,
    },
    rules: ruleSummaries,
    matches: returned,
    enforcementProjection: {
      mode: 'observe-dry-run',
      enforceEnabledRules,
      enforceRuleMatches,
      note: 'Historical dry-run only: matches are redacted event metadata for operator review. No enforcement, findings, or rule activation occurs.',
    },
  };
}

export interface UpsertRuleReviewInput {
  ruleId: string;
  ruleVersion: string;
  eventId: string;
  label: ReviewLabel;
  note?: string;
}

export type RuleReviewRow = typeof ruleDryRunReviews.$inferSelect;

export async function upsertRuleReview(
  db: Db,
  input: UpsertRuleReviewInput,
  reviewer: string,
): Promise<RuleReviewRow> {
  const [event] = await db.select().from(actionEvents)
    .where(eq(actionEvents.id, input.eventId)).limit(1);
  if (!event) throw new DryRunError(422, 'action event not found');
  const now = new Date();
  const values = {
    ruleId: input.ruleId,
    eventId: input.eventId,
    ruleVersion: input.ruleVersion,
    sessionId: event.sessionId,
    machineId: event.machineId,
    label: input.label,
    note: (input.note ?? '').slice(0, 500),
    reviewedBy: reviewer,
    reviewedAt: now,
  };
  const [row] = await db.insert(ruleDryRunReviews).values(values).onConflictDoUpdate({
    target: [ruleDryRunReviews.ruleId, ruleDryRunReviews.eventId],
    set: {
      ruleVersion: values.ruleVersion,
      sessionId: values.sessionId,
      machineId: values.machineId,
      label: values.label,
      note: values.note,
      reviewedBy: values.reviewedBy,
      reviewedAt: values.reviewedAt,
    },
  }).returning();
  return row!;
}

export interface ListRuleReviewsOptions {
  ruleId?: string;
  label?: ReviewLabel;
  limit?: number;
}

export async function listRuleReviews(
  db: Db,
  opts: ListRuleReviewsOptions = {},
): Promise<RuleReviewRow[]> {
  const limit = Math.min(Math.max(Math.trunc(opts.limit ?? 100), 1), 500);
  let q = db.select().from(ruleDryRunReviews).$dynamic();
  const conditions = [];
  if (opts.ruleId) conditions.push(eq(ruleDryRunReviews.ruleId, opts.ruleId));
  if (opts.label) conditions.push(eq(ruleDryRunReviews.label, opts.label));
  if (conditions.length > 0) q = q.where(and(...conditions));
  return q.orderBy(
    desc(ruleDryRunReviews.reviewedAt),
    desc(ruleDryRunReviews.ruleId),
    desc(ruleDryRunReviews.eventId),
  ).limit(limit);
}
