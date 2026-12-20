/**
 * Rule catalog control plane.
 *
 * GET  /api/v1/rules/catalog                  analyst+ catalog history + active
 * GET  /api/v1/rules/catalog/bundles/:id      analyst+ bundle metadata + rules
 * GET  /api/v1/rules/catalog/bundle           sensor/analyst+ signed active bundle
 * POST /api/v1/rules/catalog/validate         analyst+ validate rules/signed bundle
 * POST /api/v1/rules/catalog/preview          analyst+ observe-only impact preview
 * POST /api/v1/rules/catalog/bundles          admin upload/validate signed (or server-signed) bundle
 * POST /api/v1/rules/catalog/bundles/:id/rollout admin activate staged bundle
 * POST /api/v1/rules/catalog/rollback         admin create+activate higher-generation rollback
 *
 * Every mutation is audit-logged; previews never enforce or mutate.
 */
import { Hono } from 'hono';
import { z } from 'zod';
import type { Db } from '../db/client.js';
import type { Principal } from '../auth/auth.js';
import { isSensor, requireRole } from '../auth/auth.js';
import { appendAudit } from '../audit/chain.js';
import { intParam } from '../api/params.js';
import {
  DryRunError,
  DryRunFiltersSchema,
  REVIEW_LABELS,
  listRuleReviews,
  runRuleDryRun,
  upsertRuleReview,
} from './dryrun.js';
import type { ReviewLabel, RuleReviewRow } from './dryrun.js';
import {
  CatalogError,
  bundleMetadata,
  createStagedBundle,
  diffForRules,
  loadActiveBundle,
  loadBundleById,
  previewRuleSet,
  rollbackCatalog,
  rolloutBundle,
  ruleSummary,
  signedBundleResponse,
} from './catalog.js';
import {
  RULE_BUNDLE_FORMAT,
  RuleBundleError,
  canonicalBundleTime,
  signingPublicKey,
  sortRulesById,
  validateRuleBundleRules,
  verifySignedRuleBundle,
} from './bundle.js';
import { ruleCatalogBundles } from '../db/schema16.js';
import { desc } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';

export interface RuleCatalogApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** ML-DSA-65 operational seed (policy/audit hierarchy). Absent = upload/rollout/rollback fail closed. */
  signingSeed?: Uint8Array;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return undefined;
  return v as Record<string, unknown>;
}

interface ExtractedInput {
  rules: unknown;
  generation?: unknown;
  createdAt?: unknown;
  digest?: unknown;
  signature?: unknown;
  format?: unknown;
  note?: string;
}

function extractInput(raw: unknown): ExtractedInput {
  const rec = asRecord(raw);
  if (Array.isArray(raw)) return { rules: raw };
  if (!rec) throw new CatalogError(422, 'rules or signed bundle payload required');
  const bundle = asRecord(rec['bundle']);
  const source = bundle ?? rec;
  if (!('rules' in source)) throw new CatalogError(422, 'rules array required');
  const note = typeof rec['note'] === 'string' ? rec['note'].slice(0, 500) : undefined;
  return {
    rules: source['rules'],
    generation: source['generation'],
    createdAt: source['createdAt'],
    digest: source['digest'],
    signature: source['signature'],
    format: source['format'],
    ...(note !== undefined ? { note } : {}),
  };
}

function fail(c: { json: (body: unknown, status: number) => Response }, err: unknown): Response {
  if (err instanceof CatalogError) return c.json({ error: err.message }, err.status as 400);
  if (err instanceof RuleBundleError) return c.json({ error: err.message }, 422 as 400);
  if (err instanceof DryRunError) return c.json({ error: err.message }, err.status === 404 ? 404 : 422);
  throw err;
}

const DryRunBodySchema = z.object({
  bundleId: z.string().min(1).max(128).optional(),
  rules: z.unknown().optional(),
  ruleIds: z.array(z.string().min(1).max(128)).min(1).max(100).optional(),
  filters: DryRunFiltersSchema.optional(),
  limit: z.number().int().min(1).max(200).optional(),
  sampleLimit: z.number().int().min(1).max(5000).optional(),
}).strict();

const RuleReviewSchema = z.object({
  ruleId: z.string().min(1).max(128),
  ruleVersion: z.string().min(1).max(64),
  eventId: z.string().min(1).max(128),
  label: z.enum(['false_positive', 'true_positive']),
  note: z.string().max(500).optional(),
}).strict();

function reviewView(row: RuleReviewRow) {
  return { ...row, reviewedAt: row.reviewedAt.toISOString() };
}

export function ruleCatalogRoutes(opts: RuleCatalogApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.get('/api/v1/rules/catalog', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const active = await loadActiveBundle(db);
    const rows = await db.select().from(ruleCatalogBundles)
      .orderBy(desc(ruleCatalogBundles.generation)).limit(100);
    return c.json({
      active: active ? bundleMetadata(active) : null,
      activeRules: active?.rules ?? [],
      bundles: rows.map(bundleMetadata),
      summary: {
        totalBundles: rows.length,
        staged: rows.filter((r) => r.status === 'staged').length,
        activeGeneration: active?.generation ?? null,
        signingConfigured: Boolean(opts.signingSeed && opts.signingSeed.length === 32),
      },
    });
  });

  app.get('/api/v1/rules/catalog/bundle', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    if (!isSensor(p) && !requireRole(p, 'analyst')) return c.json({ error: 'sensor or analyst required' }, 403);
    const active = await loadActiveBundle(db);
    if (!active) return c.json({ error: 'no active rule catalog' }, 404);
    return c.json(signedBundleResponse(active));
  });

  app.get('/api/v1/rules/catalog/bundles/:id', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const row = await loadBundleById(db, c.req.param('id'));
    if (!row) return c.json({ error: 'rule bundle not found' }, 404);
    return c.json({ bundle: bundleMetadata(row), rules: row.rules });
  });

  app.post('/api/v1/rules/catalog/validate', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const raw = await c.req.json().catch(() => null);
    let input: ExtractedInput;
    try {
      input = extractInput(raw);
    } catch (err) {
      return fail(c, err);
    }
    try {
      const suppliedSignature = input.signature !== undefined || input.digest !== undefined;
      if (suppliedSignature) {
        if (!opts.signingSeed || opts.signingSeed.length !== 32) {
          return c.json({ error: 'rule signing not configured (APERTURE_POLICY_SIGNING_SEED / APERTURE_AUDIT_SIGNING_SEED)' }, 503);
        }
        if (input.format !== undefined && input.format !== RULE_BUNDLE_FORMAT) {
          throw new RuleBundleError('unsupported rule bundle format');
        }
        if (typeof input.generation !== 'number' || typeof input.createdAt !== 'string') {
          throw new RuleBundleError('signed bundle requires generation and createdAt');
        }
        const verified = verifySignedRuleBundle({
          format: RULE_BUNDLE_FORMAT,
          generation: input.generation,
          createdAt: input.createdAt,
          rules: input.rules,
          digest: input.digest,
          signature: input.signature,
        }, signingPublicKey(opts.signingSeed));
        const diff = await diffForRules(db, verified.rules);
        return c.json({
          valid: true,
          signatureValid: true,
          summary: ruleSummary(verified.rules),
          diff,
          digest: verified.digest,
          generation: verified.generation,
          createdAt: verified.createdAt,
        });
      }
      const rules = sortRulesById(validateRuleBundleRules(input.rules));
      const diff = await diffForRules(db, rules);
      return c.json({
        valid: true,
        signatureValid: false,
        summary: ruleSummary(rules),
        diff,
        rules,
      });
    } catch (err) {
      return fail(c, err);
    }
  });

  app.post('/api/v1/rules/catalog/preview', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const raw = asRecord(await c.req.json().catch(() => null));
    if (!raw) return c.json({ error: 'preview payload required' }, 422);
    let rules;
    let bundleId: string | undefined;
    try {
      if (typeof raw['bundleId'] === 'string' && raw['bundleId'].length > 0) {
        bundleId = raw['bundleId'];
        const row = await loadBundleById(db, bundleId);
        if (!row) return c.json({ error: 'rule bundle not found' }, 404);
        rules = validateRuleBundleRules(row.rules);
      } else {
        const input = extractInput(raw);
        rules = sortRulesById(validateRuleBundleRules(input.rules));
      }
      const sampleLimit = typeof raw['sampleLimit'] === 'number' && Number.isFinite(raw['sampleLimit'])
        ? Math.trunc(raw['sampleLimit']) : undefined;
      const preview = await previewRuleSet(db, rules, { sampleLimit });
      return c.json({
        valid: true,
        ...(bundleId ? { bundleId } : {}),
        ...preview,
      });
    } catch (err) {
      return fail(c, err);
    }
  });

  app.post('/api/v1/rules/catalog/dry-run', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const raw = await c.req.json().catch(() => null);
    const parsed = DryRunBodySchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'invalid dry-run payload', issues: parsed.error.issues.slice(0, 8) }, 422);
    }
    const body = parsed.data;
    if (!body.bundleId && body.rules === undefined) {
      return c.json({ error: 'bundleId or rules required' }, 422);
    }
    let rules;
    let bundleId: string | undefined;
    try {
      if (body.bundleId) {
        bundleId = body.bundleId;
        const row = await loadBundleById(db, bundleId);
        if (!row) return c.json({ error: 'rule bundle not found' }, 404);
        rules = validateRuleBundleRules(row.rules);
      } else {
        rules = sortRulesById(validateRuleBundleRules(body.rules));
      }
      const result = await runRuleDryRun(db, {
        rules,
        ...(body.ruleIds ? { ruleIds: body.ruleIds } : {}),
        ...(body.filters ? { filters: body.filters } : {}),
        ...(body.limit ? { limit: body.limit } : {}),
        ...(body.sampleLimit ? { sampleLimit: body.sampleLimit } : {}),
      });
      return c.json({ valid: true, ...(bundleId ? { bundleId } : {}), ...result });
    } catch (err) {
      return fail(c, err);
    }
  });

  app.get('/api/v1/rules/catalog/reviews', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const label = c.req.query('label');
    if (label && !REVIEW_LABELS.includes(label as ReviewLabel)) {
      return c.json({ error: 'label must be false_positive|true_positive' }, 422);
    }
    const ruleId = c.req.query('ruleId');
    if (ruleId && ruleId.length > 128) return c.json({ error: 'ruleId too long' }, 422);
    const limit = intParam(c.req.query('limit'), 100, 1, 500);
    const rows = await listRuleReviews(db, {
      ...(ruleId ? { ruleId } : {}),
      ...(label ? { label: label as ReviewLabel } : {}),
      limit,
    });
    return c.json({ reviews: rows.map(reviewView) });
  });

  app.post('/api/v1/rules/catalog/reviews', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'human analyst required' }, 403);
    const raw = await c.req.json().catch(() => null);
    const parsed = RuleReviewSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: 'invalid review payload', issues: parsed.error.issues.slice(0, 8) }, 422);
    }
    try {
      const row = await upsertRuleReview(db, parsed.data, p.email);
      await appendAudit(db, {
        id: randomUUID(), actor: p.email, action: 'rules.review', target: row.ruleId,
        detail: {
          eventId: row.eventId, ruleVersion: row.ruleVersion, label: row.label,
          ...(row.note ? { note: row.note } : {}),
        },
      });
      return c.json({ review: reviewView(row) });
    } catch (err) {
      return fail(c, err);
    }
  });

  app.post('/api/v1/rules/catalog/bundles', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'human admin required' }, 403);
    if (!opts.signingSeed || opts.signingSeed.length !== 32) {
      return c.json({ error: 'rule signing not configured (APERTURE_POLICY_SIGNING_SEED / APERTURE_AUDIT_SIGNING_SEED)' }, 503);
    }
    const raw = await c.req.json().catch(() => null);
    let input: ExtractedInput;
    try {
      input = extractInput(raw);
    } catch (err) {
      return fail(c, err);
    }
    try {
      const externalSigned = input.signature !== undefined;
      if (input.format !== undefined && input.format !== RULE_BUNDLE_FORMAT) {
        throw new CatalogError(422, 'unsupported rule bundle format');
      }
      if (externalSigned && input.createdAt !== undefined) {
        try {
          canonicalBundleTime(String(input.createdAt));
        } catch (err) {
          throw new CatalogError(422, err instanceof Error ? err.message : 'invalid createdAt');
        }
      }
      const row = await createStagedBundle(db, opts.signingSeed, p.email, {
        rules: input.rules,
        note: input.note ?? '',
        generation: input.generation,
        createdAt: input.createdAt,
        signature: input.signature,
        digest: input.digest,
      });
      await appendAudit(db, {
        id: randomUUID(), actor: p.email, action: 'rules.upload', target: row.id,
        detail: {
          generation: row.generation, digest: row.digest,
          ruleCount: row.ruleCount, enabledCount: row.enabledCount,
          enforceCount: row.enforceCount, source: externalSigned ? 'externally-signed' : 'server-signed',
        },
      });
      const diff = await diffForRules(db, row.rules);
      return c.json({
        bundle: bundleMetadata(row),
        validation: { valid: true, signatureValid: true, summary: ruleSummary(row.rules), diff },
      }, 201);
    } catch (err) {
      return fail(c, err);
    }
  });

  app.post('/api/v1/rules/catalog/bundles/:id/rollout', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'human admin required' }, 403);
    try {
      const { bundle, previous } = await rolloutBundle(db, c.req.param('id'), p.email);
      await appendAudit(db, {
        id: randomUUID(), actor: p.email, action: 'rules.rollout', target: bundle.id,
        detail: {
          generation: bundle.generation, digest: bundle.digest,
          previous: previous?.id ?? null, previousGeneration: previous?.generation ?? null,
        },
      });
      return c.json({
        bundle: bundleMetadata(bundle),
        previous: previous ? bundleMetadata(previous) : null,
      });
    } catch (err) {
      return fail(c, err);
    }
  });

  app.post('/api/v1/rules/catalog/rollback', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'admin')) return c.json({ error: 'human admin required' }, 403);
    if (!opts.signingSeed || opts.signingSeed.length !== 32) {
      return c.json({ error: 'rule signing not configured (APERTURE_POLICY_SIGNING_SEED / APERTURE_AUDIT_SIGNING_SEED)' }, 503);
    }
    const raw = (await c.req.json().catch(() => ({}))) as { to?: unknown; note?: unknown };
    if (raw.to !== undefined && (typeof raw.to !== 'string' || raw.to.length === 0 || raw.to.length > 128)) {
      return c.json({ error: 'to must be a bundle id' }, 422);
    }
    if (raw.note !== undefined && (typeof raw.note !== 'string' || raw.note.length > 500)) {
      return c.json({ error: 'note must be <= 500 chars' }, 422);
    }
    try {
      const result = await rollbackCatalog(db, opts.signingSeed, p.email, {
        ...(typeof raw.to === 'string' ? { to: raw.to } : {}),
        ...(typeof raw.note === 'string' ? { note: raw.note } : {}),
      });
      await appendAudit(db, {
        id: randomUUID(), actor: p.email, action: 'rules.rollback', target: result.bundle.id,
        detail: {
          generation: result.bundle.generation, digest: result.bundle.digest,
          rolledBackTo: result.rolledBackTo.id, rolledBackToGeneration: result.rolledBackTo.generation,
          previous: result.previous.id,
        },
      });
      return c.json({
        bundle: bundleMetadata(result.bundle),
        rolledBackTo: bundleMetadata(result.rolledBackTo),
        previous: bundleMetadata(result.previous),
      });
    } catch (err) {
      return fail(c, err);
    }
  });

  return app;
}
