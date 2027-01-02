/**
 * Investigation cases API — create scoped cases from server records, browse
 * session trees/events/pivots, and export signed portable bundles. Viewer
 * access is scoped to the case owner email; mutations require human analyst+.
 */
import { Hono } from 'hono';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { and, desc, eq, exists, gte, inArray, lt, sql } from 'drizzle-orm';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { Db } from '../db/client.js';
import { sessions, actionEvents } from '../db/schema.js';
import { cases } from '../db/schema14.js';
import { ActionEventSchema, IngestBatchSchema } from '../schema/events.js';
import type { ActionEvent, IngestBatch, Session } from '../schema/events.js';
import { persistBatch } from '../db/persist.js';
import type { Principal } from '../auth/auth.js';
import { requireRole, scopedEmail } from '../auth/auth.js';
import { intParam } from '../api/params.js';
import { afterCursor, cursorIsValid, decodeCursor, parseDateRange, renderPage } from '../api/pagination.js';
import { appendAudit } from '../audit/chain.js';
import {
  buildCaseTarGz, buildSignedCaseBundle, collectCaseFindings, collectCaseIndicators,
  collectCaseRecords, collectCaseSessions, verifyPortableBundle,
} from './bundle.js';
import type { CaseRow } from './bundle.js';

const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

const CreateCaseSchema = z.object({
  title: z.string().trim().min(1).max(200),
  description: z.string().max(2000).optional(),
  caseId: z.string().regex(CASE_ID_RE).optional(),
  sessionIds: z.array(z.string().min(1).max(200)).min(1).max(200).optional(),
  machine: z.string().min(1).max(128).optional(),
  user: z.string().email().max(200).optional(),
  tool: z.string().min(1).max(100).optional(),
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
}).strict();

export interface CasesApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** ML-DSA-65 operational seed (audit/policy signing hierarchy). */
  signingSeed?: Uint8Array;
}

function generatedCaseId(now: Date): string {
  const day = now.toISOString().slice(0, 10).replaceAll('-', '');
  return `case-${day}-${randomBytes(4).toString('hex')}`;
}

function canReadCase(p: Principal, row: CaseRow): boolean {
  return p.role !== 'viewer' || row.ownerEmail === p.email;
}

function iso(v: Date | string | null | undefined): string | null {
  if (!v) return null;
  return v instanceof Date ? v.toISOString() : new Date(v).toISOString();
}

function ndjsonRecords(buf: Buffer): Record<string, unknown>[] {
  if (buf.length === 0) return [];
  const text = buf.toString('utf8');
  if (!text.endsWith('\n')) throw new Error('record file not newline terminated');
  return text.slice(0, -1).split('\n').map((line) => {
    const row = JSON.parse(line) as unknown;
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('record must be an object');
    return row as Record<string, unknown>;
  });
}

function requiredString(rec: Record<string, unknown>, key: string): string {
  const value = rec[key];
  if (typeof value !== 'string' || value.length === 0 || value.length > 1024) {
    throw new Error(`record missing ${key}`);
  }
  return value;
}

function buildImportBatch(sessionBuf: Buffer, eventBuf: Buffer, principal: Principal, now: Date): IngestBatch {
  const sessionsById = new Map<string, Session>();
  for (const rec of ndjsonRecords(sessionBuf)) {
    const sessionId = requiredString(rec, 'sessionId');
    const externalSessionId = requiredString(rec, 'externalSessionId');
    const nested = rec['attribution'];
    const nestedObj = nested && typeof nested === 'object' && !Array.isArray(nested)
      ? nested as Record<string, unknown> : undefined;
    const attr = {
      toolSlug: requiredString(nestedObj ?? rec, 'toolSlug'),
      agentId: requiredString(nestedObj ?? rec, 'agentId'),
      userEmail: requiredString(nestedObj ?? rec, 'userEmail'),
      machineId: requiredString(nestedObj ?? rec, 'machineId'),
      hostname: requiredString(nestedObj ?? rec, 'hostname'),
    };
    const session: Session = {
      sessionId, externalSessionId, attribution: attr,
      startedAt: requiredString(rec, 'startedAt'),
      turns: [],
      actions: [],
      ...(typeof rec['endedAt'] === 'string' ? { endedAt: rec['endedAt'] } : {}),
      ...(typeof rec['repoRemote'] === 'string' ? { repoRemote: rec['repoRemote'] } : {}),
      ...(typeof rec['gitBranch'] === 'string' ? { gitBranch: rec['gitBranch'] } : {}),
      ...(typeof rec['parentSessionId'] === 'string' ? { parentSessionId: rec['parentSessionId'] } : {}),
      ...(typeof rec['sessionTreeId'] === 'string' ? { sessionTreeId: rec['sessionTreeId'] } : {}),
      ...(typeof rec['subAgentId'] === 'string' ? { subAgentId: rec['subAgentId'] } : {}),
      ...(Array.isArray(rec['tags']) ? { tags: rec['tags'].filter((t): t is string => typeof t === 'string').slice(0, 50) } : {}),
    };
    sessionsById.set(sessionId, session);
  }
  for (const rec of ndjsonRecords(eventBuf)) {
    const eventId = requiredString(rec, 'eventId');
    const sessionId = requiredString(rec, 'sessionId');
    const session = sessionsById.get(sessionId);
    if (!session) throw new Error(`event references unknown session ${sessionId}`);
    const ev: ActionEvent = {
      eventId, sessionId,
      seq: typeof rec['seq'] === 'number' ? rec['seq'] : 0,
      ts: requiredString(rec, 'ts'),
      toolName: requiredString(rec, 'toolName'),
      kind: requiredString(rec, 'kind') as ActionEvent['kind'],
      toolClass: requiredString(rec, 'toolClass') as ActionEvent['toolClass'],
      ...(typeof rec['input'] === 'string' ? { input: rec['input'] } : {}),
      ...(typeof rec['targetHost'] === 'string' ? { targetHost: rec['targetHost'] } : {}),
      ...(typeof rec['targetPath'] === 'string' ? { targetPath: rec['targetPath'] } : {}),
      ...(Array.isArray(rec['riskSignals']) ? { riskSignals: rec['riskSignals'] as ActionEvent['riskSignals'] } : {}),
      ...(typeof rec['eventType'] === 'string' ? { eventType: rec['eventType'] as ActionEvent['eventType'] } : {}),
      ...(typeof rec['toolCallId'] === 'string' ? { toolCallId: rec['toolCallId'] } : {}),
      ...(typeof rec['subAgentId'] === 'string' ? { subAgentId: rec['subAgentId'] } : {}),
      ...(typeof rec['sourceType'] === 'string' ? { sourceType: rec['sourceType'] as ActionEvent['sourceType'] } : {}),
      ...(rec['sourceRef'] && typeof rec['sourceRef'] === 'object' && !Array.isArray(rec['sourceRef'])
        ? { sourceRef: rec['sourceRef'] as ActionEvent['sourceRef'] } : {}),
      ...(typeof rec['confidence'] === 'string' ? { confidence: rec['confidence'] as ActionEvent['confidence'] } : {}),
      ...(typeof rec['commandDialect'] === 'string' ? { commandDialect: rec['commandDialect'] as ActionEvent['commandDialect'] } : {}),
      ...(typeof rec['decision'] === 'string' ? { decision: rec['decision'] as ActionEvent['decision'] } : {}),
      ...(typeof rec['exitCode'] === 'number' ? { exitCode: rec['exitCode'] } : {}),
      ...(typeof rec['durationMs'] === 'number' ? { durationMs: rec['durationMs'] } : {}),
      ...(typeof rec['diffSha256'] === 'string' ? { diffSha256: rec['diffSha256'] } : {}),
      ...(typeof rec['diffBytes'] === 'number' ? { diffBytes: rec['diffBytes'] } : {}),
    };
    session.actions.push(ev);
  }
  const sessions = [...sessionsById.values()].sort((a, b) => a.sessionId.localeCompare(b.sessionId));
  if (sessions.length === 0) throw new Error('bundle contains no sessions');
  const first = sessions[0]!;
  const batch = {
    batchId: '', schemaVersion: 2,
    attribution: first.attribution,
    pushedAt: now.toISOString(),
    sessions,
  } as IngestBatch;
  batch.batchId = 'batch_case_import_' + createHash('sha256').update(JSON.stringify(batch)).digest('hex').slice(0, 32);
  return batch;
}

export function casesRoutes(opts: CasesApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  const loadCase = async (caseId: string): Promise<CaseRow | undefined> => {
    const [row] = await db.select().from(cases).where(eq(cases.id, caseId)).limit(1);
    return row;
  };

  app.get('/api/v1/cases', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const limit = intParam(c.req.query('limit'), 50, 1, 200);
    const rawCursor = c.req.query('after');
    if (!cursorIsValid(rawCursor)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(rawCursor);
    const status = c.req.query('status');
    if (status && status !== 'open' && status !== 'closed') return c.json({ error: 'invalid status' }, 422);
    const owner = scopedEmail(p, c.req.query('user'));
    let q = db.select().from(cases).$dynamic();
    const conditions = [];
    if (status) conditions.push(eq(cases.status, status));
    if (owner) conditions.push(eq(cases.ownerEmail, owner));
    if (cursor) conditions.push(afterCursor(cases.createdAt, cases.id, cursor));
    if (conditions.length > 0) q = q.where(and(...conditions));
    const fetched = await q.orderBy(desc(cases.createdAt), desc(cases.id)).limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.createdAt, (r) => r.id);
    return c.json({ cases: page.rows, nextCursor: page.nextCursor });
  });

  app.post('/api/v1/cases', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'human analyst required' }, 403);
    const body = await c.req.json().catch(() => null);
    const parsed = CreateCaseSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'invalid case payload', issues: parsed.error.issues.slice(0, 8) }, 422);
    }
    const input = parsed.data;
    const hasIds = Boolean(input.sessionIds && input.sessionIds.length > 0);
    const hasFilters = Boolean(input.machine || input.user || input.tool || input.from || input.to);
    if (hasIds && hasFilters) return c.json({ error: 'use sessionIds or scope filters, not both' }, 422);
    if (!hasIds && !hasFilters) return c.json({ error: 'case scope requires sessionIds or at least one filter' }, 422);

    let sessionRows;
    let requestedIds: string[] = [];
    if (hasIds) {
      requestedIds = [...new Set(input.sessionIds!)];
      if (requestedIds.length > 200) return c.json({ error: 'sessionIds max 200' }, 422);
      sessionRows = await db.select().from(sessions)
        .where(inArray(sessions.id, requestedIds))
        .orderBy(desc(sessions.startedAt)).limit(201);
      if (sessionRows.length !== requestedIds.length) {
        return c.json({ error: 'one or more sessions not found' }, 422);
      }
    } else {
      const range = parseDateRange(input.from, input.to);
      if (!range.ok) return c.json({ error: 'invalid date range' }, 422);
      let q = db.select().from(sessions).$dynamic();
      const conditions = [];
      if (input.machine) conditions.push(eq(sessions.machineId, input.machine));
      if (input.user) conditions.push(eq(sessions.userEmail, input.user));
      if (input.tool) conditions.push(eq(sessions.toolSlug, input.tool));
      if (range.from) conditions.push(gte(sessions.startedAt, range.from));
      if (range.before) conditions.push(lt(sessions.startedAt, range.before));
      if (conditions.length > 0) q = q.where(and(...conditions));
      sessionRows = await q.orderBy(desc(sessions.startedAt)).limit(201);
      if (sessionRows.length === 0) return c.json({ error: 'case scope matched no sessions' }, 422);
      if (sessionRows.length > 200) return c.json({ error: 'case scope matches more than 200 sessions; narrow scope' }, 422);
    }
    const sessionIds = sessionRows.map((s) => s.id).sort();
    const owners = [...new Set(sessionRows.map((s) => s.userEmail))];
    const ownerEmail = owners.length === 1 ? owners[0]! : p.email;
    const now = new Date();
    const caseId = input.caseId ?? generatedCaseId(now);
    const existing = await loadCase(caseId);
    if (existing) return c.json({ error: 'case already exists' }, 409);

    const data = await collectCaseRecords(db, caseId, sessionIds);
    try {
      await db.insert(cases).values({
        id: caseId, title: input.title, description: input.description ?? '',
        status: 'open', ownerEmail, createdBy: p.email, scope: { sessionIds },
        sessionCount: data.sessions.length, eventCount: data.events.length,
        findingCount: data.findings.length, indicatorCount: data.indicators.length,
        source: 'server', createdAt: now, updatedAt: now,
      });
    } catch (err) {
      if ((err as { code?: string }).code === '23505') return c.json({ error: 'case already exists' }, 409);
      throw err;
    }
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'case.create', target: caseId,
      detail: {
        title: input.title.slice(0, 200), sessions: data.sessions.length,
        events: data.events.length, findings: data.findings.length,
        indicators: data.indicators.length, ownerEmail,
      },
    });
    const row = await loadCase(caseId);
    return c.json({ case: row }, 201);
  });

  app.post('/api/v1/cases/import', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'human analyst required' }, 403);
    if (!opts.signingSeed) {
      return c.json({ error: 'case signing not configured (APERTURE_AUDIT_SIGNING_SEED / APERTURE_POLICY_SIGNING_SEED)' }, 503);
    }
    const raw = await c.req.json().catch(() => null) as { files?: unknown } | null;
    if (!raw || typeof raw !== 'object' || !raw.files || typeof raw.files !== 'object' || Array.isArray(raw.files)) {
      return c.json({ error: 'bundle files map required' }, 422);
    }
    const filesObj = raw.files as Record<string, unknown>;
    if (!Object.values(filesObj).every((v) => typeof v === 'string')) {
      return c.json({ error: 'bundle files must be base64 strings' }, 422);
    }
    let verified;
    try {
      const publicKey = ml_dsa65.keygen(opts.signingSeed).publicKey;
      verified = verifyPortableBundle(filesObj as Record<string, string>, publicKey);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'invalid bundle' }, 422);
    }
    let batch: IngestBatch;
    try {
      batch = buildImportBatch(
        verified.files['sessions.ndjson']!,
        verified.files['events.ndjson']!,
        p, new Date(),
      );
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'invalid imported records' }, 422);
    }
    const parsed = IngestBatchSchema.safeParse(batch);
    if (!parsed.success) return c.json({ error: 'imported records failed schema validation' }, 422);
    const caseId = verified.manifest.caseId;
    if (await loadCase(caseId)) return c.json({ error: 'case already exists' }, 409);
    const now = new Date();
    const stats = await persistBatch(db, parsed.data);
    const sessionIds = parsed.data.sessions.map((s) => s.sessionId).sort();
    let title = `Imported case ${caseId}`;
    let description = '';
    if (verified.files['case.json']) {
      try {
        const meta = JSON.parse(verified.files['case.json'].toString('utf8')) as Record<string, unknown>;
        if (typeof meta['title'] === 'string' && meta['title'].trim()) title = meta['title'].trim().slice(0, 200);
        if (typeof meta['description'] === 'string') description = meta['description'].slice(0, 2000);
      } catch { /* optional metadata; bundle contract already verified */ }
    }
    const data = await collectCaseRecords(db, caseId, sessionIds);
    try {
      await db.insert(cases).values({
        id: caseId, title, description, status: 'open',
        ownerEmail: p.email, createdBy: p.email, scope: { sessionIds },
        sessionCount: data.sessions.length, eventCount: data.events.length,
        findingCount: data.findings.length, indicatorCount: data.indicators.length,
        source: 'imported', createdAt: now, updatedAt: now,
      });
    } catch (err) {
      if ((err as { code?: string }).code === '23505') return c.json({ error: 'case already exists' }, 409);
      throw err;
    }
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'case.import', target: caseId,
      detail: {
        source: 'portable-bundle', sessions: data.sessions.length,
        events: data.events.length, persistedSessions: stats.sessions, persistedActions: stats.actions,
      },
    });
    const row = await loadCase(caseId);
    return c.json({ case: row, imported: { sessions: data.sessions.length, events: data.events.length } }, 201);
  });

  app.get('/api/v1/cases/:caseId', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const row = await loadCase(c.req.param('caseId'));
    if (!row || !canReadCase(p, row)) return c.json({ error: 'not found' }, 404);
    const sessionIds = row.scope?.sessionIds ?? [];
    const sessionRows = await collectCaseSessions(db, sessionIds);
    let actionCounts: { sessionId: string; count: number }[] = [];
    if (sessionIds.length > 0) {
      actionCounts = await db.select({
        sessionId: actionEvents.sessionId,
        count: sql<number>`count(*)::int`,
      }).from(actionEvents).where(inArray(actionEvents.sessionId, sessionIds)).groupBy(actionEvents.sessionId);
    }
    const countMap = new Map(actionCounts.map((r) => [r.sessionId, r.count]));
    const sessionTree = sessionRows.map((s) => ({
      sessionId: s.id, externalSessionId: s.externalSessionId, toolSlug: s.toolSlug,
      agentId: s.agentId, userEmail: s.userEmail, machineId: s.machineId,
      hostname: s.hostname, startedAt: iso(s.startedAt), endedAt: iso(s.endedAt),
      repoRemote: s.repoRemote, gitBranch: s.gitBranch,
      parentSessionId: s.parentSessionId, sessionTreeId: s.sessionTreeId,
      subAgentId: s.subAgentId, tags: s.tags ?? [], actionCount: countMap.get(s.id) ?? 0,
    }));
    const findings = await collectCaseFindings(db, sessionRows);
    const indicators = await collectCaseIndicators(db, sessionRows, sessionIds);
    return c.json({
      case: row,
      sessionTree,
      findings: findings.map((f) => ({
        id: f.id, rule: f.rule, severity: f.severity, status: f.status, title: f.title,
        machineId: f.machineId, agentId: f.agentId, ownerEmail: f.ownerEmail,
        occurrenceCount: f.occurrenceCount, firstSeenAt: iso(f.firstSeenAt),
        lastSeenAt: iso(f.lastSeenAt), evidence: f.evidence,
      })),
      indicators,
    });
  });

  app.get('/api/v1/cases/:caseId/events', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const row = await loadCase(c.req.param('caseId'));
    if (!row || !canReadCase(p, row)) return c.json({ error: 'not found' }, 404);
    const limit = intParam(c.req.query('limit'), 100, 1, 500);
    const rawCursor = c.req.query('after');
    if (!cursorIsValid(rawCursor)) return c.json({ error: 'invalid cursor' }, 422);
    const cursor = decodeCursor(rawCursor);
    const sessionIds = row.scope?.sessionIds ?? [];
    if (sessionIds.length === 0) return c.json({ events: [] });
    const session = c.req.query('session');
    if (session && !sessionIds.includes(session)) return c.json({ error: 'session not in case' }, 422);
    const conditions = [inArray(actionEvents.sessionId, session ? [session] : sessionIds)];
    const eventId = c.req.query('eventId');
    if (eventId !== undefined) {
      if (!session || rawCursor !== undefined || !ActionEventSchema.shape.eventId.safeParse(eventId).success) {
        return c.json({ error: 'eventId requires a valid event ID, a session and no cursor' }, 422);
      }
      conditions.push(eq(actionEvents.id, eventId), exists(db.select({ id: sessions.id }).from(sessions).where(and(
        eq(sessions.id, actionEvents.sessionId),
        eq(sessions.machineId, actionEvents.machineId),
        eq(sessions.userEmail, actionEvents.userEmail),
      ))));
    }
    if (cursor) conditions.push(afterCursor(actionEvents.ts, actionEvents.id, cursor));
    const fetched = await db.select().from(actionEvents)
      .where(and(...conditions))
      .orderBy(desc(actionEvents.ts), desc(actionEvents.id))
      .limit(limit + 1);
    const page = renderPage(fetched, limit, (r) => r.ts, (r) => r.id);
    return c.json({ events: page.rows, nextCursor: page.nextCursor });
  });

  app.get('/api/v1/cases/:caseId/export', async (c) => {
    const p = await principal(c);
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const row = await loadCase(c.req.param('caseId'));
    if (!row || !canReadCase(p, row)) return c.json({ error: 'not found' }, 404);
    if (!opts.signingSeed) {
      return c.json({ error: 'case signing not configured (APERTURE_AUDIT_SIGNING_SEED / APERTURE_POLICY_SIGNING_SEED)' }, 503);
    }
    const format = c.req.query('format') ?? 'json';
    if (format !== 'json' && format !== 'tar.gz') return c.json({ error: 'format must be json|tar.gz' }, 422);
    const now = new Date();
    await appendAudit(db, {
      id: randomUUID(), actor: p.email, action: 'case.export', target: row.id,
      detail: { format, sessions: row.sessionCount },
    });
    const data = await collectCaseRecords(db, row.id, row.scope?.sessionIds ?? []);
    const bundle = await buildSignedCaseBundle(row, data, opts.signingSeed, now);
    await db.update(cases).set({
      exportCount: sql`${cases.exportCount} + 1`,
      lastExportedAt: now,
      updatedAt: now,
    }).where(eq(cases.id, row.id));
    if (format === 'tar.gz') {
      const tar = buildCaseTarGz(bundle.files, now);
      return c.body(Buffer.from(tar), 200, {
        'Content-Type': 'application/gzip',
        'Content-Disposition': `attachment; filename="${row.id}.tar.gz"`,
      });
    }
    const files: Record<string, string> = {};
    for (const [name, dataBuf] of Object.entries(bundle.files)) {
      files[name] = dataBuf.toString('base64');
    }
    return c.json({
      format: 'aperture-case-bundle-v1',
      caseId: row.id,
      manifest: bundle.manifest,
      signature: bundle.signature.toString('base64'),
      publicKey: bundle.publicKey.toString('base64'),
      files,
    });
  });

  return app;
}
