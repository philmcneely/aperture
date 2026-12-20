/**
 * Export registry — one place defines every exportable dataset (plan:
 * datasets live in a registry, not ad-hoc CSV routes). Columns are
 * declared explicitly: CSV header + JSON allowlist come from the same
 * declaration, so a new column can't leak into exports silently.
 *
 * GET /api/v1/export            — list datasets
 * GET /api/v1/export/:dataset   — ?format=csv|json (default json)
 *
 * RBAC: viewer exports are row-scoped to their own email; analyst/admin
 * see all. Credential exports carry REDACTED evidence only (the schema
 * never holds raw values).
 */
import { Hono } from 'hono';
import { eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { sessions, actionEvents, credentialFindings, machineTools } from '../db/schema.js';
import { findings, agents } from '../db/schema2.js';
import { policyDecisions } from '../db/schema3.js';
import { holds, accessReviews } from '../db/schema5.js';
import { machinePosture } from '../analytics/posture.js';
import { indicators } from '../db/schema13.js';
import { intParam } from './params.js';
import type { Principal } from '../auth/auth.js';
import { scopedEmail } from '../auth/auth.js';

interface Column {
  name: string;
  get: (row: Record<string, unknown>) => unknown;
}

interface Dataset {
  description: string;
  columns: Column[];
  /** Email column for viewer row-scoping (undefined = not user-scoped). */
  emailColumn?: string;
  fetch: (db: Db, email: string | undefined, limit: number) => Promise<Record<string, unknown>[]>;
}

function cols<T extends Record<string, unknown>>(names: (keyof T & string)[]): Column[] {
  return names.map((n) => ({ name: n, get: (r) => r[n] }));
}

export const DATASETS: Record<string, Dataset> = {
  sessions: {
    description: 'Agent sessions with attribution',
    emailColumn: 'userEmail',
    columns: cols(['id', 'externalSessionId', 'toolSlug', 'agentId', 'userEmail', 'machineId', 'hostname', 'startedAt', 'endedAt', 'repoRemote', 'gitBranch', 'parentSessionId', 'sessionTreeId', 'subAgentId']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(sessions).$dynamic();
      const rows = email ? await q.where(eq(sessions.userEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  actions: {
    description: 'Action-grain audit trail (redacted inputs)',
    emailColumn: 'userEmail',
    columns: cols(['id', 'sessionId', 'ts', 'toolName', 'kind', 'toolClass', 'input', 'targetHost', 'targetPath', 'riskSignals', 'eventType', 'toolCallId', 'subAgentId', 'sourceType', 'sourcePath', 'sourceRecordIndex', 'sourceRecordSha256', 'confidence', 'commandDialect', 'decision', 'exitCode', 'durationMs', 'diffSha256', 'diffBytes', 'userEmail', 'machineId', 'agentId']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(actionEvents).$dynamic();
      const rows = email ? await q.where(eq(actionEvents.userEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  findings: {
    description: 'Durable findings with lifecycle state',
    emailColumn: 'ownerEmail',
    columns: cols(['id', 'rule', 'severity', 'status', 'title', 'machineId', 'agentId', 'ownerEmail', 'occurrenceCount', 'firstSeenAt', 'lastSeenAt']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(findings).$dynamic();
      const rows = email ? await q.where(eq(findings.ownerEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  agents: {
    description: 'Agent identities and owners',
    emailColumn: 'ownerEmail',
    columns: cols(['id', 'agentId', 'toolSlug', 'machineId', 'hostname', 'ownerEmail', 'sessionCount', 'actionCount']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(agents).$dynamic();
      const rows = email ? await q.where(eq(agents.ownerEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  credentials: {
    description: 'Credential exposures — REDACTED evidence only',
    columns: cols(['id', 'machineId', 'source', 'pattern', 'redacted', 'worldReadable', 'occurrenceCount']),
    fetch: async (db, _email, limit) =>
      (await db.select().from(credentialFindings).limit(limit)) as unknown as Record<string, unknown>[],
  },
  inventory: {
    description: 'Installed-tool presence per machine',
    columns: cols(['id', 'machineId', 'toolSlug', 'detectedVia', 'detail', 'version']),
    fetch: async (db, _email, limit) =>
      (await db.select().from(machineTools).limit(limit)) as unknown as Record<string, unknown>[],
  },
  policy_decisions: {
    description: 'Observe-mode policy decisions',
    columns: cols(['id', 'eventId', 'agentId', 'machineId', 'toolName', 'toolClass', 'mode', 'decision', 'rule', 'ts']),
    fetch: async (db, _email, limit) =>
      (await db.select().from(policyDecisions).limit(limit)) as unknown as Record<string, unknown>[],
  },
  holds: {
    description: 'Approval holds with decisions',
    emailColumn: 'ownerEmail',
    columns: cols(['id', 'sourceKind', 'sourceId', 'machineId', 'agentId', 'ownerEmail', 'title', 'status', 'decidedBy', 'decidedAt', 'expiresAt', 'createdAt']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(holds).$dynamic();
      const rows = email ? await q.where(eq(holds.ownerEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  access_reviews: {
    description: 'Access reviews with frozen scope snapshots and attestations',
    emailColumn: 'ownerEmail',
    columns: cols(['id', 'agentId', 'ownerEmail', 'periodStart', 'periodEnd', 'scopeSnapshot', 'status', 'attestedBy', 'attestedAt']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(accessReviews).$dynamic();
      const rows = email ? await q.where(eq(accessReviews.ownerEmail, email)).limit(limit) : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  app_accounts: {
    description: 'App signed-in accounts (identity metadata only)',
    columns: cols(['id', 'machineId', 'app', 'accountEmail', 'plan', 'orgId', 'source', 'firstSeenAt', 'lastSeenAt']),
    fetch: async (db, _email, limit) => {
      const { appAccounts } = await import('../db/schema8.js');
      return (await db.select().from(appAccounts).limit(limit)) as unknown as Record<string, unknown>[];
    },
  },
  browser_usage: {
    description: 'Browser AI-chat usage metadata (allowlisted domains)',
    columns: cols(['id', 'machineId', 'browser', 'domain', 'visits', 'firstDay', 'lastDay', 'lastSeenAt']),
    fetch: async (db, _email, limit) => {
      const { browserUsage } = await import('../db/schema11.js');
      return (await db.select().from(browserUsage).limit(limit)) as unknown as Record<string, unknown>[];
    },
  },
  assistant_usage: {
    description: 'macOS assistant usage metadata (allowlisted bundles)',
    columns: cols(['id', 'machineId', 'bundleId', 'uses', 'firstDay', 'lastDay', 'lastSeenAt']),
    fetch: async (db, _email, limit) => {
      const { assistantUsage } = await import('../db/schema11.js');
      return (await db.select().from(assistantUsage).limit(limit)) as unknown as Record<string, unknown>[];
    },
  },
  indicators: {
    description: 'Derived normalized/defanged indicators with sample pivots',
    emailColumn: 'ownerEmail',
    columns: cols(['id', 'type', 'value', 'machineId', 'ownerEmail', 'count', 'firstSeenAt', 'lastSeenAt', 'samplePivots']),
    fetch: async (db, email, limit) => {
      const q = db.select().from(indicators).$dynamic();
      const rows = email
        ? await q.where(eq(indicators.ownerEmail, email)).limit(limit)
        : await q.limit(limit);
      return rows as unknown as Record<string, unknown>[];
    },
  },
  posture: {
    description: 'Machine credential-posture grades (derived)',
    columns: [
      { name: 'machineId', get: (r) => r['machineId'] },
      { name: 'credentials', get: (r) => r['credentials'] },
      { name: 'worldReadable', get: (r) => r['worldReadable'] },
      { name: 'agedOver30d', get: (r) => r['agedOver30d'] },
      { name: 'inlineMcpSecrets', get: (r) => r['inlineMcpSecrets'] },
      { name: 'remoteScriptHooks', get: (r) => r['remoteScriptHooks'] },
      { name: 'score', get: (r) => r['score'] },
      { name: 'grade', get: (r) => r['grade'] },
    ],
    fetch: async (db, _email, limit) => {
      const rows = await machinePosture(db);
      return rows.slice(0, limit) as unknown as Record<string, unknown>[];
    },
  },
};

function csvEscape(v: unknown): string {
  if (v === null || v === undefined) return '';
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

export function toCsv(dataset: Dataset, rows: Record<string, unknown>[]): string {
  const header = dataset.columns.map((c) => c.name).join(',');
  const lines = rows.map((r) => dataset.columns.map((c) => csvEscape(c.get(r))).join(','));
  return [header, ...lines].join('\n') + '\n';
}

export function toJson(dataset: Dataset, rows: Record<string, unknown>[]): Record<string, unknown>[] {
  // Explicit allowlist: only declared columns leave the registry.
  return rows.map((r) => Object.fromEntries(dataset.columns.map((c) => [c.name, c.get(r)])));
}

export interface ExportOptions {
  db: Db;
  /** Resolve bearer → principal (user tokens) or sensor-token admin. */
  authenticate: (bearer: string) => Promise<Principal | null>;
}

export function exportRoutes(opts: ExportOptions): Hono {
  const app = new Hono();

  app.get('/api/v1/export', async (c) => {
    const p = await opts.authenticate(c.req.header('Authorization') ?? '');
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    return c.json({
      datasets: Object.entries(DATASETS).map(([name, d]) => ({
        name, description: d.description, columns: d.columns.map((col) => col.name),
      })),
    });
  });

  app.get('/api/v1/export/:dataset', async (c) => {
    const p = await opts.authenticate(c.req.header('Authorization') ?? '');
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const ds = DATASETS[c.req.param('dataset')];
    if (!ds) return c.json({ error: 'unknown dataset' }, 404);
    const limit = intParam(c.req.query('limit'), 1000, 1, 10_000);
    const email = ds.emailColumn ? scopedEmail(p, c.req.query('email')) : undefined;
    const rows = await ds.fetch(opts.db, email, limit);
    if ((c.req.query('format') ?? 'json') === 'csv') {
      return c.body(toCsv(ds, rows), 200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="${c.req.param('dataset')}.csv"`,
      });
    }
    return c.json({ dataset: c.req.param('dataset'), count: rows.length, rows: toJson(ds, rows) });
  });

  return app;
}
