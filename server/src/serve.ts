/**
 * aperture-server — minimal Phase-1 server: sealed ingest endpoint.
 *
 * Env:
 *   APERTURE_INGEST_PRIVATE_SEED_FILE  vault-mounted base64 ML-KEM seed
 *   APERTURE_TOKENS_FILE               comma-separated sensor bearer tokens
 *   APERTURE_PORT                      default 8788
 *
 * All operational secrets also accept matching <NAME>_FILE values; see
 * config/secrets.ts. Compose requires that file-based path.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import type { Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { eq, sql } from 'drizzle-orm';
import { ingestRoutes } from './api/ingest.js';
import { collectorRoutes, classify } from './api/collector.js';
import { openDb } from './db/client.js';
import type { Db } from './db/client.js';
import { persistBatch, persistCheckin } from './db/persist.js';
import { findingsRoutes } from './findings/api.js';
import { rebuildIdentityGraph } from './findings/identity.js';
import { runDetections } from './findings/engine.js';
import { evaluateNewActions, projectionReport, DEFAULT_POLICY } from './policy/engine.js';
import { dashboardRoutes } from './dashboard/dashboard.js';
import { resolvePrincipal, requireRole, scopedEmail } from './auth/auth.js';
import { FailureLimiter, PostgresFailureLimiter, authenticateWithLimit, authClientKey } from './auth/ratelimit.js';
import type { AuthDecision } from './auth/ratelimit.js';
import type { Principal } from './auth/auth.js';
import { authRoutes } from './auth/api.js';
import { oidcRoutes, oidcConfigFromEnv } from './auth/oidc.js';
import { exportRoutes } from './api/export.js';
import { slackSink, alertNewFindings, deliverAlert, resetAlertEpisode } from './alerts/alerts.js';
import type { AlertSink } from './alerts/alerts.js';
import { sendWeeklyDigest } from './alerts/digest.js';
import { fingerprint } from './findings/engine.js';
import { governanceRoutes } from './governance/api.js';
import { createHolds, expireHolds } from './governance/holds.js';
import { auditRoutes } from './audit/api.js';
import { auditAnchorConfigFromEnv } from './audit/anchor/config.js';
import { startAuditAnchorWorker } from './audit/anchor/worker.js';
import { auditAnchorStatus } from './audit/anchor/status.js';
import { trendsRoutes } from './api/trends.js';
import { otlpRoutes } from './api/otlp.js';
import { coverageRoutes } from './api/coverage.js';
import { indicatorRoutes } from './indicators/api.js';
import { casesRoutes } from './cases/api.js';
import { ruleCatalogRoutes } from './rules/api.js';
import { browseRoutes } from './api/browse.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { captureRoutes } from './capture/api.js';
import { captureConfigFromEnv } from './capture/sink.js';
import { enforceRoutes } from './api/enforce.js';
import { machinePosture, credentialPosture } from './analytics/posture.js';
import { runRetention, retentionConfigFromEnv, retentionOptionsFromEnv } from './jobs/retention.js';
import { providersRoutes } from './providers/api.js';
import { syncProvider } from './providers/billing.js';
import { openapiSpec } from './api/openapi.js';
import { createLogger } from './observability/logger.js';
import { guardDeployment } from './config/deployguard.js';
import { loadSecretFiles } from './config/secrets.js';
import { securityHeaders } from './security/headers.js';
import { mcpRoutes } from './mcp/server.js';
import { sessions, actionEvents, machines } from './db/schema.js';
import type { IngestBatch } from './schema/events.js';

function envInt(name: string, def: number, min: number, max: number): number {
  const raw = process.env[name];
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

async function main(): Promise<void> {
  const log = createLogger(process.env['APERTURE_LOG_FORMAT'] === 'json' ? 'json' : 'text');
  let loadedSecrets: number;
  try {
    loadedSecrets = loadSecretFiles().length;
  } catch (err) {
    log.error('secret_files.load_failed', { error: err instanceof Error ? err.message : String(err) });
    process.exit(1);
  }
  if (loadedSecrets > 0) log.info('secret_files.loaded', { count: loadedSecrets });
  const seedB64 = process.env['APERTURE_INGEST_PRIVATE_SEED'];
  const tokens = (process.env['APERTURE_TOKENS'] ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t !== '');
  const port = Number(process.env['APERTURE_PORT'] ?? 8788);
  const bindHost = process.env['APERTURE_BIND_HOST'] ?? '0.0.0.0';
  const dbUrl = process.env['APERTURE_DB_URL'];
  const guard = guardDeployment(process.env, bindHost);
  if (guard.errors.length > 0) {
    for (const error of guard.errors) log.error('deployment.guard_failed', { reason: error });
    process.exit(1);
  }
  for (const warning of guard.warnings) log.warn('deployment.guard_warning', { reason: warning });

  let db: Db | undefined;
  let dbClose: (() => Promise<void>) | undefined;
  const slackUrl = process.env['APERTURE_SLACK_WEBHOOK_URL'];
  const sink: AlertSink | undefined = slackUrl ? slackSink(slackUrl) : undefined;
  if (dbUrl) {
    const opened = await openDb(dbUrl);
    db = opened.db;
    dbClose = opened.close;
    log.info('postgres.persistence_enabled', { migrations: 'applied/current' });
  } else {
    log.info('server.persistence_mode', { mode: 'memory' });
  }

  const app = new Hono();
  app.use('*', securityHeaders(process.env['APERTURE_TLS_TERMINATED'] === '1'));
  // Global JSON body cap (memory-exhaustion guard); binary upload routes
  // set their own larger limits at the route level.
  app.use('/api/*', async (c, next) => {
    const ct = c.req.header('Content-Type') ?? '';
    if (ct.includes('application/octet-stream')) return next();
    return bodyLimit({ maxSize: 1024 * 1024 })(c, next);
  });
  app.get('/healthz', (c) => c.json({ ok: true, persistence: db ? 'postgres' : 'memory' }));
  app.get('/readyz', async (c) => {
    if (!db) return c.json({ ready: true, persistence: 'memory' });
    try {
      await db.execute(sql`SELECT 1`);
      return c.json({ ready: true, persistence: 'postgres' });
    } catch {
      return c.json({ ready: false, persistence: 'postgres' }, 503);
    }
  });
  // Machine-readable API contract (public; no data).
  app.get('/api/openapi.json', (c) => c.json(openapiSpec()));

  // Read-API auth gate: every /api/v1 read surface requires a valid
  // bearer (sensor token or user token). Ingest/checkin carry their own
  // route-level auth; mutations enforce roles in their handlers.
  // Failures consume independent client-IP and credential-fingerprint
  // buckets. Postgres shares them across replicas; valid credentials pass
  // without consuming either bucket, even during a token flood.
  const authLimit = envInt('APERTURE_AUTH_FAILURE_LIMIT', 10, 1, 1000);
  const authWindow = envInt('APERTURE_AUTH_FAILURE_WINDOW_SECONDS', 60, 1, 86_400) * 1000;
  const authFailures = db
    ? new PostgresFailureLimiter(db, authLimit, authWindow)
    : new FailureLimiter(authLimit, authWindow);
  if (authFailures instanceof PostgresFailureLimiter) {
    // Unref'd: maintenance never keeps a process alive and every replica
    // may safely prune the same expired buckets.
    setInterval(() => {
      void authFailures.pruneExpired().catch(() => undefined);
    }, 60_000).unref();
  }
  const trustProxy = process.env['APERTURE_TRUST_PROXY'] === '1';
  const bearerDecision = async (c: Context): Promise<AuthDecision> => {
    const auth = c.req.header('Authorization') ?? '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    return authenticateWithLimit(bearer, authClientKey(c, trustProxy), async () => {
      if (bearer === '') return false;
      if (tokens.includes(bearer)) return true;
      if (db) return (await resolvePrincipal(db, bearer)) !== null;
      return false;
    }, authFailures);
  };
  app.use('/api/v1/*', async (c, next) => {
    // Routes with their own auth (ingest, checkin, capture upload,
    // enforcement policy fetch, decoy check) validate internally.
    const selfAuthed = [
      '/api/v1/ingest/batch',
      '/api/v1/collector/checkin',
    ];
    if (selfAuthed.includes(c.req.path)) return next();
    const decision = await bearerDecision(c);
    if (decision.kind === 'throttle') {
      const retryAfter = Math.max(1, Math.ceil(decision.retryAfterMs / 1000));
      c.header('Retry-After', String(retryAfter));
      return c.json({ error: 'too many authentication failures', retryAfterSeconds: retryAfter }, 429);
    }
    if (decision.kind === 'deny') return c.json({ error: 'unauthorized' }, 401);
    return next();
  });

  const batches: IngestBatch[] = [];
  app.route(
    '/',
    ingestRoutes({
      ingestPrivateSeed: seedB64 ? Uint8Array.from(Buffer.from(seedB64, 'base64')) : undefined,
      tokens: new Set(tokens),
      maxActions: envInt('APERTURE_INGEST_MAX_ACTIONS', 50_000, 1, 1_000_000),
      maxTurns: envInt('APERTURE_INGEST_MAX_TURNS', 50_000, 1, 1_000_000),
      onBatch: async (b) => {
        const actions = b.sessions.reduce((n, s) => n + s.actions.length, 0);
        if (db) {
          const stats = await persistBatch(db, b);
          log.info('ingest.batch_persisted', {
            batchId: b.batchId,
            deduped: stats.dedupedBatch,
            sessions: stats.sessions,
            actions: stats.actions,
          });
          if (!stats.dedupedBatch) {
            // Derived planes refresh after new data lands (idempotent).
            const identity = await rebuildIdentityGraph(db);
            const detections = await runDetections(db);
            const policy = await evaluateNewActions(db, DEFAULT_POLICY);
            log.info('ingest.derived_planes_refreshed', {
              agents: identity.agents,
              edges: identity.edges,
              findingsCreated: detections.created,
              findingsRecurred: detections.recurred,
              policyEvaluated: policy.evaluated,
            });
            if (sink && detections.createdFindings.length > 0) {
              const alertable = detections.createdFindings.map((f) => ({
                id: fingerprint(f.rule, f.anchor),
                rule: f.rule,
                severity: f.severity,
                title: f.title,
                machineId: f.machineId ?? null,
                ownerEmail: f.ownerEmail ?? null,
              }));
              const alerted = await alertNewFindings(db, sink, alertable);
              if (alerted.sent > 0) log.info('alerts.delivered', { sent: alerted.sent, deduped: alerted.deduped });
            }
            // Governance: critical findings + would_block decisions become
            // approval holds (idempotent); expired holds are recorded.
            await expireHolds(db);
            const holdStats = await createHolds(db, sink);
            if (holdStats.created > 0) log.info('governance.holds_created', { created: holdStats.created, deduped: holdStats.deduped });
          }
        } else {
          batches.push(b);
          log.info('ingest.batch_buffered', { batchId: b.batchId, sessions: b.sessions.length, actions });
        }
      },
    }),
  );

  const collector = collectorRoutes({
    tokens: new Set(tokens),
    onCheckin: db
      ? async (ck) => {
          await persistCheckin(db, ck);
          // A healthy checkin closes any silence episode: the NEXT
          // silence re-alerts (once per episode, never per checkin).
          if (sink && (ck.sourceErrors ?? []).length === 0) {
            await resetAlertEpisode(db, `silent:${ck.machineId}`);
          }
        }
      : undefined,
  });
  app.route('/', collector.routes);

  // Silence sweep: machines past the stale window alert once per episode.
  if (db && sink) {
    const sweepDb = db;
    const sweepSink = sink;
    const sweep = async (): Promise<void> => {
      const rows = await sweepDb.select().from(machines);
      const nowMs = Date.now();
      for (const m of rows) {
        if (!m.lastCheckin) continue;
        const health = classify(m.lastCheckin.getTime(), m.intervalMinutes, false, nowMs, 72);
        if (health === 'silent') {
          await deliverAlert(sweepDb, sweepSink, {
            key: `silent:${m.machineId}`,
            text: `:warning: *Aperture sensor silent* — ${m.hostname} (${m.userEmail}) last seen ${m.lastCheckin.toISOString()}`,
          });
        }
      }
    };
    setInterval(() => { void sweep().catch(() => undefined); }, 15 * 60_000).unref();

    // Weekly digest: Mondays ~09:00 UTC, deduped per ISO week. The hourly
    // tick checks the day/hour so replicas and restarts never double-post.
    const digestDb = db;
    const digestSink = sink;
    const digestTick = async (): Promise<void> => {
      const now = new Date();
      if (now.getUTCDay() === 1 && now.getUTCHours() === 9) {
        await sendWeeklyDigest(digestDb, digestSink, now);
      }
    };
    setInterval(() => { void digestTick().catch(() => undefined); }, 3_600_000).unref();
  }

  // Dual credential classes: human user tokens (role-scoped) and sensor
  // machine tokens (ingest/checkin/capture-upload + read APIs; NEVER
  // human management, governance decisions, or enforcement control).
  const authenticate = async (header: string): Promise<Principal | null> => {
    const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (db) {
      const user = await resolvePrincipal(db, bearer);
      if (user) return user;
    }
    if (tokens.includes(bearer)) {
      return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
    }
    return null;
  };

  // Retention: daily bounded prune of aged actions/turns/decisions/
  // indicators/batch-ledger rows (audit-logged; configurable via env).
  if (db) {
    const retDb = db;
    const retentionConfig = retentionConfigFromEnv(process.env);
    const retentionOptions = retentionOptionsFromEnv(process.env);
    const ret = async (): Promise<void> => {
      const stats = await runRetention(retDb, retentionConfig, retentionOptions);
      if (stats.actionsPruned + stats.turnsPruned + stats.decisionsPruned +
        stats.indicatorsPruned + stats.batchesPruned > 0) {
        log.info('retention.completed', {
          actions: stats.actionsPruned, turns: stats.turnsPruned,
          decisions: stats.decisionsPruned, indicators: stats.indicatorsPruned,
          batches: stats.batchesPruned, truncatedTables: stats.truncatedTables,
        });
      }
    };
    setInterval(() => { void ret().catch(() => undefined); }, 24 * 3_600_000).unref();
    app.post('/api/v1/retention/run', async (c) => {
      // Destructive maintenance is a human admin action.
      const p = await authenticate(c.req.header('Authorization') ?? '');
      if (!p || !requireRole(p, 'admin')) {
        return c.json({ error: 'human admin required' }, 403);
      }
      return c.json(await runRetention(retDb, retentionConfig, retentionOptions));
    });
  }

  app.get('/api/v1/stats', async (c) => {
    const p = await authenticate(c.req.header('Authorization') ?? '');
    if (!p) return c.json({ error: 'unauthorized' }, 401);
    const owner = scopedEmail(p, undefined);
    if (db) {
      const [s] = owner
        ? await db.select({ n: sql<number>`count(*)::int` }).from(sessions).where(eq(sessions.userEmail, owner))
        : await db.select({ n: sql<number>`count(*)::int` }).from(sessions);
      const [a] = owner
        ? await db.select({ n: sql<number>`count(*)::int` }).from(actionEvents).where(eq(actionEvents.userEmail, owner))
        : await db.select({ n: sql<number>`count(*)::int` }).from(actionEvents);
      const [b] = owner
        ? await db.select({ n: sql<number>`count(*)::int` }).from(machines).where(eq(machines.userEmail, owner))
        : await db.select({ n: sql<number>`count(*)::int` }).from(machines);
      return c.json({ sessions: s?.n ?? 0, actions: a?.n ?? 0, machines: b?.n ?? 0 });
    }
    const visible = owner ? batches.filter((b) => b.attribution.userEmail === owner) : batches;
    return c.json({
      batches: visible.length,
      sessions: visible.reduce((n, b) => n + b.sessions.length, 0),
    });
  });

  if (db) {
    const pgDb = db;
    app.route('/', findingsRoutes({ db: pgDb, tokens: new Set(tokens), authenticate }));
    app.route('/', browseRoutes({ db: pgDb, authenticate }));
    app.route('/', authRoutes({ db: pgDb, authenticate }));
    const oidcCfg = oidcConfigFromEnv();
    if (oidcCfg) {
      app.route('/', oidcRoutes(pgDb, oidcCfg));
      log.info('oidc.enabled', { issuer: oidcCfg.issuer });
    }
    app.route('/', exportRoutes({ db: pgDb, authenticate }));
    app.route('/', governanceRoutes({ db: pgDb, authenticate, sink }));
    // Policy signing (ML-DSA-65): seed from vault/env only. Host egress
    // rules from APERTURE_HOST_POLICY (JSON pattern→decision map).
    const policySeedB64 = process.env['APERTURE_POLICY_SIGNING_SEED'];
    const policySigningSeed = policySeedB64 ? Uint8Array.from(Buffer.from(policySeedB64, 'base64')) : undefined;
    if (!policySigningSeed) log.warn('policy.signing_disabled', { reason: 'APERTURE_POLICY_SIGNING_SEED not set; key-configured sensors will refuse unsigned bundles' });
    let hostDecisions: Record<string, string> = {};
    const hostPolicyRaw = process.env['APERTURE_HOST_POLICY'];
    if (hostPolicyRaw) {
      try {
        const parsed = JSON.parse(hostPolicyRaw) as Record<string, string>;
        for (const [pattern, d] of Object.entries(parsed)) {
          if (!['allow', 'hold', 'block'].includes(d)) throw new Error(`bad decision for ${pattern}`);
          hostDecisions[pattern.toLowerCase()] = d;
        }
      } catch (e) {
        log.error('policy.host_rules_invalid', { action: 'ignoring; no host gating', error: e });
        hostDecisions = {};
      }
    }
    app.route('/', enforceRoutes({ db: pgDb, authenticate, policySigningSeed, hostDecisions }));
    app.route('/', trendsRoutes({ db: pgDb, authenticate }));
    app.route('/', otlpRoutes({
      db: pgDb, authenticate,
      maxRecords: envInt('APERTURE_OTLP_MAX_RECORDS', 2000, 1, 5000),
    }));
    app.route('/', coverageRoutes({ db: pgDb, authenticate }));
    app.route('/', indicatorRoutes({ db: pgDb, authenticate }));
    // Audit chain (plan E6): verify/checkpoint/export + external anchoring.
    // Reuses the operational ML-DSA-65 key (policy seed) unless a dedicated
    // audit seed is set.
    const auditSeedB64Routes = process.env['APERTURE_AUDIT_SIGNING_SEED'] ?? process.env['APERTURE_POLICY_SIGNING_SEED'];
    const auditSeedRoutes = auditSeedB64Routes ? Uint8Array.from(Buffer.from(auditSeedB64Routes, 'base64')) : undefined;
    const auditPub = auditSeedRoutes ? ml_dsa65.keygen(auditSeedRoutes).publicKey : undefined;
    let anchorConfig;
    try {
      anchorConfig = auditAnchorConfigFromEnv(process.env);
    } catch (err) {
      log.error('audit.anchor_config_invalid', { error: err instanceof Error ? err.message.slice(0, 240) : String(err).slice(0, 240) });
      process.exit(1);
    }
    const startedAnchor = startAuditAnchorWorker({
      db: pgDb,
      signingSeed: auditSeedRoutes,
      config: anchorConfig,
      log,
    });
    const anchorSinkIds = anchorConfig.sinks.map((s) => s.sinkId);
    const anchorStatus = () => auditAnchorStatus(pgDb, anchorSinkIds);
    const anchorRun = startedAnchor.worker.isConfigured()
      ? () => startedAnchor.worker.runOnce({ checkpoint: true, force: true, waitForLock: true })
      : undefined;
    app.route('/', auditRoutes({
      db: pgDb,
      authenticate,
      signingSeed: auditSeedRoutes,
      publicKey: auditPub,
      anchorStatus,
      ...(anchorRun ? { anchorRun } : {}),
    }));
    app.route('/', casesRoutes({ db: pgDb, authenticate, signingSeed: auditSeedRoutes }));
    // Signed rule catalog distribution uses the policy signing key first
    // (embedded in the sensor) with the audit key as the same operational
    // hierarchy fallback.
    app.route('/', ruleCatalogRoutes({ db: pgDb, authenticate, signingSeed: policySigningSeed ?? auditSeedRoutes }));
    app.route('/', providersRoutes({ db: pgDb, authenticate }));
    app.use('/mcp', bodyLimit({ maxSize: 1024 * 1024 }));
    app.route('/', mcpRoutes({ db: pgDb, authenticate }));

    // Provider billing sync: hourly when admin keys are configured
    // (missing keys skip cleanly — never a failing job).
    const billingDb = db;
    const billingTick = async (): Promise<void> => {
      for (const p of ['anthropic', 'openai'] as const) {
        const r = await syncProvider(billingDb, p);
        if (r.rows > 0) log.info('billing.sync', { provider: r.provider, rows: r.rows });
        else if (r.error && !r.error.includes('skipped')) log.warn('billing.sync_failed', { provider: r.provider, reason: r.error });
      }
    };
    setInterval(() => { void billingTick().catch(() => undefined); }, 3_600_000).unref();
    const captureCfg = captureConfigFromEnv();
    const retrievalSeedB64 = process.env['APERTURE_CAPTURE_PRIVATE_SEED'];
    app.route('/', captureRoutes({
      db: pgDb,
      cfg: captureCfg,
      authenticate,
      retrievalSeed: retrievalSeedB64 ? Uint8Array.from(Buffer.from(retrievalSeedB64, 'base64')) : undefined,
    }));
    if (captureCfg.publicKey) log.info('capture.enabled', { keyId: captureCfg.keyId });
    app.route('/', dashboardRoutes(pgDb, async (bearer) => {
      const user = await resolvePrincipal(pgDb, bearer);
      if (user) return user;
      if (tokens.includes(bearer)) return { userId: 'sensor-token', email: 'sensor@machine', role: 'admin', kind: 'sensor' };
      return null;
    }, {
      secureCookie: process.env['APERTURE_TLS_TERMINATED'] === '1',
      trustProxy,
      failureLimiter: authFailures,
    }));
    app.get('/api/v1/policy/projection', async (c) => {
      const p = await authenticate(c.req.header('Authorization') ?? '');
      if (!p) return c.json({ error: 'unauthorized' }, 401);
      if (p.role === 'viewer') return c.json({ error: 'analyst required' }, 403);
      return c.json(await projectionReport(pgDb, DEFAULT_POLICY));
    });
    app.get('/api/v1/posture', async (c) => {
      const p = await authenticate(c.req.header('Authorization') ?? '');
      if (!p) return c.json({ error: 'unauthorized' }, 401);
      if (p.role === 'viewer') return c.json({ error: 'analyst required' }, 403);
      return c.json({
        machines: await machinePosture(pgDb),
        credentials: await credentialPosture(pgDb),
      });
    });
    // DB-backed machines view (health recomputed at read time).
    app.get('/api/v1/machines/db', async (c) => {
      const p = await authenticate(c.req.header('Authorization') ?? '');
      if (!p) return c.json({ error: 'unauthorized' }, 401);
      const owner = scopedEmail(p, undefined);
      const rows = owner ? await pgDb.select().from(machines).where(eq(machines.userEmail, owner)) : await pgDb.select().from(machines);
      const nowMs = Date.now();
      return c.json({
        machines: rows.map((m) => ({
          ...m,
          health: m.lastCheckin
            ? classify(m.lastCheckin.getTime(), m.intervalMinutes, (m.sourceErrors ?? []).length > 0, nowMs, 72)
            : 'silent',
        })),
      });
    });
  }

  if (!seedB64) {
    log.warn('ingest.disabled', { reason: 'APERTURE_INGEST_PRIVATE_SEED not set; ingest will fail closed (503)' });
  }
  // React dashboard (web/dist) served at /app when built; the
  // server-rendered views remain at / as the zero-build fallback. Resolve
  // from this module (not CWD) so `node server/dist/serve.js` works too.
  const dashboardRoot = fileURLToPath(new URL('../../web/dist/', import.meta.url));
  if (existsSync(`${dashboardRoot}index.html`)) {
    app.use('/app/*', serveStatic({ root: dashboardRoot, rewriteRequestPath: (p) => p.replace(/^\/app/, '') }));
    app.get('/app', serveStatic({ path: `${dashboardRoot}index.html` }));
  } else {
    log.warn('dashboard.unavailable', { path: dashboardRoot });
  }
  const server = serve({ fetch: app.fetch, port, hostname: bindHost }, (info) => {
    log.info('server.listening', { port: info.port, logFormat: process.env['APERTURE_LOG_FORMAT'] === 'json' ? 'json' : 'text' });
  });

  // Graceful container lifecycle: stop accepting new connections, let
  // in-flight ingest finish, then close Postgres. The force timer is a
  // final guard against a hung connection; timers above are unref'd.
  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    log.info('server.shutdown_started', { signal });
    const force = setTimeout(() => {
      log.error('server.shutdown_timeout', { timeoutSeconds: 10 });
      process.exit(1);
    }, 10_000);
    force.unref();
    server.close(() => {
      void (async () => {
        try {
          await dbClose?.();
          log.info('server.shutdown_complete', { signal });
          clearTimeout(force);
          process.exit(0);
        } catch (err) {
          log.error('server.shutdown_failed', { signal, error: err });
          clearTimeout(force);
          process.exit(1);
        }
      })();
    });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

void main();
