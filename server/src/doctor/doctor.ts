/**
 * Server readiness doctor — symmetric with the sensor's `doctor`.
 *
 * Checks are non-secret and never print raw keys/tokens: fingerprints
 * only. No external network calls; the Postgres check applies the
 * existing append-only migration runner (idempotent) and verifies the
 * connection is usable.
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { desc } from 'drizzle-orm';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { openDb } from '../db/client.js';
import { auditLog } from '../db/schema2.js';
import { guardDeployment } from '../config/deployguard.js';
import { resolveSecretEnv } from '../config/secrets.js';
import { auditAnchorConfigFromEnv } from '../audit/anchor/config.js';
import { auditAnchorStatus } from '../audit/anchor/status.js';
import type { AnchorSinkStatus } from '../audit/anchor/status.js';

export type CheckStatus = 'pass' | 'warn' | 'fail';
export interface DoctorCheck {
  name: string;
  status: CheckStatus;
  detail: string;
}
export interface DoctorReport {
  ok: boolean;
  checks: DoctorCheck[];
}

export interface DoctorOptions {
  env?: Record<string, string | undefined>;
  cwd?: string;
}

function decode64(raw: string | undefined): Uint8Array | undefined {
  if (!raw || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return undefined;
  const bytes = Buffer.from(raw, 'base64');
  if (bytes.toString('base64').replace(/=+$/, '') !== raw.replace(/=+$/, '')) return undefined;
  return Uint8Array.from(bytes);
}

function fingerprint(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex').slice(0, 16);
}

function repoAssetDir(cwd: string): string {
  return join(cwd, '..', 'web', 'dist');
}

function dashboardCheck(cwd: string): DoctorCheck {
  const dir = repoAssetDir(cwd);
  const index = join(dir, 'index.html');
  if (!existsSync(index)) {
    return { name: 'dashboard', status: 'warn', detail: 'web/dist not found — run npm run build --prefix web (API-only server can still run)' };
  }
  const assets = join(dir, 'assets');
  if (!existsSync(assets) || !readdirSync(assets).some((n) => n.endsWith('.js')) || !readdirSync(assets).some((n) => n.endsWith('.css'))) {
    return { name: 'dashboard', status: 'warn', detail: 'web/dist/assets incomplete — rebuild the dashboard' };
  }
  return { name: 'dashboard', status: 'pass', detail: 'SPA index + JS/CSS assets found (served at /app)' };
}

function tokenCheck(env: Record<string, string | undefined>): DoctorCheck {
  const raw = (env['APERTURE_TOKENS'] ?? '').split(',').map((t) => t.trim()).filter(Boolean);
  if (raw.length === 0) return { name: 'api-token', status: 'fail', detail: 'APERTURE_TOKENS is empty — the dashboard/ingest would be unreachable' };
  if (raw.some((t) => t.length < 32 || t === 'dev-token-change-me')) {
    return { name: 'api-token', status: 'warn', detail: `${raw.length} token(s); use a unique random value of at least 32 characters (demo default detected)` };
  }
  return { name: 'api-token', status: 'pass', detail: `${raw.length} token(s) configured (values never printed)` };
}

function portCheck(env: Record<string, string | undefined>): DoctorCheck {
  const raw = env['APERTURE_PORT'] ?? '8788';
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return { name: 'port', status: 'fail', detail: 'APERTURE_PORT must be an integer 1–65535' };
  return { name: 'port', status: 'pass', detail: `port ${n}` };
}

function ingestKeyCheck(env: Record<string, string | undefined>): DoctorCheck {
  const seed = decode64(env['APERTURE_INGEST_PRIVATE_SEED']);
  if (!seed || seed.length !== 64) {
    return { name: 'ingest-key', status: 'fail', detail: 'APERTURE_INGEST_PRIVATE_SEED must be base64 of a 64-byte ML-KEM-1024 seed (push fails closed until configured)' };
  }
  const { publicKey } = ml_kem1024.keygen(seed);
  return { name: 'ingest-key', status: 'pass', detail: `64-byte ML-KEM-1024 seed valid; public-key fingerprint ${fingerprint(publicKey)}` };
}

function policyKeyCheck(env: Record<string, string | undefined>): DoctorCheck {
  const raw = env['APERTURE_POLICY_SIGNING_SEED'];
  if (!raw) return { name: 'policy-signing-key', status: 'warn', detail: 'not configured — policy bundles ship unsigned; sensors configured with a policy key will refuse them' };
  const seed = decode64(raw);
  if (!seed || seed.length !== 32) return { name: 'policy-signing-key', status: 'fail', detail: 'APERTURE_POLICY_SIGNING_SEED must be base64 of a 32-byte ML-DSA-65 seed' };
  const { publicKey } = ml_dsa65.keygen(seed);
  return { name: 'policy-signing-key', status: 'pass', detail: `ML-DSA-65 seed valid; public-key fingerprint ${fingerprint(publicKey)}` };
}

function auditSigningKeyCheck(env: Record<string, string | undefined>): DoctorCheck {
  const raw = env['APERTURE_AUDIT_SIGNING_SEED'] ?? env['APERTURE_POLICY_SIGNING_SEED'];
  if (!raw) {
    return { name: 'audit-signing-key', status: 'warn', detail: 'not configured — audit checkpoints and external anchoring disabled' };
  }
  const seed = decode64(raw);
  if (!seed || seed.length !== 32) {
    return { name: 'audit-signing-key', status: 'fail', detail: 'APERTURE_AUDIT_SIGNING_SEED must be base64 of a 32-byte ML-DSA-65 seed' };
  }
  const { publicKey } = ml_dsa65.keygen(seed);
  const currentFp = fingerprint(publicKey);
  const previousRaw = env['APERTURE_AUDIT_SIGNING_SEED_PREVIOUS']?.trim();
  if (previousRaw) {
    const previousSeed = decode64(previousRaw);
    if (!previousSeed || previousSeed.length !== 32) {
      return { name: 'audit-signing-key', status: 'fail', detail: 'APERTURE_AUDIT_SIGNING_SEED_PREVIOUS must be base64 of a 32-byte ML-DSA-65 seed' };
    }
    const previousFp = fingerprint(ml_dsa65.keygen(previousSeed).publicKey);
    if (previousFp === currentFp) {
      return { name: 'audit-signing-key', status: 'fail', detail: 'audit signing key rotation previous seed equals the current seed' };
    }
    return {
      name: 'audit-signing-key',
      status: 'pass',
      detail: `ML-DSA-65 seed valid; current public-key fingerprint ${currentFp}; previous pinned fingerprint ${previousFp} (rotation window)`,
    };
  }
  return { name: 'audit-signing-key', status: 'pass', detail: `ML-DSA-65 seed valid; public-key fingerprint ${currentFp}` };
}

function anchorConfigCheck(env: Record<string, string | undefined>): DoctorCheck {
  try {
    const cfg = auditAnchorConfigFromEnv(env);
    if (!cfg.enabled) {
      return {
        name: 'audit-anchor',
        status: 'warn',
        detail: 'external checkpoint anchoring disabled (APERTURE_AUDIT_ANCHOR_SINKS unset); checkpoints remain local-only',
      };
    }
    const rawSeed = env['APERTURE_AUDIT_SIGNING_SEED'] ?? env['APERTURE_POLICY_SIGNING_SEED'];
    const seed = decode64(rawSeed);
    if (!seed || seed.length !== 32) {
      return { name: 'audit-anchor', status: 'fail', detail: 'external anchoring configured but no valid audit signing seed is available' };
    }
    const collector = cfg.sinks.find((s) => s.kind === 'collector');
    return {
      name: 'audit-anchor',
      status: 'pass',
      detail: `sinks: ${cfg.sinks.map((s) => s.sinkId).join(', ')}; checkpoint interval ${Math.round(cfg.checkpointIntervalMs / 1000)}s; sync interval ${Math.round(cfg.syncIntervalMs / 1000)}s${collector ? `; collector public-key fingerprint ${collector.collectorKeyFingerprint}${collector.collectorKeyFingerprints.length > 1 ? ` (+${collector.collectorKeyFingerprints.length - 1} rotation key(s): ${collector.collectorKeyFingerprints.join(', ')})` : ''}` : ''}`,
    };
  } catch (err) {
    return {
      name: 'audit-anchor',
      status: 'fail',
      detail: err instanceof Error ? err.message.slice(0, 300) : String(err).slice(0, 300),
    };
  }
}

function anchorSinkWarningChecks(env: Record<string, string | undefined>): DoctorCheck[] {
  let cfg;
  try {
    cfg = auditAnchorConfigFromEnv(env);
  } catch {
    return [];
  }
  if (!cfg.enabled) return [];
  const checks: DoctorCheck[] = [];
  const directory = cfg.sinks.filter((s) => s.kind === 'directory');
  if (directory.length > 0) {
    checks.push({
      name: 'audit-anchor-directory',
      status: 'warn',
      detail: `directory anchor sink (${directory.map((s) => s.sinkId).join(', ')}) lives on the same host/account as the server; it is not an independent trust boundary — use separate/WORM storage, S3 Object Lock, or a remote collector`,
    });
  }
  const plaintext = cfg.sinks.filter((s) => s.kind === 'collector' && s.url.startsWith('http://'));
  if (plaintext.length > 0) {
    checks.push({
      name: 'audit-anchor-collector-transport',
      status: 'warn',
      detail: `collector anchor sink (${plaintext.map((s) => s.sinkId).join(', ')}) uses plaintext HTTP (loopback/controlled development only); use HTTPS outside loopback`,
    });
  }
  return checks;
}

export function anchorSinkStatusCheck(latestSeq: number, sinks: AnchorSinkStatus[]): DoctorCheck {
  if (sinks.length === 0) {
    return {
      name: 'audit-anchor-status',
      status: 'warn',
      detail: 'anchor status has no sink cursor state yet (run an anchor cycle after the first audit entries)',
    };
  }
  const parts: string[] = [];
  let attention = false;
  for (const sink of sinks) {
    const lag = Math.max(0, latestSeq - sink.lastCollectedSeq);
    const failures = sink.consecutiveFailures;
    if (lag > 0 || failures > 0) attention = true;
    parts.push(`${sink.sinkId}: seq=${sink.lastCollectedSeq}/${latestSeq}${lag > 0 ? ` (lag ${lag})` : ''} failures=${failures}${sink.nextAttemptAt ? ` next=${sink.nextAttemptAt}` : ''}`);
  }
  return {
    name: 'audit-anchor-status',
    status: attention ? 'warn' : 'pass',
    detail: attention
      ? `anchor lag/backoff detected — ${parts.join('; ')}`
      : `all anchor sinks caught up — ${parts.join('; ')}`,
  };
}

async function anchorStatusChecks(env: Record<string, string | undefined>): Promise<DoctorCheck[]> {
  let cfg;
  try {
    cfg = auditAnchorConfigFromEnv(env);
  } catch {
    return [];
  }
  if (!cfg.enabled || !env['APERTURE_DB_URL']) return [];
  let close: (() => Promise<void>) | undefined;
  try {
    const opened = await openDb(env['APERTURE_DB_URL']);
    close = opened.close;
    const latestRows = await opened.db.select({ seq: auditLog.seq }).from(auditLog)
      .orderBy(desc(auditLog.seq)).limit(1);
    const latestSeq = latestRows[0]?.seq ?? 0;
    const status = await auditAnchorStatus(opened.db, cfg.sinks.map((s) => s.sinkId));
    return [anchorSinkStatusCheck(latestSeq, status.sinks)];
  } catch {
    return [{
      name: 'audit-anchor-status',
      status: 'warn',
      detail: 'anchor status unavailable from database (query failed)',
    }];
  } finally {
    await close?.();
  }
}

function captureKeyCheck(env: Record<string, string | undefined>): DoctorCheck {
  const pub = decode64(env['APERTURE_CAPTURE_PUBLIC_KEY']);
  const seed = decode64(env['APERTURE_CAPTURE_PRIVATE_SEED']);
  if (!pub && !seed) return { name: 'capture-key', status: 'pass', detail: 'not configured — sealed capture disabled (optional)' };
  if (!pub || pub.length !== 1568) return { name: 'capture-key', status: 'fail', detail: 'APERTURE_CAPTURE_PUBLIC_KEY must decode to 1568 bytes' };
  if (!seed || seed.length !== 64) return { name: 'capture-key', status: 'warn', detail: 'public key valid; private seed absent/invalid — sealed capture is upload-only, retrieval disabled' };
  const derived = ml_kem1024.keygen(seed).publicKey;
  if (!Buffer.from(pub).equals(Buffer.from(derived))) {
    return { name: 'capture-key', status: 'fail', detail: 'capture public key does not match the private seed — retrieval would fail closed' };
  }
  return { name: 'capture-key', status: 'pass', detail: `capture keypair matches; fingerprint ${fingerprint(pub)}` };
}

async function dbCheck(env: Record<string, string | undefined>): Promise<DoctorCheck> {
  const url = env['APERTURE_DB_URL'];
  if (!url) return { name: 'postgres', status: 'fail', detail: 'APERTURE_DB_URL is not set — no durable persistence' };
  let close: (() => Promise<void>) | undefined;
  try {
    const opened = await openDb(url);
    close = opened.close;
    // openDb runs append-only migrations; if it returned, Postgres is
    // reachable and the schema is current.
    return {
      name: 'postgres',
      status: /aperture:aperture@/.test(url) ? 'warn' : 'pass',
      detail: /aperture:aperture@/.test(url)
        ? 'reachable; migrations current — demo credentials detected, change POSTGRES_PASSWORD before deployment'
        : 'reachable; migrations applied/current',
    };
  } catch (err) {
    return { name: 'postgres', status: 'fail', detail: `connection/migration failed: ${err instanceof Error ? err.message.slice(0, 240) : String(err).slice(0, 240)}` };
  } finally {
    await close?.();
  }
}

export async function runDoctor(opts: DoctorOptions = {}): Promise<DoctorReport> {
  let env: Record<string, string | undefined>;
  try {
    env = resolveSecretEnv(opts.env ?? process.env);
  } catch (err) {
    return {
      ok: false,
      checks: [{
        name: 'secret-files',
        status: 'fail',
        detail: err instanceof Error ? err.message : String(err),
      }],
    };
  }
  const cwd = opts.cwd ?? process.cwd();
  const deployment = guardDeployment(env, env['APERTURE_BIND_HOST'] ?? '0.0.0.0');
  const checks: DoctorCheck[] = deployment.errors.map<DoctorCheck>((detail) => ({ name: 'deployment', status: 'fail', detail }));
  checks.push(...deployment.warnings.map<DoctorCheck>((detail) => ({ name: 'deployment', status: 'warn', detail })));
  checks.push(
    tokenCheck(env), portCheck(env), ingestKeyCheck(env), policyKeyCheck(env),
    auditSigningKeyCheck(env), anchorConfigCheck(env),
    ...anchorSinkWarningChecks(env),
    captureKeyCheck(env), dashboardCheck(cwd), await dbCheck(env),
  );
  checks.push(...await anchorStatusChecks(env));
  return { ok: checks.every((c) => c.status !== 'fail'), checks };
}

export function formatDoctor(report: DoctorReport): string {
  const icon = { pass: '✓', warn: '!', fail: '✗' } as const;
  const lines = [`aperture-server doctor — ${report.ok ? 'ready' : 'NOT ready'}`, ''];
  for (const c of report.checks) lines.push(`${icon[c.status]} ${c.name}: ${c.detail}`);
  lines.push('', report.ok ? 'No blocking issues. Warnings are safe to review before deployment.' : 'Fix the ✗ checks before pointing sensors at this server.');
  return lines.join('\n');
}
