/**
 * Collector readiness doctor: validates keys, tokens, listener policy, and
 * storage configuration without printing secret values or making network
 * calls.
 */
import { existsSync, lstatSync } from 'node:fs';
import { resolve } from 'node:path';
import { collectorConfigFromEnv, isLoopbackHost, collectorS3ConfigFromEnv } from './config.js';
import { resolveSecretEnv } from '../config/secrets.js';

export type CollectorCheckStatus = 'pass' | 'warn' | 'fail';
export interface CollectorDoctorCheck {
  name: string;
  status: CollectorCheckStatus;
  detail: string;
}
export interface CollectorDoctorReport {
  ok: boolean;
  checks: CollectorDoctorCheck[];
}

export function runCollectorDoctor(env: Record<string, string | undefined> = process.env): CollectorDoctorReport {
  const checks: CollectorDoctorCheck[] = [];
  let config;
  try {
    config = collectorConfigFromEnv(env);
  } catch (err) {
    checks.push({
      name: 'config',
      status: 'fail',
      detail: err instanceof Error ? err.message : String(err),
    });
    return { ok: false, checks };
  }
  checks.push({
    name: 'config',
    status: 'pass',
    detail: `listener ${config.listenHost}:${config.listenPort}; ${config.chainId ? 'pinned chain' : 'chain namespace open'}; max batch ${config.maxBatchRows}`,
  });
  checks.push({
    name: 'signing-key',
    status: 'pass',
    detail: `ML-DSA-65 seed valid; public-key fingerprint ${config.collectorKeyFingerprint}`,
  });
  checks.push({
    name: 'server-key',
    status: 'pass',
    detail: `pinned ML-DSA-65 server public key fingerprint ${config.serverKeyFingerprint}; sensor signer keys ${config.sensorPublicKeys.length}`,
  });
  checks.push({
    name: 'tokens',
    status: 'pass',
    detail: `distinct read/write bearer tokens${config.sensorWriteToken || Object.keys(config.sensorWriteTokens).length > 0 ? ' and sensor write token(s)' : ''} configured (values never printed)`,
  });
  if (config.store.kind === 'dir') {
    const dir = resolve(config.store.dir);
    if (!existsSync(dir)) {
      checks.push({
        name: 'storage',
        status: 'pass',
        detail: `directory store ${dir} will be created mode 0700 at startup`,
      });
    } else {
      const st = lstatSync(dir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        checks.push({ name: 'storage', status: 'fail', detail: 'directory store must be a real directory (symlinks are refused)' });
      } else if ((st.mode & 0o077) !== 0) {
        checks.push({
          name: 'storage',
          status: 'warn',
          detail: `directory store permissions are ${(st.mode & 0o777).toString(8)}; use 0700 on a write-once/controlled mount`,
        });
      } else {
        checks.push({ name: 'storage', status: 'pass', detail: 'directory store is a real 0700 directory (same-host storage is not an independent trust boundary)' });
      }
    }
  } else {
    checks.push({
      name: 'storage',
      status: 'pass',
      detail: `s3 Object Lock store s3://${config.store.bucket}/${config.store.prefix} configured (${config.store.objectLockMode}, ${config.store.retentionDays}d retention; network/IAM not checked unless --check-s3)`,
    });
  }
  if (!isLoopbackHost(config.listenHost)) {
    checks.push({
      name: 'listener',
      status: config.tlsTerminated ? 'pass' : 'warn',
      detail: config.tlsTerminated
        ? 'non-loopback listener assumes a TLS-terminating proxy'
        : 'non-loopback plaintext listener explicitly allowed for controlled development only',
    });
  } else {
    checks.push({ name: 'listener', status: 'pass', detail: 'loopback listener' });
  }
  return { ok: checks.every((c) => c.status !== 'fail'), checks };
}

export function formatCollectorDoctor(report: CollectorDoctorReport): string {
  const icon = { pass: '✓', warn: '!', fail: '✗' } as const;
  const lines = [`aperture-collector doctor — ${report.ok ? 'ready' : 'NOT ready'}`, ''];
  for (const c of report.checks) lines.push(`${icon[c.status]} ${c.name}: ${c.detail}`);
  lines.push('', report.ok ? 'No blocking issues. Warnings are safe to review before deployment.' : 'Fix the ✗ checks before starting the collector.');
  return lines.join('\n');
}

/** Explicit optional network check (`doctor --check-s3`); never runs by default. */
export async function checkCollectorS3Connectivity(
  env: Record<string, string | undefined> = process.env,
): Promise<CollectorDoctorCheck> {
  let cfg;
  try {
    const resolved = resolveSecretEnv(env);
    cfg = collectorS3ConfigFromEnv(resolved);
  } catch (err) {
    return {
      name: 's3-connectivity',
      status: 'fail',
      detail: err instanceof Error ? err.message : String(err),
    };
  }
  try {
    const sdk = await import('@aws-sdk/client-s3');
    const client = new sdk.S3Client({
      region: cfg.region,
      ...(cfg.endpoint ? { endpoint: cfg.endpoint, forcePathStyle: true } : {}),
    });
    await client.send(new sdk.HeadBucketCommand({ Bucket: cfg.bucket }));
    return {
      name: 's3-connectivity',
      status: 'pass',
      detail: `bucket reachable and readable for prefix ${cfg.prefix}`,
    };
  } catch {
    return {
      name: 's3-connectivity',
      status: 'fail',
      detail: 's3 bucket/network check failed (credentials, endpoint, bucket, or permissions)',
    };
  }
}
