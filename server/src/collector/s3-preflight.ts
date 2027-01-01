/**
 * Read-only S3 Object Lock / deployment preflight for `collector doctor
 * --check-s3`. Never calls mutating bucket/object APIs; distinguishes missing
 * IAM read permissions from failed immutable-storage invariants.
 */
import { collectorS3ConfigFromEnv } from './config.js';
import type { CollectorDoctorCheck } from './doctor.js';
import { resolveSecretEnv } from '../config/secrets.js';

export interface S3PreflightClient {
  send(command: unknown): Promise<unknown>;
}

interface S3ErrorInfo {
  status?: number;
  name?: string;
  code?: string;
}

function errorInfo(err: unknown): S3ErrorInfo {
  if (typeof err !== 'object' || err === null) return {};
  const rec = err as {
    name?: string;
    Code?: string;
    $metadata?: { httpStatusCode?: number };
  };
  return {
    ...(typeof rec.$metadata?.httpStatusCode === 'number' ? { status: rec.$metadata.httpStatusCode } : {}),
    ...(typeof rec.name === 'string' ? { name: rec.name } : {}),
    ...(typeof rec.Code === 'string' ? { code: rec.Code } : {}),
  };
}

function isAccessDenied(info: S3ErrorInfo): boolean {
  return info.status === 403 || /AccessDenied|Forbidden|AllAccessDisabled/i.test(`${info.name ?? ''} ${info.code ?? ''}`);
}

function isPermissionOrUnsupported(info: S3ErrorInfo): boolean {
  return isAccessDenied(info) || info.status === 501 ||
    /NotImplemented|Unsupported/i.test(`${info.name ?? ''} ${info.code ?? ''}`);
}

function isErrorName(info: S3ErrorInfo, name: string): boolean {
  return info.name === name || info.code === name || (info.status === 404 && /NoSuch|NotFound/i.test(`${info.name ?? ''} ${info.code ?? ''}`));
}

interface VersioningResponse { Status?: string }
interface ObjectLockResponse {
  ObjectLockConfiguration?: {
    ObjectLockEnabled?: string;
    Rule?: { DefaultRetention?: { Mode?: string; Days?: number; Years?: number } };
  };
}
interface PublicAccessResponse {
  PublicAccessBlockConfiguration?: {
    BlockPublicAcls?: boolean;
    IgnorePublicAcls?: boolean;
    BlockPublicPolicy?: boolean;
    RestrictPublicBuckets?: boolean;
  };
}
interface EncryptionResponse {
  ServerSideEncryptionConfiguration?: {
    Rules?: { ApplyServerSideEncryptionByDefault?: { SSEAlgorithm?: string } }[];
  };
}

export async function checkCollectorS3Preflight(
  env: Record<string, string | undefined> = process.env,
  opts: { client?: S3PreflightClient } = {},
): Promise<CollectorDoctorCheck[]> {
  let cfg;
  try {
    cfg = collectorS3ConfigFromEnv(resolveSecretEnv(env));
  } catch (err) {
    return [{
      name: 's3-connectivity',
      status: 'fail',
      detail: err instanceof Error ? err.message : String(err),
    }];
  }

  let sdk: {
    S3Client: new (config: Record<string, unknown>) => S3PreflightClient;
    HeadBucketCommand: new (input: Record<string, unknown>) => unknown;
    GetBucketVersioningCommand: new (input: Record<string, unknown>) => unknown;
    GetObjectLockConfigurationCommand: new (input: Record<string, unknown>) => unknown;
    GetPublicAccessBlockCommand: new (input: Record<string, unknown>) => unknown;
    GetBucketEncryptionCommand: new (input: Record<string, unknown>) => unknown;
  };
  try {
    sdk = await import('@aws-sdk/client-s3') as unknown as typeof sdk;
  } catch {
    return [{ name: 's3-connectivity', status: 'fail', detail: 'AWS S3 SDK unavailable' }];
  }
  const client = opts.client ?? new sdk.S3Client({
    region: cfg.region,
    ...(cfg.endpoint ? { endpoint: cfg.endpoint, forcePathStyle: true } : {}),
  });

  const checks: CollectorDoctorCheck[] = [];
  const send = (command: unknown) => client.send(command);

  try {
    await send(new sdk.HeadBucketCommand({ Bucket: cfg.bucket }));
    checks.push({
      name: 's3-connectivity',
      status: 'pass',
      detail: `bucket reachable and readable for prefix ${cfg.prefix}`,
    });
  } catch (err) {
    const info = errorInfo(err);
    checks.push({
      name: 's3-connectivity',
      status: 'fail',
      detail: isAccessDenied(info)
        ? 's3 bucket access denied (check credentials, endpoint, bucket, and s3:ListBucket permission)'
        : 's3 bucket/network check failed (credentials, endpoint, bucket, or permissions)',
    });
    return checks;
  }

  try {
    const res = await send(new sdk.GetBucketVersioningCommand({ Bucket: cfg.bucket })) as VersioningResponse;
    if (res.Status === 'Enabled') {
      checks.push({ name: 's3-versioning', status: 'pass', detail: 'bucket Versioning is Enabled' });
    } else {
      checks.push({
        name: 's3-versioning',
        status: 'fail',
        detail: `bucket Versioning must be Enabled (got ${res.Status ?? 'unset'}); Object Lock cannot protect objects without versioning`,
      });
    }
  } catch (err) {
    const info = errorInfo(err);
    if (isPermissionOrUnsupported(info)) {
      checks.push({
        name: 's3-versioning',
        status: 'warn',
        detail: 'IAM read permission missing (s3:GetBucketVersioning); Versioning could not be verified',
      });
    } else {
      checks.push({ name: 's3-versioning', status: 'fail', detail: 's3 Versioning preflight check failed' });
    }
  }

  try {
    const res = await send(new sdk.GetObjectLockConfigurationCommand({ Bucket: cfg.bucket })) as ObjectLockResponse;
    const lock = res.ObjectLockConfiguration;
    if (lock?.ObjectLockEnabled !== 'Enabled') {
      checks.push({
        name: 's3-object-lock',
        status: 'fail',
        detail: 'bucket Object Lock must be Enabled with Versioning (immutable collector writes depend on it)',
      });
    } else {
      const retention = lock.Rule?.DefaultRetention;
      if (!retention) {
        checks.push({
          name: 's3-object-lock',
          status: 'warn',
          detail: `Object Lock is enabled but has no default retention rule; collector still sends per-object ${cfg.objectLockMode.toUpperCase()} retention for ${cfg.retentionDays}d`,
        });
      } else {
        const mode = String(retention.Mode ?? '').toUpperCase();
        const expectedMode = cfg.objectLockMode.toUpperCase();
        const days = typeof retention.Days === 'number'
          ? retention.Days
          : typeof retention.Years === 'number' ? retention.Years * 365 : null;
        if (mode !== expectedMode) {
          checks.push({
            name: 's3-object-lock',
            status: 'fail',
            detail: `Object Lock default retention mode ${mode || 'unset'} differs from configured ${expectedMode}`,
          });
        } else if (days === null || days < cfg.retentionDays) {
          checks.push({
            name: 's3-object-lock',
            status: 'fail',
            detail: `Object Lock default retention ${days ?? 'unset'}d is shorter than configured ${cfg.retentionDays}d`,
          });
        } else {
          checks.push({
            name: 's3-object-lock',
            status: 'pass',
            detail: `Object Lock enabled (${mode}, default retention ${days}d; collector sends ${cfg.retentionDays}d)`,
          });
        }
      }
    }
  } catch (err) {
    const info = errorInfo(err);
    if (isPermissionOrUnsupported(info)) {
      checks.push({
        name: 's3-object-lock',
        status: 'warn',
        detail: 'IAM read permission missing (s3:GetBucketObjectLockConfiguration); Object Lock could not be verified',
      });
    } else {
      checks.push({ name: 's3-object-lock', status: 'fail', detail: 's3 Object Lock preflight check failed' });
    }
  }

  try {
    const res = await send(new sdk.GetPublicAccessBlockCommand({ Bucket: cfg.bucket })) as PublicAccessResponse;
    const block = res.PublicAccessBlockConfiguration;
    if (!block) {
      checks.push({
        name: 's3-public-access',
        status: 'fail',
        detail: 'bucket has no Public Access Block configuration; enable all four public-access block flags',
      });
    } else {
      const missing = [
        ['BlockPublicAcls', block.BlockPublicAcls],
        ['IgnorePublicAcls', block.IgnorePublicAcls],
        ['BlockPublicPolicy', block.BlockPublicPolicy],
        ['RestrictPublicBuckets', block.RestrictPublicBuckets],
      ].filter(([, value]) => value !== true).map(([name]) => name);
      if (missing.length > 0) {
        checks.push({
          name: 's3-public-access',
          status: 'fail',
          detail: `bucket Public Access Block is incomplete (missing: ${missing.join(', ')})`,
        });
      } else {
        checks.push({ name: 's3-public-access', status: 'pass', detail: 'bucket Public Access Block enabled for all four flags' });
      }
    }
  } catch (err) {
    const info = errorInfo(err);
    if (isErrorName(info, 'NoSuchPublicAccessBlockConfiguration')) {
      checks.push({
        name: 's3-public-access',
        status: 'fail',
        detail: 'bucket has no Public Access Block configuration; enable all four public-access block flags',
      });
    } else if (isPermissionOrUnsupported(info)) {
      checks.push({
        name: 's3-public-access',
        status: 'warn',
        detail: 'IAM read permission missing (s3:GetBucketPublicAccessBlock); public-access block could not be verified',
      });
    } else {
      checks.push({ name: 's3-public-access', status: 'fail', detail: 's3 Public Access Block preflight check failed' });
    }
  }

  try {
    const res = await send(new sdk.GetBucketEncryptionCommand({ Bucket: cfg.bucket })) as EncryptionResponse;
    const rules = res.ServerSideEncryptionConfiguration?.Rules ?? [];
    const algorithms = rules
      .map((rule) => rule.ApplyServerSideEncryptionByDefault?.SSEAlgorithm)
      .filter((alg): alg is string => typeof alg === 'string' && alg !== '');
    if (algorithms.length === 0) {
      checks.push({
        name: 's3-encryption',
        status: 'warn',
        detail: 'bucket has no default server-side encryption rule (collector sends AES256 per object; SSE-KMS/default encryption recommended)',
      });
    } else if (algorithms.every((alg) => alg === 'AES256' || alg === 'aws:kms' || alg === 'aws:kms:dsse')) {
      checks.push({
        name: 's3-encryption',
        status: 'pass',
        detail: `bucket default encryption configured (${[...new Set(algorithms)].join(', ')})`,
      });
    } else {
      checks.push({
        name: 's3-encryption',
        status: 'warn',
        detail: `bucket default encryption uses unexpected algorithm(s): ${[...new Set(algorithms)].join(', ')}`,
      });
    }
  } catch (err) {
    const info = errorInfo(err);
    if (isErrorName(info, 'ServerSideEncryptionConfigurationNotFoundError') ||
        isErrorName(info, 'NoSuchServerSideEncryptionConfiguration')) {
      checks.push({
        name: 's3-encryption',
        status: 'warn',
        detail: 'bucket has no default server-side encryption configuration (collector sends AES256 per object; configure SSE-S3/SSE-KMS)',
      });
    } else if (isPermissionOrUnsupported(info)) {
      checks.push({
        name: 's3-encryption',
        status: 'warn',
        detail: 'IAM read permission missing (s3:GetBucketEncryption); default encryption could not be verified',
      });
    } else {
      checks.push({ name: 's3-encryption', status: 'warn', detail: 's3 default encryption preflight check failed' });
    }
  }

  return checks;
}
