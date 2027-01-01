import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { checkCollectorS3Preflight } from '../src/collector/s3-preflight.js';
import type { S3PreflightClient } from '../src/collector/s3-preflight.js';

type Handler = () => unknown;

class FakePreflightS3 implements S3PreflightClient {
  responses: Record<string, Handler>;
  constructor(responses: Record<string, Handler>) {
    this.responses = responses;
  }
  async send(command: unknown): Promise<unknown> {
    const name = (command as { constructor: { name: string } }).constructor.name;
    const handler = this.responses[name];
    if (!handler) throw new Error(`unexpected command ${name}`);
    return handler();
  }
}

function accessDenied(): never {
  throw Object.assign(new Error('denied'), { name: 'AccessDenied', $metadata: { httpStatusCode: 403 } });
}

const baseEnv = {
  APERTURE_COLLECTOR_STORE: 's3',
  APERTURE_COLLECTOR_S3_BUCKET: 'bucket',
  APERTURE_COLLECTOR_S3_OBJECT_LOCK_MODE: 'compliance',
  APERTURE_COLLECTOR_S3_RETENTION_DAYS: '30',
};

function passingResponses(): Record<string, Handler> {
  return {
    HeadBucketCommand: () => ({}),
    GetBucketVersioningCommand: () => ({ Status: 'Enabled' }),
    GetObjectLockConfigurationCommand: () => ({
      ObjectLockConfiguration: {
        ObjectLockEnabled: 'Enabled',
        Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: 3650 } },
      },
    }),
    GetPublicAccessBlockCommand: () => ({
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true, IgnorePublicAcls: true,
        BlockPublicPolicy: true, RestrictPublicBuckets: true,
      },
    }),
    GetBucketEncryptionCommand: () => ({
      ServerSideEncryptionConfiguration: {
        Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }],
      },
    }),
  };
}

function statusMap(checks: Awaited<ReturnType<typeof checkCollectorS3Preflight>>) {
  return Object.fromEntries(checks.map((c) => [c.name, c]));
}

describe('collector S3 preflight (read-only)', () => {
  it('passes all immutable-storage invariants with a compliant mocked bucket', async () => {
    const checks = await checkCollectorS3Preflight(baseEnv, {
      client: new FakePreflightS3(passingResponses()),
    });
    const byName = statusMap(checks);
    expect(checks.every((c) => c.status === 'pass'), JSON.stringify(checks)).toBe(true);
    expect(byName['s3-connectivity']?.status).toBe('pass');
    expect(byName['s3-versioning']?.status).toBe('pass');
    expect(byName['s3-object-lock']?.status).toBe('pass');
    expect(byName['s3-public-access']?.status).toBe('pass');
    expect(byName['s3-encryption']?.status).toBe('pass');
    expect(JSON.stringify(checks)).not.toMatch(/DeleteObject|PutBucket/);
  });

  it('fails misconfigured Versioning, Object Lock, retention, and public access', async () => {
    const responses = passingResponses();
    responses['GetBucketVersioningCommand'] = () => ({ Status: 'Suspended' });
    responses['GetObjectLockConfigurationCommand'] = () => ({
      ObjectLockConfiguration: {
        ObjectLockEnabled: 'Enabled',
        Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 10 } },
      },
    });
    responses['GetPublicAccessBlockCommand'] = () => ({
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true, IgnorePublicAcls: false,
        BlockPublicPolicy: true, RestrictPublicBuckets: true,
      },
    });
    responses['GetBucketEncryptionCommand'] = () => {
      throw Object.assign(new Error('missing'), {
        name: 'ServerSideEncryptionConfigurationNotFoundError', $metadata: { httpStatusCode: 404 },
      });
    };
    const byName = statusMap(await checkCollectorS3Preflight(baseEnv, {
      client: new FakePreflightS3(responses),
    }));
    expect(byName['s3-versioning']?.status).toBe('fail');
    expect(byName['s3-object-lock']?.status).toBe('fail');
    expect(byName['s3-object-lock']?.detail).toContain('differs from configured COMPLIANCE');
    expect(byName['s3-public-access']?.status).toBe('fail');
    expect(byName['s3-public-access']?.detail).toContain('IgnorePublicAcls');
    expect(byName['s3-encryption']?.status).toBe('warn');
    expect(byName['s3-encryption']?.detail).toContain('no default server-side encryption');
  });

  it('distinguishes missing IAM read permissions as warnings from failed invariants', async () => {
    const responses = passingResponses();
    for (const name of [
      'GetBucketVersioningCommand', 'GetObjectLockConfigurationCommand',
      'GetPublicAccessBlockCommand', 'GetBucketEncryptionCommand',
    ]) {
      responses[name] = accessDenied;
    }
    const checks = await checkCollectorS3Preflight(baseEnv, {
      client: new FakePreflightS3(responses),
    });
    const byName = statusMap(checks);
    expect(byName['s3-connectivity']?.status).toBe('pass');
    for (const name of ['s3-versioning', 's3-object-lock', 's3-public-access', 's3-encryption']) {
      expect(byName[name]?.status).toBe('warn');
      expect(byName[name]?.detail).toContain('IAM read permission missing');
    }
    expect(checks.some((c) => c.status === 'fail')).toBe(false);
  });

  it('fails closed when the bucket is unreachable/denied and checks Object Lock default warning', async () => {
    const denied = await checkCollectorS3Preflight(baseEnv, {
      client: new FakePreflightS3({ HeadBucketCommand: accessDenied }),
    });
    expect(denied).toHaveLength(1);
    expect(denied[0]).toMatchObject({ name: 's3-connectivity', status: 'fail' });

    const responses = passingResponses();
    responses['GetObjectLockConfigurationCommand'] = () => ({
      ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled' },
    });
    const checks = await checkCollectorS3Preflight(baseEnv, {
      client: new FakePreflightS3(responses),
    });
    const lock = statusMap(checks)['s3-object-lock'];
    expect(lock?.status).toBe('warn');
    expect(lock?.detail).toContain('no default retention rule');
  });

  it('sample IAM policy is least privilege and has no delete/mutation actions', () => {
    const path = join(import.meta.dirname, '../../docs/collector-s3-iam-policy.json');
    const doc = JSON.parse(readFileSync(path, 'utf8')) as {
      Statement: { Action: string | string[] }[];
    };
    const actions = doc.Statement.flatMap((s) => Array.isArray(s.Action) ? s.Action : [s.Action]);
    expect(actions).toEqual(expect.arrayContaining([
      's3:PutObject', 's3:GetObject', 's3:ListBucket',
      's3:GetBucketVersioning', 's3:GetBucketObjectLockConfiguration',
      's3:GetBucketPublicAccessBlock', 's3:GetBucketEncryption',
    ]));
    expect(actions.some((a) => /Delete|PutBucket|Lifecycle|Replication/i.test(a))).toBe(false);
    expect(actions.some((a) => /BypassGovernanceRetention/i.test(a))).toBe(false);
  });
});
