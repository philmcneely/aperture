/**
 * Server-side audit anchor configuration. Secrets enter via the shared
 * <NAME>_FILE loader; errors never include token/key values.
 */
import { auditKeyFingerprint } from '../core.js';
import { decodePublicKeyList, dedupePublicKeysByFingerprint } from '../keys.js';

export interface CollectorSinkConfig {
  kind: 'collector';
  sinkId: string;
  url: string;
  writeToken: string;
  /** Primary/current collector receipt key (first pinned key). */
  collectorPublicKey: Uint8Array;
  collectorKeyFingerprint: string;
  /** Full pinned collector receipt key set (old + new during rotation). */
  collectorPublicKeys: Uint8Array[];
  collectorKeyFingerprints: string[];
  timeoutMs: number;
  batchRows: number;
  allowPlaintext: boolean;
}

export interface S3SinkConfig {
  kind: 's3';
  sinkId: string;
  bucket: string;
  prefix: string;
  region: string;
  endpoint?: string;
  objectLockMode: 'governance' | 'compliance';
  retentionDays: number;
}

export interface DirectorySinkConfig {
  kind: 'directory';
  sinkId: string;
  dir: string;
}

export type AnchorSinkConfig = CollectorSinkConfig | S3SinkConfig | DirectorySinkConfig;

export interface AuditAnchorConfig {
  enabled: boolean;
  sinks: AnchorSinkConfig[];
  checkpointIntervalMs: number;
  syncIntervalMs: number;
}

function intEnv(
  env: Record<string, string | undefined>,
  key: string,
  def: number,
  min: number,
  max: number,
): number {
  const raw = env[key]?.trim();
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${key} must be an integer ${min}..${max}`);
  }
  return n;
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
}

export function parseCollectorUrl(raw: string | undefined, allowPlaintext: boolean): string {
  if (!raw || raw.trim() === '') throw new Error('APERTURE_AUDIT_COLLECTOR_URL is required for the collector sink');
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error('APERTURE_AUDIT_COLLECTOR_URL must be a valid URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('APERTURE_AUDIT_COLLECTOR_URL must use https');
  }
  if (url.username || url.password) {
    throw new Error('APERTURE_AUDIT_COLLECTOR_URL must not include credentials');
  }
  if (url.search || url.hash) {
    throw new Error('APERTURE_AUDIT_COLLECTOR_URL must not include query or fragment');
  }
  if (url.protocol === 'http:' && !isLoopbackHost(url.hostname) && !allowPlaintext) {
    throw new Error('plaintext non-loopback collector URL refused; use https, loopback, or explicitly set APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT=1 for controlled development');
  }
  const pathname = url.pathname.replace(/\/+$/, '');
  return `${url.origin}${pathname}`;
}

export function auditAnchorConfigFromEnv(env: Record<string, string | undefined> = process.env): AuditAnchorConfig {
  const checkpointIntervalMs = intEnv(env, 'APERTURE_AUDIT_CHECKPOINT_INTERVAL_SECONDS', 3600, 1, 86_400) * 1000;
  const syncIntervalMs = intEnv(env, 'APERTURE_AUDIT_COLLECTOR_SYNC_SECONDS', 60, 1, 86_400) * 1000;
  const rawSinks = (env['APERTURE_AUDIT_ANCHOR_SINKS'] ?? '')
    .split(',').map((s) => s.trim().toLowerCase()).filter((s) => s !== '');
  if (rawSinks.length === 0) {
    return { enabled: false, sinks: [], checkpointIntervalMs, syncIntervalMs };
  }
  const unique = [...new Set(rawSinks)];
  const unsupported = unique.filter((s) => s !== 'collector' && s !== 's3' && s !== 'directory');
  if (unsupported.length > 0) {
    throw new Error(`APERTURE_AUDIT_ANCHOR_SINKS supports collector, s3, directory (got: ${unsupported.join(', ')})`);
  }
  const sinks: AnchorSinkConfig[] = [];
  for (const kind of unique) {
    if (kind === 'collector') {
      const allowPlaintext = env['APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT'] === '1';
      const url = parseCollectorUrl(env['APERTURE_AUDIT_COLLECTOR_URL'], allowPlaintext);
      const writeToken = env['APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN'] ?? '';
      if (writeToken.length < 32) throw new Error('APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN must be at least 32 characters');
      const singular = decodePublicKeyList(
        env['APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY'], 'APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY', 1952,
      );
      const plural = decodePublicKeyList(
        env['APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS'], 'APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS', 1952,
      );
      if (singular.length === 0 && plural.length === 0) {
        throw new Error('APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY is required');
      }
      const { keys: collectorPublicKeys, fingerprints } = dedupePublicKeysByFingerprint([...singular, ...plural]);
      const collectorPublicKey = collectorPublicKeys[0]!;
      const collectorKeyFingerprint = auditKeyFingerprint(collectorPublicKey);
      sinks.push({
        kind: 'collector',
        sinkId: 'collector',
        url,
        writeToken,
        collectorPublicKey,
        collectorKeyFingerprint,
        collectorPublicKeys,
        collectorKeyFingerprints: fingerprints,
        timeoutMs: intEnv(env, 'APERTURE_AUDIT_COLLECTOR_TIMEOUT_SECONDS', 10, 1, 120) * 1000,
        batchRows: intEnv(env, 'APERTURE_AUDIT_COLLECTOR_BATCH_ROWS', 500, 1, 2000),
        allowPlaintext,
      });
    } else if (kind === 's3') {
      const bucket = env['APERTURE_AUDIT_ANCHOR_S3_BUCKET']?.trim();
      if (!bucket) throw new Error('APERTURE_AUDIT_ANCHOR_S3_BUCKET is required for the s3 sink');
      const mode = env['APERTURE_AUDIT_ANCHOR_S3_OBJECT_LOCK_MODE']?.trim() || 'governance';
      if (mode !== 'governance' && mode !== 'compliance') {
        throw new Error('APERTURE_AUDIT_ANCHOR_S3_OBJECT_LOCK_MODE must be governance or compliance');
      }
      const endpoint = env['APERTURE_AUDIT_ANCHOR_S3_ENDPOINT']?.trim();
      sinks.push({
        kind: 's3',
        sinkId: 's3',
        bucket,
        prefix: env['APERTURE_AUDIT_ANCHOR_S3_PREFIX']?.trim() || 'aperture-audit-anchors',
        region: env['APERTURE_AUDIT_ANCHOR_S3_REGION']?.trim() || 'us-east-1',
        ...(endpoint ? { endpoint } : {}),
        objectLockMode: mode,
        retentionDays: intEnv(env, 'APERTURE_AUDIT_ANCHOR_S3_RETENTION_DAYS', 3650, 1, 36500),
      });
    } else {
      const dir = env['APERTURE_AUDIT_ANCHOR_DIR']?.trim();
      if (!dir) throw new Error('APERTURE_AUDIT_ANCHOR_DIR is required for the directory sink');
      sinks.push({ kind: 'directory', sinkId: 'directory', dir });
    }
  }
  return { enabled: true, sinks, checkpointIntervalMs, syncIntervalMs };
}

