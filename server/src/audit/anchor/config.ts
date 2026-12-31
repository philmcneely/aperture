/**
 * Server-side audit anchor configuration. Secrets enter via the shared
 * <NAME>_FILE loader; errors never include token/key values.
 */
import { auditKeyFingerprint } from '../core.js';

export interface CollectorSinkConfig {
  kind: 'collector';
  sinkId: string;
  url: string;
  writeToken: string;
  collectorPublicKey: Uint8Array;
  collectorKeyFingerprint: string;
  timeoutMs: number;
  batchRows: number;
  allowPlaintext: boolean;
}

export interface AuditAnchorConfig {
  enabled: boolean;
  sinks: CollectorSinkConfig[];
  checkpointIntervalMs: number;
  syncIntervalMs: number;
}

function decodeBase64Strict(raw: string | undefined, key: string, expectedLength: number): Uint8Array {
  if (!raw || raw.trim() === '') throw new Error(`${key} is required`);
  const text = raw.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw new Error(`${key} must be base64`);
  const bytes = Buffer.from(text, 'base64');
  if (bytes.toString('base64').replace(/=+$/, '') !== text.replace(/=+$/, '')) {
    throw new Error(`${key} must be base64`);
  }
  if (bytes.length !== expectedLength) {
    throw new Error(`${key} must decode to ${expectedLength} bytes`);
  }
  return Uint8Array.from(bytes);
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
  const unsupported = unique.filter((s) => s !== 'collector');
  if (unsupported.length > 0) {
    throw new Error(`APERTURE_AUDIT_ANCHOR_SINKS supports "collector" in this build (got: ${unsupported.join(', ')})`);
  }
  const allowPlaintext = env['APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT'] === '1';
  const url = parseCollectorUrl(env['APERTURE_AUDIT_COLLECTOR_URL'], allowPlaintext);
  const writeToken = env['APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN'] ?? '';
  if (writeToken.length < 32) throw new Error('APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN must be at least 32 characters');
  const collectorPublicKey = decodeBase64Strict(
    env['APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY'], 'APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY', 1952,
  );
  const collectorKeyFingerprint = auditKeyFingerprint(collectorPublicKey);
  const sink: CollectorSinkConfig = {
    kind: 'collector',
    sinkId: 'collector',
    url,
    writeToken,
    collectorPublicKey,
    collectorKeyFingerprint,
    timeoutMs: intEnv(env, 'APERTURE_AUDIT_COLLECTOR_TIMEOUT_SECONDS', 10, 1, 120) * 1000,
    batchRows: intEnv(env, 'APERTURE_AUDIT_COLLECTOR_BATCH_ROWS', 500, 1, 2000),
    allowPlaintext,
  };
  return { enabled: true, sinks: [sink], checkpointIntervalMs, syncIntervalMs };
}

