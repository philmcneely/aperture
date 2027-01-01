/**
 * Standalone append-only collector configuration. Secrets are loaded through
 * the shared <NAME>_FILE convention; validation errors never include secret
 * values. No server database or dashboard configuration is read here.
 */
import { resolveSecretEnv, secretEnvViolations } from '../config/secrets.js';
import { auditKeyFingerprint } from '../audit/core.js';
import { signPublicKey } from '../crypto/sign.js';
import { safeChainId } from '../audit/protocol.js';
import { decodePublicKeyList, dedupePublicKeysByFingerprint } from '../audit/keys.js';

export interface CollectorS3StoreConfig {
  kind: 's3';
  bucket: string;
  prefix: string;
  region: string;
  endpoint?: string;
  objectLockMode: 'governance' | 'compliance';
  retentionDays: number;
}

export type CollectorStoreConfig =
  | { kind: 'dir'; dir: string }
  | CollectorS3StoreConfig;

export interface CollectorSensorKey {
  fingerprint: string;
  publicKey: Uint8Array;
}

export interface CollectorServerKey {
  fingerprint: string;
  publicKey: Uint8Array;
}

export interface CollectorConfig {
  listenHost: string;
  listenPort: number;
  chainId?: string;
  store: CollectorStoreConfig;
  /** Primary/current server audit key (first pinned server key). */
  serverPublicKey: Uint8Array;
  serverKeyFingerprint: string;
  /** Full pinned server audit key set (old + new during rotation). */
  serverPublicKeys: CollectorServerKey[];
  sensorPublicKeys: CollectorSensorKey[];
  writeToken: string;
  sensorWriteToken?: string;
  /** Per-sensor write tokens keyed by sensor signing-key fingerprint. */
  sensorWriteTokens: Record<string, string>;
  readToken: string;
  signingSeed: Uint8Array;
  collectorPublicKey: Uint8Array;
  collectorKeyFingerprint: string;
  collectorId: string;
  maxBatchRows: number;
  maxBodyBytes: number;
  readLimit: number;
  exportMaxRows: number;
  tlsTerminated: boolean;
  allowPlaintext: boolean;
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

export function parseListen(raw: string): { host: string; port: number } {
  const text = raw.trim();
  let host: string;
  let portText: string;
  if (text.startsWith('[')) {
    const close = text.indexOf(']:');
    if (close < 0) throw new Error('APERTURE_COLLECTOR_LISTEN must be host:port');
    host = text.slice(1, close);
    portText = text.slice(close + 2);
  } else {
    const idx = text.lastIndexOf(':');
    if (idx <= 0) throw new Error('APERTURE_COLLECTOR_LISTEN must be host:port');
    host = text.slice(0, idx);
    portText = text.slice(idx + 1);
  }
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('APERTURE_COLLECTOR_LISTEN port must be 1..65535');
  }
  return { host, port };
}

export function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export function collectorS3ConfigFromEnv(env: Record<string, string | undefined> = process.env): CollectorS3StoreConfig {
  const bucket = env['APERTURE_COLLECTOR_S3_BUCKET']?.trim();
  if (!bucket) throw new Error('APERTURE_COLLECTOR_S3_BUCKET is required for the s3 store');
  const endpoint = env['APERTURE_COLLECTOR_S3_ENDPOINT']?.trim();
  const mode = env['APERTURE_COLLECTOR_S3_OBJECT_LOCK_MODE']?.trim() || 'governance';
  if (mode !== 'governance' && mode !== 'compliance') {
    throw new Error('APERTURE_COLLECTOR_S3_OBJECT_LOCK_MODE must be governance or compliance');
  }
  return {
    kind: 's3',
    bucket,
    prefix: env['APERTURE_COLLECTOR_S3_PREFIX']?.trim() || 'aperture-collector',
    region: env['APERTURE_COLLECTOR_S3_REGION']?.trim() || 'us-east-1',
    ...(endpoint ? { endpoint } : {}),
    objectLockMode: mode,
    retentionDays: intEnv(env, 'APERTURE_COLLECTOR_S3_RETENTION_DAYS', 3650, 1, 36500),
  };
}

export function collectorConfigFromEnv(rawEnv: Record<string, string | undefined> = process.env): CollectorConfig {
  return collectorConfigFromResolvedEnv(resolveSecretEnv(rawEnv));
}

/** Config from env already resolved with resolveSecretEnv/loadSecretFiles. */
export function collectorConfigFromResolvedEnv(env: Record<string, string | undefined>): CollectorConfig {
  const violations = secretEnvViolations(env);
  if (violations.length > 0) throw new Error(violations.join('; '));
  const listen = parseListen(env['APERTURE_COLLECTOR_LISTEN']?.trim() || '127.0.0.1:8789');
  const chainIdRaw = env['APERTURE_COLLECTOR_CHAIN_ID']?.trim();
  if (chainIdRaw && !safeChainId(chainIdRaw)) {
    throw new Error('APERTURE_COLLECTOR_CHAIN_ID must match [A-Za-z0-9][A-Za-z0-9._-]{0,127}');
  }
  const storeKind = env['APERTURE_COLLECTOR_STORE']?.trim() || 'dir';
  let store: CollectorStoreConfig;
  if (storeKind === 'dir') {
    const dir = env['APERTURE_COLLECTOR_DIR']?.trim();
    if (!dir) throw new Error('APERTURE_COLLECTOR_DIR is required for the directory store');
    store = { kind: 'dir', dir };
  } else if (storeKind === 's3') {
    store = collectorS3ConfigFromEnv(env);
  } else {
    throw new Error('APERTURE_COLLECTOR_STORE must be dir or s3');
  }

  const writeToken = env['APERTURE_COLLECTOR_WRITE_TOKEN'] ?? '';
  const readToken = env['APERTURE_COLLECTOR_READ_TOKEN'] ?? '';
  if (writeToken.length < 32) throw new Error('APERTURE_COLLECTOR_WRITE_TOKEN must be at least 32 characters');
  if (readToken.length < 32) throw new Error('APERTURE_COLLECTOR_READ_TOKEN must be at least 32 characters');
  if (writeToken === readToken) throw new Error('collector write and read tokens must be distinct');
  const sensorWriteTokenRaw = env['APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN'] ?? '';
  const sensorWriteToken = sensorWriteTokenRaw.trim();
  if (sensorWriteToken !== '') {
    if (sensorWriteToken.length < 32) throw new Error('APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN must be at least 32 characters');
    if (sensorWriteToken === writeToken || sensorWriteToken === readToken) {
      throw new Error('collector sensor write token must be distinct from server write and read tokens');
    }
  }
  const sensorPublicKeysRaw = env['APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS'] ?? '';
  const sensorPublicKeys: CollectorSensorKey[] = [];
  const seenSensorKeys = new Set<string>();
  for (const piece of sensorPublicKeysRaw.split(/[\s,]+/).map((s) => s.trim()).filter((s) => s !== '')) {
    const key = decodeBase64Strict(piece, 'APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS', 1952);
    const fingerprint = auditKeyFingerprint(key);
    if (seenSensorKeys.has(fingerprint)) continue;
    seenSensorKeys.add(fingerprint);
    sensorPublicKeys.push({ fingerprint, publicKey: key });
  }
  const sensorWriteTokensRaw = env['APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS'] ?? '';
  const sensorWriteTokens: Record<string, string> = {};
  const seenSensorTokenValues = new Set<string>();
  for (const piece of sensorWriteTokensRaw.split(/[\s,]+/).map((s) => s.trim()).filter((s) => s !== '')) {
    const eq = piece.indexOf('=');
    if (eq <= 0 || eq >= piece.length - 1) {
      throw new Error('APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS must contain fingerprint=token entries');
    }
    const fingerprint = piece.slice(0, eq).toLowerCase();
    const token = piece.slice(eq + 1);
    if (!/^[0-9a-f]{16}$/.test(fingerprint)) {
      throw new Error('APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS entries require a 16-hex sensor key fingerprint');
    }
    if (token.length < 32) {
      throw new Error('APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS tokens must be at least 32 characters');
    }
    if (sensorWriteTokens[fingerprint] !== undefined) {
      throw new Error('APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS has a duplicate sensor fingerprint');
    }
    if (token === writeToken || token === readToken || token === sensorWriteToken || seenSensorTokenValues.has(token)) {
      throw new Error('collector sensor write tokens must be distinct from other bearer tokens');
    }
    seenSensorTokenValues.add(token);
    sensorWriteTokens[fingerprint] = token;
  }
  for (const fingerprint of Object.keys(sensorWriteTokens)) {
    if (!seenSensorKeys.has(fingerprint)) {
      throw new Error(`APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS references sensor key ${fingerprint} not present in APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS`);
    }
  }

  const serverSingular = decodePublicKeyList(
    env['APERTURE_COLLECTOR_SERVER_PUBLIC_KEY'], 'APERTURE_COLLECTOR_SERVER_PUBLIC_KEY', 1952,
  );
  const serverPlural = decodePublicKeyList(
    env['APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS'], 'APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS', 1952,
  );
  if (serverSingular.length === 0 && serverPlural.length === 0) {
    throw new Error('APERTURE_COLLECTOR_SERVER_PUBLIC_KEY is required');
  }
  const { keys: serverKeySet, fingerprints: serverKeyFingerprints } =
    dedupePublicKeysByFingerprint([...serverSingular, ...serverPlural]);
  const serverPublicKeys: CollectorServerKey[] = serverKeySet.map((publicKey, i) => ({
    fingerprint: serverKeyFingerprints[i]!,
    publicKey,
  }));
  const serverPublicKey = serverPublicKeys[0]!.publicKey;
  const serverKeyFingerprint = serverPublicKeys[0]!.fingerprint;
  const signingSeed = decodeBase64Strict(env['APERTURE_COLLECTOR_SIGNING_SEED'], 'APERTURE_COLLECTOR_SIGNING_SEED', 32);
  const collectorPublicKey = signPublicKey(65, signingSeed);
  const collectorKeyFingerprint = auditKeyFingerprint(collectorPublicKey);

  const tlsTerminated = env['APERTURE_COLLECTOR_TLS_TERMINATED'] === '1';
  const allowPlaintext = env['APERTURE_COLLECTOR_ALLOW_PLAINTEXT'] === '1';
  if (!isLoopbackHost(listen.host) && !tlsTerminated && !allowPlaintext) {
    throw new Error('plaintext non-loopback collector listener refused; set APERTURE_COLLECTOR_TLS_TERMINATED=1 behind a TLS proxy, bind loopback, or explicitly set APERTURE_COLLECTOR_ALLOW_PLAINTEXT=1 for controlled development');
  }

  return {
    listenHost: listen.host,
    listenPort: listen.port,
    ...(chainIdRaw ? { chainId: chainIdRaw } : {}),
    store,
    serverPublicKey,
    serverKeyFingerprint,
    serverPublicKeys,
    sensorPublicKeys,
    writeToken,
    ...(sensorWriteToken ? { sensorWriteToken } : {}),
    sensorWriteTokens,
    readToken,
    signingSeed,
    collectorPublicKey,
    collectorKeyFingerprint,
    collectorId: `collector_${collectorKeyFingerprint}`,
    maxBatchRows: intEnv(env, 'APERTURE_COLLECTOR_MAX_BATCH_ROWS', 1000, 1, 2000),
    maxBodyBytes: intEnv(env, 'APERTURE_COLLECTOR_MAX_BODY_BYTES', 8 * 1024 * 1024, 1024, 64 * 1024 * 1024),
    readLimit: intEnv(env, 'APERTURE_COLLECTOR_READ_LIMIT', 1000, 1, 5000),
    exportMaxRows: intEnv(env, 'APERTURE_COLLECTOR_EXPORT_MAX_ROWS', 50_000, 1, 200_000),
    tlsTerminated,
    allowPlaintext,
  };
}
