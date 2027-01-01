/**
 * Operational secrets may be supplied as mounted files via <NAME>_FILE.
 * File contents replace the in-memory process setting only after every
 * referenced file has been read successfully, so startup is atomic and no
 * partially loaded configuration reaches the deployment guard or server.
 */
import { readFileSync, statSync } from 'node:fs';

const MAX_SECRET_BYTES = 1024 * 1024;

/** Every sensitive/operational value Compose must keep out of container
 * environment entries. Public keys/policy JSON travel the same file path to
 * keep mounting configuration uniform. */
export const SECRET_FILE_ENV_KEYS = [
  'APERTURE_DB_URL',
  'APERTURE_TOKENS',
  'APERTURE_INGEST_PRIVATE_SEED',
  'APERTURE_CAPTURE_PUBLIC_KEY',
  'APERTURE_CAPTURE_PRIVATE_SEED',
  'APERTURE_POLICY_SIGNING_SEED',
  'APERTURE_AUDIT_SIGNING_SEED',
  'APERTURE_AUDIT_SIGNING_SEED_PREVIOUS',
  'APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN',
  'APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY',
  'APERTURE_AUDIT_COLLECTOR_PUBLIC_KEYS',
  'APERTURE_COLLECTOR_SIGNING_SEED',
  'APERTURE_COLLECTOR_SERVER_PUBLIC_KEY',
  'APERTURE_COLLECTOR_SERVER_PUBLIC_KEYS',
  'APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS',
  'APERTURE_COLLECTOR_WRITE_TOKEN',
  'APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN',
  'APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS',
  'APERTURE_COLLECTOR_READ_TOKEN',
  'APERTURE_HOST_POLICY',
  'APERTURE_SLACK_WEBHOOK_URL',
  'APERTURE_OIDC_CLIENT_SECRET',
  'APERTURE_ANTHROPIC_ADMIN_KEY',
  'APERTURE_OPENAI_ADMIN_KEY',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
] as const;

export type SecretFileEnv = Record<string, string | undefined>;
export type SecretEnvKey = typeof SECRET_FILE_ENV_KEYS[number];

export function secretFilePointer(key: string): string {
  return `${key}_FILE`;
}

function readSecretFile(key: SecretEnvKey, path: string): string {
  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) throw new Error('not a regular file');
    size = stat.size;
  } catch {
    throw new Error(`${key}_FILE must reference a readable regular file`);
  }
  if (size > MAX_SECRET_BYTES) {
    throw new Error(`${key}_FILE exceeds the ${MAX_SECRET_BYTES}-byte limit`);
  }
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    throw new Error(`${key}_FILE must reference a readable regular file`);
  }
  if (raw.includes('\0')) throw new Error(`${key}_FILE must contain UTF-8 text`);
  // Secret providers commonly terminate file values with a newline. Strip
  // only trailing line endings; embedded whitespace remains significant.
  return raw.replace(/[\r\n]+$/, '');
}

export function resolveSecretEnv(env: SecretFileEnv = process.env): SecretFileEnv {
  const resolved: SecretFileEnv = { ...env };
  for (const key of SECRET_FILE_ENV_KEYS) {
    const pointer = secretFilePointer(key);
    const path = env[pointer]?.trim();
    if (!path) continue;
    if (env[key] !== undefined) {
      throw new Error(`${key} and ${pointer} are mutually exclusive`);
    }
    resolved[key] = readSecretFile(key, path);
  }
  return resolved;
}

/** Mutate one process environment for modules that still read process.env.
 * Object assignment occurs only after every file loads successfully. Values
 * are held in memory, never written to disk or emitted in logs. */
export function loadSecretFiles(env: SecretFileEnv = process.env): SecretEnvKey[] {
  const resolved = resolveSecretEnv(env);
  const loaded = SECRET_FILE_ENV_KEYS.filter((key) => Boolean(env[secretFilePointer(key)]?.trim()));
  Object.assign(env, resolved);
  return loaded;
}

/** Containers opt into this policy with APERTURE_REQUIRE_SECRET_FILES=1.
 * The loader has already populated values from files at this point, so a
 * secret without its _FILE pointer is a raw-environment regression. */
export function secretEnvViolations(env: SecretFileEnv): string[] {
  if (env['APERTURE_REQUIRE_SECRET_FILES'] !== '1') return [];
  return SECRET_FILE_ENV_KEYS
    .filter((key) => Boolean(env[key]?.trim()) && !env[secretFilePointer(key)]?.trim())
    .map((key) => `${key} must be supplied through ${secretFilePointer(key)} when APERTURE_REQUIRE_SECRET_FILES=1`);
}
