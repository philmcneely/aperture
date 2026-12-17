/** Mounted operational secrets: atomic loading without value leakage. */
import { afterEach, describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  SECRET_FILE_ENV_KEYS,
  loadSecretFiles,
  resolveSecretEnv,
  secretEnvViolations,
} from '../src/config/secrets.js';

const roots: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-secret-files-'));
  roots.push(dir);
  return dir;
}
function file(name: string, value: string | Buffer): string {
  const path = join(tempDir(), name);
  writeFileSync(path, value, { mode: 0o600 });
  chmodSync(path, 0o600);
  return path;
}

afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('resolveSecretEnv', () => {
  it('loads file values, strips trailing line endings, and preserves embedded whitespace', () => {
    const token = 't'.repeat(64);
    const policy = '{\n  "example.test": "block"\n}';
    const env = resolveSecretEnv({
      APERTURE_TOKENS_FILE: file('tokens', `${token}\r\n`),
      APERTURE_HOST_POLICY_FILE: file('policy', `${policy}\n`),
      APERTURE_SLACK_WEBHOOK_URL_FILE: file('empty', ''),
      APERTURE_PORT: '8788',
    });
    expect(env['APERTURE_TOKENS']).toBe(token);
    expect(env['APERTURE_HOST_POLICY']).toBe(policy);
    expect(env['APERTURE_SLACK_WEBHOOK_URL']).toBe('');
    expect(env['APERTURE_PORT']).toBe('8788');
  });

  it('leaves unmanaged settings alone and ignores unknown _FILE pointers', () => {
    const input = { APERTURE_PORT: '9000', UNKNOWN_FILE: './does-not-exist' };
    expect(resolveSecretEnv(input)).toEqual(input);
    expect(input).not.toHaveProperty('UNKNOWN');
  });

  it('rejects direct/file ambiguity and missing paths without printing secret values', () => {
    const secret = 'never-print-this-value';
    expect(() => resolveSecretEnv({
      APERTURE_TOKENS: secret,
      APERTURE_TOKENS_FILE: file('tokens', secret),
    })).toThrow('APERTURE_TOKENS and APERTURE_TOKENS_FILE are mutually exclusive');
    try {
      resolveSecretEnv({ APERTURE_TOKENS_FILE: join(tempDir(), 'missing') });
      expect.fail('missing file must fail');
    } catch (err) {
      expect(String(err)).not.toContain(secret);
      expect(String(err)).toContain('APERTURE_TOKENS_FILE');
    }
  });

  it('rejects directories, embedded NULs, and oversized files', () => {
    expect(() => resolveSecretEnv({ APERTURE_TOKENS_FILE: tempDir() })).toThrow('regular file');
    expect(() => resolveSecretEnv({ APERTURE_TOKENS_FILE: file('nul', Buffer.from('abc\0def')) })).toThrow('UTF-8 text');
    expect(() => resolveSecretEnv({ APERTURE_TOKENS_FILE: file('large', Buffer.alloc(1024 * 1024 + 1)) })).toThrow('byte limit');
  });

  it('covers every supported operational secret with the _FILE convention', () => {
    for (const key of SECRET_FILE_ENV_KEYS) {
      const pointer = `${key}_FILE`;
      const path = file(key, 'configured\n');
      const env = resolveSecretEnv({ [pointer]: path });
      expect(env[key]).toBe('configured');
    }
  });
});

describe('loadSecretFiles', () => {
  it('is atomic when any referenced file is unavailable', () => {
    const env: Record<string, string | undefined> = {
      APERTURE_TOKENS_FILE: file('tokens', 't'.repeat(64)),
      APERTURE_DB_URL_FILE: join(tempDir(), 'missing'),
    };
    expect(() => loadSecretFiles(env)).toThrow('APERTURE_DB_URL_FILE');
    expect(env).not.toHaveProperty('APERTURE_TOKENS');
    expect(env['APERTURE_DB_URL']).toBeUndefined();
  });

  it('populates one process environment and reports the loaded key names, never values', () => {
    const token = 't'.repeat(64);
    const env: Record<string, string | undefined> = { APERTURE_TOKENS_FILE: file('tokens', token) };
    expect(loadSecretFiles(env)).toEqual(['APERTURE_TOKENS']);
    expect(env['APERTURE_TOKENS']).toBe(token);
    expect(loadSecretFiles.bind(undefined, env)).toThrow('mutually exclusive');
  });
});

describe('secretEnvViolations', () => {
  it('requires mounted sources only when the container policy is enabled', () => {
    expect(secretEnvViolations({ APERTURE_TOKENS: 't'.repeat(64) })).toEqual([]);
    const violations = secretEnvViolations({
      APERTURE_REQUIRE_SECRET_FILES: '1',
      APERTURE_TOKENS: 't'.repeat(64),
      APERTURE_SLACK_WEBHOOK_URL: 'https://example.invalid/hook',
    });
    expect(violations).toHaveLength(2);
    expect(violations.join(' ')).toContain('APERTURE_TOKENS_FILE');
    expect(violations.join(' ')).toContain('APERTURE_SLACK_WEBHOOK_URL_FILE');
  });

  it('accepts values resolved from their mounted files', () => {
    const env = resolveSecretEnv({ APERTURE_TOKENS_FILE: file('tokens', 't'.repeat(64)) });
    env['APERTURE_REQUIRE_SECRET_FILES'] = '1';
    expect(secretEnvViolations(env)).toEqual([]);
  });
});
