/** Server readiness doctor: key/config validation without secret leaks. */
import { describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runDoctor } from '../src/doctor/doctor.js';
import { generateCaptureKey } from '../src/crypto/seal.js';
import { generateSignKey } from '../src/crypto/sign.js';

const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64');

describe('server doctor', () => {
  it('reports blocking errors for missing token, keys, and DB', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'aperture-doctor-'));
    const report = await runDoctor({ env: {}, cwd });
    expect(report.ok).toBe(false);
    expect(report.checks.find((c) => c.name === 'api-token')?.status).toBe('fail');
    expect(report.checks.find((c) => c.name === 'ingest-key')?.status).toBe('fail');
    expect(report.checks.find((c) => c.name === 'postgres')?.status).toBe('fail');
    expect(report.checks.find((c) => c.name === 'dashboard')?.status).toBe('warn');
  });

  it('accepts valid keys and never prints seed/token values', async () => {
    const root = mkdtempSync(join(tmpdir(), 'aperture-doctor-'));
    const cwd = join(root, 'server');
    mkdirSync(cwd);
    const assets = join(root, 'web', 'dist', 'assets');
    mkdirSync(assets, { recursive: true });
    writeFileSync(join(root, 'web', 'dist', 'index.html'), '<html></html>');
    writeFileSync(join(assets, 'app.js'), '');
    writeFileSync(join(assets, 'app.css'), '');
    const capture = generateCaptureKey();
    const policy = generateSignKey(65);
    const token = 't'.repeat(64);
    const report = await runDoctor({
      cwd,
      env: {
        APERTURE_TOKENS: token,
        APERTURE_INGEST_PRIVATE_SEED: b64(capture.privateSeed),
        APERTURE_POLICY_SIGNING_SEED: b64(policy.privateSeed),
        APERTURE_CAPTURE_PUBLIC_KEY: b64(capture.publicKey),
        APERTURE_CAPTURE_PRIVATE_SEED: b64(capture.privateSeed),
        APERTURE_PORT: '8788',
      },
    });
    expect(report.checks.find((c) => c.name === 'api-token')?.status).toBe('pass');
    expect(report.checks.find((c) => c.name === 'ingest-key')?.status).toBe('pass');
    expect(report.checks.find((c) => c.name === 'policy-signing-key')?.status).toBe('pass');
    expect(report.checks.find((c) => c.name === 'capture-key')?.status).toBe('pass');
    expect(report.checks.find((c) => c.name === 'dashboard')?.status).toBe('pass');
    const text = JSON.stringify(report);
    expect(text).not.toContain(token);
    expect(text).not.toContain(b64(capture.privateSeed));
    expect(text).not.toContain(b64(policy.privateSeed));
    expect(text).toMatch(/public-key fingerprint [0-9a-f]{16}/);
  });

  it('rejects mismatched capture keypairs and default demo credentials', async () => {
    const capture = generateCaptureKey();
    const other = generateCaptureKey();
    const report = await runDoctor({
      env: {
        APERTURE_TOKENS: 'dev-token-change-me',
        APERTURE_INGEST_PRIVATE_SEED: b64(capture.privateSeed),
        APERTURE_CAPTURE_PUBLIC_KEY: b64(other.publicKey),
        APERTURE_CAPTURE_PRIVATE_SEED: b64(capture.privateSeed),
      },
    });
    expect(report.checks.find((c) => c.name === 'api-token')?.status).toBe('warn');
    expect(report.checks.find((c) => c.name === 'capture-key')?.status).toBe('fail');
    expect(report.ok).toBe(false);
  });

  it('checks Postgres and current migrations when a test DB is configured', async () => {
    const url = process.env['APERTURE_TEST_DB_URL'];
    if (!url) return;
    const capture = generateCaptureKey();
    const report = await runDoctor({
      env: {
        APERTURE_TOKENS: 'x'.repeat(64),
        APERTURE_INGEST_PRIVATE_SEED: b64(capture.privateSeed),
        APERTURE_DB_URL: url,
      },
    });
    expect(report.checks.find((c) => c.name === 'postgres')?.status).not.toBe('fail');
  }, 30_000);
});
