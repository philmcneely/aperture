import { afterEach, describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  collectorConfigFromEnv, parseListen,
} from '../src/collector/config.js';
import { runCollectorDoctor, formatCollectorDoctor } from '../src/collector/doctor.js';
import { generateSignKey } from '../src/crypto/sign.js';
import {
  READ_TOKEN, WRITE_TOKEN, b64, envForCollector,
} from './collector-helpers.js';

const roots: string[] = [];
function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aperture-collector-config-'));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('collector configuration and doctor', () => {
  it('parses env, validates keys/tokens/listener, and accepts mounted secret files', () => {
    const dir = tempRoot();
    const server = generateSignKey(65);
    const collector = generateSignKey(65);
    const env = envForCollector(dir, server.publicKey, collector.privateSeed);
    const cfg = collectorConfigFromEnv(env);
    expect(cfg.listenHost).toBe('127.0.0.1');
    expect(cfg.listenPort).toBe(8789);
    expect(cfg.store).toEqual({ kind: 'dir', dir });
    expect(cfg.serverKeyFingerprint).toMatch(/^[0-9a-f]{16}$/);
    expect(cfg.collectorId.startsWith('collector_')).toBe(true);
    expect(cfg.maxBatchRows).toBe(1000);

    const sensor = generateSignKey(65);
    const sensorToken = 's'.repeat(48);
    const sensorCfg = collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN: sensorToken,
      APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS: b64(sensor.publicKey),
    }));
    expect(sensorCfg.sensorWriteToken).toBe(sensorToken);
    expect(sensorCfg.sensorPublicKeys).toHaveLength(1);
    const sensorFp = sensorCfg.sensorPublicKeys[0]!.fingerprint;
    expect(sensorFp).toMatch(/^[0-9a-f]{16}$/);
    const perSensorToken = 'p'.repeat(48);
    const perSensorCfg = collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS: b64(sensor.publicKey),
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS: `${sensorFp}=${perSensorToken}`,
    }));
    expect(perSensorCfg.sensorWriteTokens).toEqual({ [sensorFp]: perSensorToken });
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS: `${sensorFp}=short`,
    }))).toThrow(/at least 32/);
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS: `not-a-fingerprint=${perSensorToken}`,
    }))).toThrow(/fingerprint/);
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKENS: `${'a'.repeat(16)}=${perSensorToken}`,
    }))).toThrow(/not present/);
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN: 'short',
    }))).toThrow(/SENSOR_WRITE_TOKEN/);
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_WRITE_TOKEN: WRITE_TOKEN,
    }))).toThrow(/distinct/);
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_SENSOR_PUBLIC_KEYS: 'not-base64',
    }))).toThrow(/SENSOR_PUBLIC_KEYS/);

    expect(parseListen('[::1]:8789')).toEqual({ host: '::1', port: 8789 });
    expect(() => parseListen('bad')).toThrow();
    expect(() => collectorConfigFromEnv({ ...env, APERTURE_COLLECTOR_WRITE_TOKEN: 'short' })).toThrow(/WRITE_TOKEN/);
    expect(() => collectorConfigFromEnv({ ...env, APERTURE_COLLECTOR_READ_TOKEN: WRITE_TOKEN })).toThrow(/distinct/);
    expect(() => collectorConfigFromEnv({ ...env, APERTURE_COLLECTOR_LISTEN: '0.0.0.0:8789' })).toThrow(/plaintext/);
    expect(collectorConfigFromEnv({
      ...env, APERTURE_COLLECTOR_LISTEN: '0.0.0.0:8789', APERTURE_COLLECTOR_TLS_TERMINATED: '1',
    }).tlsTerminated).toBe(true);

    const seedFile = join(dir, 'seed');
    const pubFile = join(dir, 'server.pub');
    const writeFile = join(dir, 'write.token');
    const readFile = join(dir, 'read.token');
    writeFileSync(seedFile, `${b64(collector.privateSeed)}\n`, { mode: 0o600 });
    writeFileSync(pubFile, `${b64(server.publicKey)}\n`, { mode: 0o600 });
    writeFileSync(writeFile, `${WRITE_TOKEN}\n`, { mode: 0o600 });
    writeFileSync(readFile, `${READ_TOKEN}\n`, { mode: 0o600 });
    const fileEnv = {
      APERTURE_COLLECTOR_DIR: dir,
      APERTURE_COLLECTOR_SIGNING_SEED_FILE: seedFile,
      APERTURE_COLLECTOR_SERVER_PUBLIC_KEY_FILE: pubFile,
      APERTURE_COLLECTOR_WRITE_TOKEN_FILE: writeFile,
      APERTURE_COLLECTOR_READ_TOKEN_FILE: readFile,
      APERTURE_REQUIRE_SECRET_FILES: '1',
    };
    const fileCfg = collectorConfigFromEnv(fileEnv);
    expect(fileCfg.collectorKeyFingerprint).toBe(cfg.collectorKeyFingerprint);
    expect(() => collectorConfigFromEnv({
      ...fileEnv, APERTURE_COLLECTOR_READ_TOKEN: READ_TOKEN,
    })).toThrow(/mutually exclusive/);
    expect(() => collectorConfigFromEnv({
      APERTURE_COLLECTOR_DIR: dir,
      APERTURE_COLLECTOR_SIGNING_SEED_FILE: seedFile,
      APERTURE_COLLECTOR_SERVER_PUBLIC_KEY_FILE: pubFile,
      APERTURE_COLLECTOR_WRITE_TOKEN: WRITE_TOKEN,
      APERTURE_COLLECTOR_READ_TOKEN: READ_TOKEN,
      APERTURE_REQUIRE_SECRET_FILES: '1',
    })).toThrow(/must be supplied through/);
  });

  it('doctor reports checks without leaking secrets and catches unsafe storage', () => {
    const dir = tempRoot();
    const server = generateSignKey(65);
    const collector = generateSignKey(65);
    const env = envForCollector(dir, server.publicKey, collector.privateSeed);
    const report = runCollectorDoctor(env);
    expect(report.ok).toBe(true);
    const text = formatCollectorDoctor(report) + JSON.stringify(report);
    expect(text).not.toContain(WRITE_TOKEN);
    expect(text).not.toContain(READ_TOKEN);
    expect(text).not.toContain(b64(collector.privateSeed));
    expect(report.checks.find((c) => c.name === 'storage')?.status).toBe('pass');

    const openDir = tempRoot();
    chmodSync(openDir, 0o755);
    const warning = runCollectorDoctor(envForCollector(openDir, server.publicKey, collector.privateSeed));
    expect(warning.checks.find((c) => c.name === 'storage')?.status).toBe('warn');

    const linkParent = tempRoot();
    const link = join(linkParent, 'link');
    symlinkSync(openDir, link);
    const linked = runCollectorDoctor(envForCollector(link, server.publicKey, collector.privateSeed));
    expect(linked.ok).toBe(false);
    expect(linked.checks.find((c) => c.name === 'storage')?.status).toBe('fail');

    const missing = runCollectorDoctor({ APERTURE_COLLECTOR_WRITE_TOKEN: 'short-secret-value' });
    expect(missing.ok).toBe(false);
    expect(JSON.stringify(missing)).not.toContain('short-secret-value');

    const missingDir = join(tempRoot(), 'new-dir');
    const createReport = runCollectorDoctor(envForCollector(missingDir, server.publicKey, collector.privateSeed));
    expect(createReport.checks.find((c) => c.name === 'storage')?.status).toBe('pass');
  });

  it('reports non-loopback plaintext warnings and s3 config validation', () => {
    const dir = tempRoot();
    const server = generateSignKey(65);
    const collector = generateSignKey(65);
    const env = envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_LISTEN: '0.0.0.0:8789',
      APERTURE_COLLECTOR_ALLOW_PLAINTEXT: '1',
    });
    const report = runCollectorDoctor(env);
    expect(report.ok).toBe(true);
    expect(report.checks.find((c) => c.name === 'listener')?.status).toBe('warn');
    const s3 = collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_STORE: 's3',
      APERTURE_COLLECTOR_S3_BUCKET: 'bucket',
      APERTURE_COLLECTOR_S3_OBJECT_LOCK_MODE: 'compliance',
      APERTURE_COLLECTOR_S3_RETENTION_DAYS: '30',
    }));
    expect(s3.store).toMatchObject({ kind: 's3', bucket: 'bucket', objectLockMode: 'compliance', retentionDays: 30 });
    expect(() => collectorConfigFromEnv(envForCollector(dir, server.publicKey, collector.privateSeed, {
      APERTURE_COLLECTOR_STORE: 's3',
    }))).toThrow(/S3_BUCKET/);
  });
});
