import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runDoctor, anchorSinkStatusCheck } from '../src/doctor/doctor.js';
import { generateCaptureKey } from '../src/crypto/seal.js';
import { generateSignKey } from '../src/crypto/sign.js';
import type { AnchorSinkStatus } from '../src/audit/anchor/status.js';

const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64');

function sinkStatus(partial: Partial<AnchorSinkStatus>): AnchorSinkStatus {
  return {
    sinkId: 'collector',
    configured: true,
    chainId: 'chain_test',
    lastCollectedSeq: 0,
    lastCollectedHeadHash: null,
    lastAnchorCheckpointId: null,
    consecutiveFailures: 0,
    lastError: null,
    nextAttemptAt: null,
    updatedAt: null,
    latestDeliveries: {},
    ...partial,
  };
}

describe('server doctor anchor warnings', () => {
  it('warns for same-host directory sinks and plaintext collector transport', async () => {
    const root = mkdtempSync(join(tmpdir(), 'aperture-doctor-anchor-warnings-'));
    const server = generateSignKey(65);
    const collector = generateSignKey(65);
    const report = await runDoctor({
      cwd: root,
      env: {
        APERTURE_TOKENS: 't'.repeat(64),
        APERTURE_INGEST_PRIVATE_SEED: b64(generateCaptureKey().privateSeed),
        APERTURE_AUDIT_SIGNING_SEED: b64(server.privateSeed),
        APERTURE_AUDIT_ANCHOR_SINKS: 'collector,directory',
        APERTURE_AUDIT_COLLECTOR_URL: 'http://127.0.0.1:8789',
        APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT: '1',
        APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN: 'w'.repeat(48),
        APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY: b64(collector.publicKey),
        APERTURE_AUDIT_ANCHOR_DIR: join(root, 'anchors'),
      },
    });
    expect(report.checks.find((c) => c.name === 'audit-anchor')?.status).toBe('pass');
    const directory = report.checks.find((c) => c.name === 'audit-anchor-directory');
    expect(directory?.status).toBe('warn');
    expect(directory?.detail).toContain('not an independent trust boundary');
    const transport = report.checks.find((c) => c.name === 'audit-anchor-collector-transport');
    expect(transport?.status).toBe('warn');
    expect(transport?.detail).toContain('plaintext HTTP');
    const text = JSON.stringify(report);
    expect(text).not.toContain('w'.repeat(48));
  });

  it('reports anchor lag/backoff status from cursor summaries', () => {
    expect(anchorSinkStatusCheck(10, [sinkStatus({ lastCollectedSeq: 10 })]).status).toBe('pass');
    const lag = anchorSinkStatusCheck(10, [sinkStatus({ lastCollectedSeq: 7 })]);
    expect(lag.status).toBe('warn');
    expect(lag.detail).toContain('seq=7/10 (lag 3)');
    const failing = anchorSinkStatusCheck(10, [sinkStatus({
      lastCollectedSeq: 10, consecutiveFailures: 2, nextAttemptAt: '2026-12-30T12:05:00.000Z',
    })]);
    expect(failing.status).toBe('warn');
    expect(failing.detail).toContain('failures=2');
    expect(failing.detail).toContain('next=2026-12-30T12:05:00.000Z');
    expect(anchorSinkStatusCheck(0, []).status).toBe('warn');
  });
});
