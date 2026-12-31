import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateCaptureKey } from '../src/crypto/seal.js';
import { generateSignKey } from '../src/crypto/sign.js';
import { auditKeyFingerprint, canonical, sha256Hex } from '../src/audit/core.js';
import {
  auditAnchorConfigFromEnv, parseCollectorUrl,
} from '../src/audit/anchor/config.js';
import { CollectorClient, CollectorDeliveryError } from '../src/audit/anchor/collector-client.js';
import { runDoctor } from '../src/doctor/doctor.js';
import { signCollectorReceipt, ANCHOR_RECEIPT_FORMAT } from '../src/audit/protocol.js';
import { verifyExportBundle } from '../src/audit/verify.js';
import {
  makeBatch, makeCheckpointArtifact, makeEntries, b64,
} from './collector-helpers.js';

describe('server audit anchor config', () => {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const token = 'w'.repeat(48);

  function env(extra: Record<string, string | undefined> = {}): Record<string, string | undefined> {
    return {
      APERTURE_AUDIT_ANCHOR_SINKS: 'collector',
      APERTURE_AUDIT_COLLECTOR_URL: 'https://collector.example',
      APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN: token,
      APERTURE_AUDIT_COLLECTOR_PUBLIC_KEY: b64(collector.publicKey),
      APERTURE_AUDIT_COLLECTOR_BATCH_ROWS: '250',
      APERTURE_AUDIT_COLLECTOR_TIMEOUT_SECONDS: '5',
      ...extra,
    };
  }

  it('is disabled when no sinks are set and validates enabled env without leaking secrets', () => {
    const off = auditAnchorConfigFromEnv({});
    expect(off).toMatchObject({ enabled: false, sinks: [] });
    expect(off.checkpointIntervalMs).toBe(3_600_000);
    expect(off.syncIntervalMs).toBe(60_000);
    const cfg = auditAnchorConfigFromEnv(env());
    expect(cfg.enabled).toBe(true);
    expect(cfg.sinks).toHaveLength(1);
    const sink = cfg.sinks[0]!;
    expect(sink.kind).toBe('collector');
    expect(sink.url).toBe('https://collector.example');
    expect(sink.collectorKeyFingerprint).toBe(auditKeyFingerprint(collector.publicKey));
    expect(sink.batchRows).toBe(250);
    expect(sink.timeoutMs).toBe(5000);
    expect(() => auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN: 'short-secret' })))
      .toThrow(/WRITE_TOKEN/);
    try {
      auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_COLLECTOR_WRITE_TOKEN: 'short-secret' }));
    } catch (err) {
      expect(String(err)).not.toContain('short-secret');
    }
    expect(() => auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_ANCHOR_SINKS: 'unknown' })))
      .toThrow(/supports collector, s3, directory/);
    expect(() => auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_COLLECTOR_BATCH_ROWS: '0' })))
      .toThrow(/BATCH_ROWS/);
    expect(() => auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_ANCHOR_SINKS: 's3' })))
      .toThrow(/ANCHOR_S3_BUCKET/);
    expect(() => auditAnchorConfigFromEnv(env({ APERTURE_AUDIT_ANCHOR_SINKS: 'directory' })))
      .toThrow(/ANCHOR_DIR/);
    const multi = auditAnchorConfigFromEnv(env({
      APERTURE_AUDIT_ANCHOR_SINKS: 'collector,s3,directory',
      APERTURE_AUDIT_ANCHOR_S3_BUCKET: 'audit-bucket',
      APERTURE_AUDIT_ANCHOR_S3_PREFIX: 'anchors/prod',
      APERTURE_AUDIT_ANCHOR_S3_OBJECT_LOCK_MODE: 'compliance',
      APERTURE_AUDIT_ANCHOR_S3_RETENTION_DAYS: '2555',
      APERTURE_AUDIT_ANCHOR_DIR: '/var/lib/aperture-anchors',
    }));
    expect(multi.sinks.map((s) => s.kind)).toEqual(['collector', 's3', 'directory']);
    expect(multi.sinks[1]).toMatchObject({
      kind: 's3', bucket: 'audit-bucket', prefix: 'anchors/prod',
      objectLockMode: 'compliance', retentionDays: 2555,
    });
    expect(multi.sinks[2]).toMatchObject({ kind: 'directory', dir: '/var/lib/aperture-anchors' });
  });

  it('enforces https for non-loopback URLs and rejects URL credentials/queries', () => {
    expect(parseCollectorUrl('http://127.0.0.1:8789', false)).toBe('http://127.0.0.1:8789');
    expect(parseCollectorUrl('http://localhost:8789', false)).toBe('http://localhost:8789');
    expect(() => parseCollectorUrl('http://collector.example', false)).toThrow(/plaintext/);
    expect(parseCollectorUrl('http://collector:8789', true)).toBe('http://collector:8789');
    expect(() => parseCollectorUrl('https://user:pass@collector.example', true)).toThrow(/credentials/);
    expect(() => parseCollectorUrl('https://collector.example/?x=1', true)).toThrow(/query/);
    expect(() => parseCollectorUrl('ftp://collector.example', true)).toThrow(/https/);
    const allow = auditAnchorConfigFromEnv(env({
      APERTURE_AUDIT_COLLECTOR_URL: 'http://collector:8789',
      APERTURE_AUDIT_COLLECTOR_ALLOW_PLAINTEXT: '1',
    }));
    expect(allow.sinks[0]?.allowPlaintext).toBe(true);
  });

  it('doctor reports anchor configuration state without printing token/seed values', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aperture-doctor-anchor-'));
    const seed = b64(server.privateSeed);
    const report = await runDoctor({
      cwd: dir,
      env: {
        APERTURE_TOKENS: 't'.repeat(64),
        APERTURE_INGEST_PRIVATE_SEED: b64(generateCaptureKey().privateSeed),
        APERTURE_AUDIT_SIGNING_SEED: seed,
        ...env(),
      },
    });
    expect(report.checks.find((c) => c.name === 'audit-signing-key')?.status).toBe('pass');
    expect(report.checks.find((c) => c.name === 'audit-anchor')?.status).toBe('pass');
    const text = JSON.stringify(report);
    expect(text).not.toContain(token);
    expect(text).not.toContain(seed);

    const missingSeed = await runDoctor({
      cwd: dir,
      env: {
        APERTURE_TOKENS: 't'.repeat(64),
        APERTURE_INGEST_PRIVATE_SEED: b64(generateCaptureKey().privateSeed),
        ...env(),
      },
    });
    expect(missingSeed.checks.find((c) => c.name === 'audit-anchor')?.status).toBe('fail');

    const disabled = await runDoctor({
      cwd: dir,
      env: { APERTURE_TOKENS: 't'.repeat(64), APERTURE_INGEST_PRIVATE_SEED: b64(generateCaptureKey().privateSeed) },
    });
    expect(disabled.checks.find((c) => c.name === 'audit-anchor')?.status).toBe('warn');
  });
});

describe('collector client', () => {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const chainId = 'chain_client';
  const entries = makeEntries(2);
  const batch = makeBatch(server.privateSeed, chainId, entries);
  const fp = auditKeyFingerprint(collector.publicKey);

  function receiptFor(kind: 'entries' | 'checkpoint') {
    return signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`,
      collectorKeyFingerprint: fp,
      chainId,
      kind,
      firstSeq: kind === 'entries' ? 1 : null,
      lastSeq: kind === 'entries' ? 2 : null,
      rowCount: kind === 'entries' ? 2 : 2,
      headHash: entries[1]!.entryHash,
      checkpointId: kind === 'checkpoint' ? 'ckpt_test' : null,
      storage: { backend: 'dir', uri: '/collector/obj' },
      storedAt: '2026-12-30T12:00:00.000Z',
    });
  }

  function client(fetchImpl: (input: string | URL | Request, init?: RequestInit) => Promise<Response>, key = collector.publicKey) {
    return new CollectorClient({
      baseUrl: 'https://collector.example', writeToken: 'w'.repeat(48),
      collectorPublicKey: key, timeoutMs: 100, fetchImpl,
    });
  }

  it('posts signed batches with bearer auth and verifies collector receipts', async () => {
    let seenAuth = '';
    let seenUrl = '';
    const receipts = receiptFor('entries');
    const c = client(async (input, init) => {
      seenUrl = String(input);
      seenAuth = new Headers(init?.headers).get('authorization') ?? '';
      const body = JSON.parse(String(init?.body)) as { chainId: string };
      expect(body.chainId).toBe(chainId);
      return new Response(JSON.stringify({ receipt: receipts, duplicate: false }), {
        status: 201, headers: { 'content-type': 'application/json' },
      });
    });
    const result = await c.postEntries(batch);
    expect(result.receipt.receiptId).toBe(receipts.receiptId);
    expect(result.duplicate).toBe(false);
    expect(seenAuth).toBe(`Bearer ${'w'.repeat(48)}`);
    expect(seenUrl).toBe(`https://collector.example/v1/chains/${chainId}/entries`);
  });

  it('accepts duplicate retries and verifies checkpoint receipts', async () => {
    const cp = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: entries[1]!, rowCount: 2, previous: null,
    });
    const receipt = signCollectorReceipt(collector.privateSeed, {
      collectorId: `collector_${fp}`, collectorKeyFingerprint: fp, chainId, kind: 'checkpoint',
      firstSeq: null, lastSeq: null, rowCount: 2, headHash: cp.headHash,
      checkpointId: cp.checkpointId, storage: { backend: 'dir', uri: '/collector/cp' },
      storedAt: '2026-12-30T12:00:00.000Z',
    });
    const c = client(async () => new Response(JSON.stringify({ receipt, duplicate: true }), {
      status: 200, headers: { 'content-type': 'application/json' },
    }));
    const result = await c.postCheckpoint(cp);
    expect(result.duplicate).toBe(true);
    expect(result.receipt.checkpointId).toBe(cp.checkpointId);
  });

  it('rejects bad receipts, conflicts, redirects, oversize responses, and timeouts', async () => {
    const badKey = generateSignKey(65);
    const receipt = receiptFor('entries');
    const json = (body: unknown, status: number) => new Response(JSON.stringify(body), {
      status, headers: { 'content-type': 'application/json' },
    });
    await expect(client(async () => json({ receipt, duplicate: false }, 201), badKey.publicKey).postEntries(batch))
      .rejects.toThrow(/receipt signature/);
    const mismatch = { ...receipt };
    await expect(client(async () => json({ receipt: mismatch, duplicate: false }, 201))
      .postEntries({ ...batch, lastSeq: 3, entries: batch.entries })).rejects.toThrow(CollectorDeliveryError);
    await expect(client(async () => json({ error: 'entries gap: expected sequence 3' }, 409)).postEntries(batch))
      .rejects.toMatchObject({ status: 409 });
    await expect(client(async () => new Response('', { status: 302, headers: { location: 'https://evil.example' } })).postEntries(batch))
      .rejects.toThrow(/redirect refused/);
    await expect(client(async () => new Response('', { status: 200, headers: { 'content-length': '9999999' } })).postEntries(batch))
      .rejects.toThrow(/size limit/);
    await expect(client(async () => {
      const err = new Error('timeout');
      err.name = 'TimeoutError';
      throw err;
    }).postEntries(batch)).rejects.toThrow(/timed out/);
  });
});

describe('offline export anchor verification', () => {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const fp = auditKeyFingerprint(collector.publicKey);
  const chainId = 'chain_verify_anchor';
  const entries = makeEntries(3);
  const head = entries[2]!;
  const cp = makeCheckpointArtifact(server.privateSeed, {
    chainId, checkpointSeq: 1, headEntry: head, rowCount: 3, previous: null,
  });
  const collectorReceipt = signCollectorReceipt(collector.privateSeed, {
    collectorId: `collector_${fp}`,
    collectorKeyFingerprint: fp,
    chainId,
    kind: 'entries',
    firstSeq: 1,
    lastSeq: 3,
    rowCount: 3,
    headHash: head.entryHash,
    checkpointId: null,
    storage: { backend: 'dir', uri: '/collector/entries/1-3.ndjson' },
    storedAt: '2026-12-30T12:00:00.000Z',
  });
  const checkpointCollectorReceipt = signCollectorReceipt(collector.privateSeed, {
    collectorId: `collector_${fp}`,
    collectorKeyFingerprint: fp,
    chainId,
    kind: 'checkpoint',
    firstSeq: null,
    lastSeq: null,
    rowCount: 3,
    headHash: cp.headHash,
    checkpointId: cp.checkpointId,
    storage: { backend: 'dir', uri: '/collector/checkpoints/cp.json' },
    storedAt: '2026-12-30T12:00:00.000Z',
  });
  const anchorReceipt = {
    format: ANCHOR_RECEIPT_FORMAT,
    sinkId: 's3',
    chainId,
    checkpointId: cp.checkpointId,
    checkpointSeq: cp.checkpointSeq,
    headHash: cp.headHash,
    rowCount: cp.rowCount,
    storedAt: '2026-12-30T12:00:00.000Z',
    storage: { backend: 's3', uri: 's3://bucket/aperture-audit-anchors/chain/cp.json', versionId: 'v1' },
    artifactSha256: sha256Hex(canonical(cp)),
  };
  const bundle = {
    format: 'aperture-audit-chain-v1',
    chainId,
    entries,
    checkpoint: cp,
    checkpoints: [cp],
    anchors: [
      { sinkId: 'collector', kind: 'entries', receipt: collectorReceipt },
      { sinkId: 'collector', kind: 'checkpoint', receipt: checkpointCollectorReceipt },
      { sinkId: 's3', kind: 'checkpoint', receipt: anchorReceipt },
    ],
  };

  it('verifies collector and WORM-anchor receipts and flags unanchored exports', () => {
    const ok = verifyExportBundle(bundle, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
      expectedChainId: chainId,
    });
    expect(ok.ok, JSON.stringify(ok)).toBe(true);
    expect(ok.anchored).toBe(true);
    expect(ok.anchorsChecked).toBe(3);
    expect(ok.errors).toEqual([]);
    const unanchored = verifyExportBundle({ ...bundle, anchors: undefined }, { publicKey: server.publicKey });
    expect(unanchored.ok).toBe(true);
    expect(unanchored.anchored).toBe(false);
    expect(unanchored.warnings.join(' ')).toContain('unanchored');
  });

  it('detects truncation/rollback, forks, bad receipts, and bad artifact digests', () => {
    const rollback = verifyExportBundle({ ...bundle, entries: entries.slice(0, 2) }, {
      publicKey: server.publicKey,
      collectorPublicKey: collector.publicKey,
    });
    expect(rollback.ok).toBe(false);
    expect(rollback.errors.join(' ')).toContain('ROLLBACK_OR_TRUNCATION');

    const forkEntries = makeEntries(3, { tag: 'fork' });
    const forkCp = makeCheckpointArtifact(server.privateSeed, {
      chainId, checkpointSeq: 1, headEntry: forkEntries[2]!, rowCount: 3, previous: null,
    });
    const fork = verifyExportBundle({
      ...bundle,
      entries: forkEntries,
      checkpoint: forkCp,
      checkpoints: [forkCp],
    }, { publicKey: server.publicKey, collectorPublicKey: collector.publicKey });
    expect(fork.ok).toBe(false);
    expect(fork.errors.join(' ')).toContain('FORK');

    const badSig = verifyExportBundle(bundle, {
      publicKey: server.publicKey,
      collectorPublicKey: generateSignKey(65).publicKey,
    });
    expect(badSig.ok).toBe(false);
    expect(badSig.errors.join(' ')).toContain('collector receipt signature invalid');

    const badDigest = verifyExportBundle({
      ...bundle,
      anchors: [{ ...bundle.anchors[2], receipt: { ...anchorReceipt, artifactSha256: '0'.repeat(64) } }],
    }, { publicKey: server.publicKey, collectorPublicKey: collector.publicKey });
    expect(badDigest.ok).toBe(false);
    expect(badDigest.errors.join(' ')).toContain('anchor artifact digest mismatch');
  });
});
