/** Shared pure fixtures for standalone collector tests (no database). */
import {
  AUDIT_BATCH_FORMAT, AUDIT_CHECKPOINT_FORMAT, signAuditBatch,
} from '../src/audit/protocol.js';
import type { AuditBatchEnvelope, AuditExportEntry, CheckpointArtifact } from '../src/audit/protocol.js';
import {
  GENESIS, auditKeyFingerprint, checkpointIdFor, checkpointV2Message, entryHash,
} from '../src/audit/core.js';
import { generateSignKey, sign, signPublicKey } from '../src/crypto/sign.js';
import type { CollectorConfig } from '../src/collector/config.js';

export const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64');

export function makeEntries(count: number, opts: { startSeq?: number; tag?: string } = {}): AuditExportEntry[] {
  const tag = opts.tag ?? 'test';
  const startSeq = opts.startSeq ?? 1;
  let prev = GENESIS;
  const out: AuditExportEntry[] = [];
  for (let i = 0; i < count; i++) {
    const seq = startSeq + i;
    const entry = {
      seq,
      id: `${tag}_${seq}`,
      ts: new Date(Date.UTC(2026, 11, 30, 0, 0, seq)).toISOString(),
      actor: 'tester@example.com',
      action: `test.action.${seq}`,
      target: tag,
      detail: { seq },
      prevHash: prev,
      entryHash: '',
    };
    entry.entryHash = entryHash(prev, {
      id: entry.id, ts: entry.ts, actor: entry.actor, action: entry.action,
      target: entry.target, detail: entry.detail,
    });
    prev = entry.entryHash;
    out.push(entry);
  }
  return out;
}

export function makeBatch(
  serverSeed: Uint8Array,
  chainId: string,
  entries: AuditExportEntry[],
): AuditBatchEnvelope {
  const first = entries[0]!;
  const last = entries[entries.length - 1]!;
  return signAuditBatch(serverSeed, {
    chainId,
    firstSeq: first.seq,
    lastSeq: last.seq,
    firstPrevHash: first.prevHash,
    lastEntryHash: last.entryHash,
    rowCount: entries.length,
    entries,
    serverKeyFingerprint: auditKeyFingerprint(signPublicKey(65, serverSeed)),
  });
}

export interface MakeCheckpointInput {
  chainId: string;
  checkpointSeq: number;
  headEntry: AuditExportEntry;
  rowCount: number;
  previous: { checkpointId: string; headHash: string; rowCount: number } | null;
  createdAt?: string;
}

export function makeCheckpointArtifact(
  serverSeed: Uint8Array,
  input: MakeCheckpointInput,
): CheckpointArtifact {
  const publicKey = signPublicKey(65, serverSeed);
  const checkpointId = checkpointIdFor(
    input.chainId, input.checkpointSeq, input.headEntry.entryHash, input.rowCount,
  );
  const fields = {
    version: 2 as const,
    chainId: input.chainId,
    checkpointSeq: input.checkpointSeq,
    checkpointId,
    headHash: input.headEntry.entryHash,
    headSeq: input.headEntry.seq,
    rowCount: input.rowCount,
    previousCheckpointId: input.previous?.checkpointId ?? null,
    previousHeadHash: input.previous?.headHash ?? null,
    previousRowCount: input.previous?.rowCount ?? null,
    createdAt: input.createdAt ?? '2026-12-30T12:00:00.000Z',
    keyFingerprint: auditKeyFingerprint(publicKey),
    algorithm: 'ML-DSA-65' as const,
  };
  const signature = Buffer.from(
    sign(65, serverSeed, new TextEncoder().encode(checkpointV2Message(fields))),
  ).toString('base64');
  return { format: AUDIT_CHECKPOINT_FORMAT, ...fields, signature };
}

export const READ_TOKEN = 'r'.repeat(48);
export const WRITE_TOKEN = 'w'.repeat(48);

export function makeCollectorConfig(
  dir: string,
  overrides: Partial<CollectorConfig> = {},
): { config: CollectorConfig; serverSeed: Uint8Array; serverPublicKey: Uint8Array; collectorSeed: Uint8Array; collectorPublicKey: Uint8Array } {
  const server = generateSignKey(65);
  const collector = generateSignKey(65);
  const serverPublicKey = overrides.serverPublicKey ?? server.publicKey;
  const serverKeyFingerprint = overrides.serverKeyFingerprint ?? auditKeyFingerprint(serverPublicKey);
  const collectorKeyFingerprint = auditKeyFingerprint(collector.publicKey);
  const config: CollectorConfig = {
    listenHost: '127.0.0.1',
    listenPort: 8789,
    store: { kind: 'dir', dir },
    serverPublicKey,
    serverKeyFingerprint,
    serverPublicKeys: overrides.serverPublicKeys ?? [{ fingerprint: serverKeyFingerprint, publicKey: serverPublicKey }],
    sensorPublicKeys: [],
    writeToken: WRITE_TOKEN,
    sensorWriteTokens: {},
    readToken: READ_TOKEN,
    signingSeed: collector.privateSeed,
    collectorPublicKey: collector.publicKey,
    collectorKeyFingerprint,
    collectorId: `collector_${collectorKeyFingerprint}`,
    maxBatchRows: 1000,
    maxBodyBytes: 8 * 1024 * 1024,
    readLimit: 1000,
    exportMaxRows: 50_000,
    tlsTerminated: false,
    allowPlaintext: false,
    ...overrides,
  };
  return {
    config,
    serverSeed: server.privateSeed,
    serverPublicKey: server.publicKey,
    collectorSeed: collector.privateSeed,
    collectorPublicKey: collector.publicKey,
  };
}

export function envForCollector(
  dir: string,
  serverPublicKey: Uint8Array,
  collectorSeed: Uint8Array,
  extra: Record<string, string | undefined> = {},
): Record<string, string | undefined> {
  return {
    APERTURE_COLLECTOR_LISTEN: '127.0.0.1:8789',
    APERTURE_COLLECTOR_STORE: 'dir',
    APERTURE_COLLECTOR_DIR: dir,
    APERTURE_COLLECTOR_SERVER_PUBLIC_KEY: b64(serverPublicKey),
    APERTURE_COLLECTOR_SIGNING_SEED: b64(collectorSeed),
    APERTURE_COLLECTOR_WRITE_TOKEN: WRITE_TOKEN,
    APERTURE_COLLECTOR_READ_TOKEN: READ_TOKEN,
    ...extra,
  };
}

export { AUDIT_BATCH_FORMAT };
