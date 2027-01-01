/**
 * Standalone collector HTTP service. Verifies server-signed audit batches and
 * checkpoints, enforces contiguous append-only continuity, writes through the
 * append-only store, and returns ML-DSA-65-signed receipts. Read/write bearer
 * tokens are separate; no update/delete API exists and non-GET/POST methods
 * return 405.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import {
  GENESIS, canonical,
} from '../audit/core.js';
import {
  AUDIT_BATCH_FORMAT, AUDIT_CHECKPOINT_FORMAT, COLLECTOR_RECEIPT_FORMAT,
  normalizeCheckpointArtifact, parseAuditBatch, parseCheckpointArtifact,
  safeChainId, signCollectorReceipt, verifyAuditBatch, verifyAuditEntryLink,
  verifyCheckpointArtifact,
} from '../audit/protocol.js';
import type { CollectorReceipt } from '../audit/protocol.js';
import type { CollectorConfig } from './config.js';
import {
  StoreConflictError, StoreCorruptionError, StoreLimitError,
} from './store.js';
import type { CollectorStore } from './store.js';
import { resolveArtifactSigner, resolveChainSigner } from './signers.js';

const STORED_FORMATS = [AUDIT_BATCH_FORMAT, AUDIT_CHECKPOINT_FORMAT, COLLECTOR_RECEIPT_FORMAT];

function sameToken(expected: string, provided: string): boolean {
  const a = createHash('sha256').update(expected).digest();
  const b = createHash('sha256').update(provided).digest();
  return timingSafeEqual(a, b);
}

function bearer(header: string | undefined): string {
  return header?.startsWith('Bearer ') ? header.slice(7) : '';
}

function parsePositiveQuery(raw: string | undefined, fallback: number, max: number): number | null {
  if (raw === undefined || raw === '') return fallback;
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) return null;
  return n;
}

function parseAfterSeq(raw: string | undefined): number | null {
  if (raw === undefined || raw === '') return 0;
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

export function createCollectorApp(opts: {
  config: CollectorConfig;
  store: CollectorStore;
}): Hono {
  const { config, store } = opts;
  const app = new Hono();

  app.get('/healthz', (c) => c.json({ ok: true, service: 'aperture-collector' }));

  app.use('/v1/*', async (c, next) => {
    const method = c.req.method;
    if (method !== 'GET' && method !== 'POST') {
      c.header('Allow', 'GET, POST');
      return c.json({ error: 'method not allowed' }, 405);
    }
    const token = bearer(c.req.header('Authorization'));
    if (!token) return c.json({ error: 'unauthorized' }, 401);
    const sensorTokens = Object.keys(config.sensorWriteTokens).length > 0
      ? Object.values(config.sensorWriteTokens)
      : (config.sensorWriteToken ? [config.sensorWriteToken] : []);
    const matchesSensorWrite = sensorTokens.some((expected) => sameToken(expected, token));
    if (method === 'POST') {
      const validWrite = sameToken(config.writeToken, token) || matchesSensorWrite;
      if (!validWrite) {
        if (sameToken(config.readToken, token)) return c.json({ error: 'write token required' }, 403);
        return c.json({ error: 'unauthorized' }, 401);
      }
      return bodyLimit({ maxSize: config.maxBodyBytes })(c, next);
    }
    if (!sameToken(config.readToken, token)) {
      const isWrite = sameToken(config.writeToken, token) || matchesSensorWrite;
      return c.json({ error: isWrite ? 'read token required' : 'unauthorized' }, isWrite ? 403 : 401);
    }
    return next();
  });

  // Resolve the chain parameter and optional pinned namespace.
  const resolveChain = (chainId: string | undefined): { chainId?: string; status?: number; error?: string } => {
    if (!chainId || !safeChainId(chainId)) return { status: 422, error: 'invalid chain id' };
    if (config.chainId && chainId !== config.chainId) return { status: 404, error: 'unknown chain' };
    return { chainId };
  };
  const handleError = (c: { json: (body: unknown, status?: number) => Response }, err: unknown): Response => {
    if (err instanceof StoreConflictError) return c.json({ error: err.message }, err.status);
    if (err instanceof StoreLimitError) return c.json({ error: err.message }, err.status);
    if (err instanceof StoreCorruptionError) return c.json({ error: 'collector storage integrity error' }, err.status);
    return c.json({ error: 'collector request failed' }, 500);
  };

  const makeEntriesReceiptFactory = (
    chainId: string,
    batch: { firstSeq: number; lastSeq: number; lastEntryHash: string },
  ) => (storage: Parameters<Parameters<typeof store.appendEntries>[2]>[0], storedAt: string, totalRowCount: number): CollectorReceipt =>
    signCollectorReceipt(config.signingSeed, {
      collectorId: config.collectorId,
      collectorKeyFingerprint: config.collectorKeyFingerprint,
      chainId,
      kind: 'entries',
      firstSeq: batch.firstSeq,
      lastSeq: batch.lastSeq,
      rowCount: totalRowCount,
      headHash: batch.lastEntryHash,
      checkpointId: null,
      storage,
      storedAt,
    });

  const makeCheckpointReceiptFactory = (
    chainId: string,
    checkpoint: { checkpointId: string; headHash: string; rowCount: number },
  ) => (storage: Parameters<Parameters<typeof store.appendCheckpoint>[2]>[0], storedAt: string, totalRowCount: number): CollectorReceipt =>
    signCollectorReceipt(config.signingSeed, {
      collectorId: config.collectorId,
      collectorKeyFingerprint: config.collectorKeyFingerprint,
      chainId,
      kind: 'checkpoint',
      firstSeq: null,
      lastSeq: null,
      rowCount: totalRowCount,
      headHash: checkpoint.headHash,
      checkpointId: checkpoint.checkpointId,
      storage,
      storedAt,
    });

  app.get('/v1/info', (c) => c.json({
    service: 'aperture-collector',
    collectorId: config.collectorId,
    collectorKeyFingerprint: config.collectorKeyFingerprint,
    serverKeyFingerprint: config.serverKeyFingerprint,
    serverKeyFingerprints: config.serverPublicKeys.map((k) => k.fingerprint),
    sensorKeyFingerprints: config.sensorPublicKeys.map((k) => k.fingerprint),
    sensorWriteTokenConfigured: Boolean(config.sensorWriteToken) || Object.keys(config.sensorWriteTokens).length > 0,
    sensorWriteTokenCount: Object.keys(config.sensorWriteTokens).length > 0
      ? Object.keys(config.sensorWriteTokens).length : (config.sensorWriteToken ? 1 : 0),
    storage: { backend: store.backend },
    formats: STORED_FORMATS,
    ...(config.chainId ? { chainId: config.chainId } : {}),
  }));

  app.post('/v1/chains/:chainId/entries', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      const signer = resolveChainSigner(config, chainId);
      if (!signer) return c.json({ error: 'unknown sensor chain signer' }, 422);
      const token = bearer(c.req.header('Authorization'));
      if (signer.kind === 'sensor') {
        const perSensor = Object.keys(config.sensorWriteTokens).length > 0;
        const expected = perSensor
          ? config.sensorWriteTokens[signer.fingerprint]
          : config.sensorWriteToken;
        if (!expected || !sameToken(expected, token)) {
          return c.json({ error: 'sensor write token required' }, 403);
        }
      } else if (!sameToken(config.writeToken, token)) {
        return c.json({ error: 'write token required' }, 403);
      }
      let raw: unknown;
      try {
        raw = await c.req.json();
      } catch {
        return c.json({ error: 'malformed JSON body' }, 400);
      }
      const batch = parseAuditBatch(raw);
      if (!batch) return c.json({ error: 'malformed audit batch' }, 422);
      if (batch.chainId !== chainId) return c.json({ error: 'batch chainId mismatch' }, 422);
      if (batch.entries.length > config.maxBatchRows) {
        return c.json({ error: `batch exceeds maximum of ${config.maxBatchRows} entries` }, 413);
      }
      const batchSigner = resolveArtifactSigner(config, chainId, batch.serverKeyFingerprint);
      if (!batchSigner || !verifyAuditBatch(batchSigner.publicKey, batch)) {
        return c.json({ error: 'invalid batch signature or key fingerprint' }, 422);
      }
      let prev = batch.firstPrevHash;
      for (const entry of batch.entries) {
        if (!verifyAuditEntryLink(entry, prev)) {
          return c.json({ error: 'invalid audit entry hash chain' }, 422);
        }
        prev = entry.entryHash;
      }

      const existing = await store.getEntriesBatch(chainId, batch.firstSeq, batch.lastSeq, batch.lastEntryHash);
      if (existing) {
        if (canonical(existing.entries) !== canonical(batch.entries)) {
          return c.json({ error: 'entries batch conflicts with stored content' }, 409);
        }
        const result = await store.appendEntries(chainId, batch, makeEntriesReceiptFactory(chainId, batch));
        return c.json({
          receipt: result.receipt,
          duplicate: true,
          head: { rowCount: result.receipt.rowCount, lastSeq: result.receipt.lastSeq, headHash: result.receipt.headHash },
        }, 200);
      }
      const overlap = await store.findOverlappingBatch(chainId, batch.firstSeq, batch.lastSeq);
      if (overlap) {
        return c.json({ error: `entries range conflicts with stored batch ${overlap.firstSeq}-${overlap.lastSeq}` }, 409);
      }
      const head = await store.getEntriesHead(chainId);
      if (head) {
        if (batch.firstSeq <= head.lastSeq) {
          return c.json({ error: 'entries batch overlaps or rewinds stored head' }, 409);
        }
        if (batch.firstPrevHash !== head.headHash) {
          return c.json({ error: 'entries batch forks stored head' }, 409);
        }
      } else if (batch.firstPrevHash !== GENESIS) {
        return c.json({ error: 'first entries batch must anchor at genesis' }, 409);
      }

      const result = await store.appendEntries(chainId, batch, makeEntriesReceiptFactory(chainId, batch));
      return c.json({
        receipt: result.receipt,
        duplicate: result.duplicate,
        head: { rowCount: result.receipt.rowCount, lastSeq: result.receipt.lastSeq, headHash: result.receipt.headHash },
      }, result.duplicate ? 200 : 201);
    } catch (err) {
      return handleError(c, err);
    }
  });

  app.post('/v1/chains/:chainId/checkpoints', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      const signer = resolveChainSigner(config, chainId);
      if (!signer) return c.json({ error: 'unknown sensor chain signer' }, 422);
      const token = bearer(c.req.header('Authorization'));
      if (signer.kind === 'sensor') {
        const perSensor = Object.keys(config.sensorWriteTokens).length > 0;
        const expected = perSensor
          ? config.sensorWriteTokens[signer.fingerprint]
          : config.sensorWriteToken;
        if (!expected || !sameToken(expected, token)) {
          return c.json({ error: 'sensor write token required' }, 403);
        }
      } else if (!sameToken(config.writeToken, token)) {
        return c.json({ error: 'write token required' }, 403);
      }
      let raw: unknown;
      try {
        raw = await c.req.json();
      } catch {
        return c.json({ error: 'malformed JSON body' }, 400);
      }
      const artifact = parseCheckpointArtifact(raw);
      if (!artifact) return c.json({ error: 'malformed checkpoint artifact' }, 422);
      if (artifact.chainId !== chainId) return c.json({ error: 'checkpoint chainId mismatch' }, 422);
      const checkpointSigner = resolveArtifactSigner(config, chainId, artifact.keyFingerprint);
      if (!checkpointSigner || !verifyCheckpointArtifact(checkpointSigner.publicKey, artifact)) {
        return c.json({ error: 'invalid checkpoint signature or key fingerprint' }, 422);
      }
      const normalized = normalizeCheckpointArtifact(artifact);

      const existing = await store.getCheckpoint(chainId, normalized.checkpointId);
      if (existing) {
        if (canonical(normalizeCheckpointArtifact(existing.checkpoint)) !== canonical(normalized)) {
          return c.json({ error: 'checkpoint conflicts with stored content' }, 409);
        }
        const result = await store.appendCheckpoint(chainId, normalized, makeCheckpointReceiptFactory(chainId, normalized));
        return c.json({ receipt: result.receipt, duplicate: true }, 200);
      }

      const latest = await store.getLatestCheckpoint(chainId);
      if (latest) {
        const l = latest.checkpoint;
        if (normalized.checkpointSeq <= l.checkpointSeq) {
          return c.json({
            error: normalized.checkpointSeq === l.checkpointSeq
              ? 'checkpoint sequence conflict' : 'checkpoint rollback rejected',
          }, 409);
        }
        if (normalized.checkpointSeq !== l.checkpointSeq + 1) {
          return c.json({ error: `checkpoint sequence gap: expected ${l.checkpointSeq + 1}` }, 409);
        }
        if (normalized.chainId !== l.chainId) return c.json({ error: 'checkpoint chainId mismatch' }, 409);
        if (normalized.previousCheckpointId !== l.checkpointId ||
            normalized.previousHeadHash !== l.headHash ||
            normalized.previousRowCount !== l.rowCount) {
          return c.json({ error: 'checkpoint previous link mismatch' }, 409);
        }
        if (normalized.rowCount < l.rowCount || normalized.headSeq < l.headSeq) {
          return c.json({ error: 'checkpoint rollback rejected' }, 409);
        }
        if (normalized.rowCount === l.rowCount && normalized.headHash !== l.headHash) {
          return c.json({ error: 'checkpoint head changed without new rows' }, 409);
        }
        if (l.keyFingerprint && normalized.keyFingerprint !== l.keyFingerprint) {
          const history = await store.listAllCheckpoints(chainId, 20_000);
          if (history.some((c) => c.keyFingerprint === normalized.keyFingerprint)) {
            return c.json({ error: 'checkpoint key rollback or downgrade rejected' }, 409);
          }
        }
      } else {
        if (normalized.checkpointSeq !== 1) {
          return c.json({ error: 'checkpoint history must start at sequence 1' }, 409);
        }
        const prev = [normalized.previousCheckpointId, normalized.previousHeadHash, normalized.previousRowCount];
        if (!prev.every((v) => v === null) && !prev.every((v) => v !== null)) {
          return c.json({ error: 'checkpoint previous link is incomplete' }, 422);
        }
      }

      const match = await store.checkpointMatchesEntries(
        chainId, normalized.headSeq, normalized.rowCount, normalized.headHash,
      );
      if (!match.ok) {
        return c.json({ error: match.reason ?? 'checkpoint does not match collected entries' }, 409);
      }

      const result = await store.appendCheckpoint(chainId, normalized, makeCheckpointReceiptFactory(chainId, normalized));
      return c.json({ receipt: result.receipt, duplicate: result.duplicate }, result.duplicate ? 200 : 201);
    } catch (err) {
      return handleError(c, err);
    }
  });

  app.get('/v1/chains/:chainId/head', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      if (!(await store.chainExists(chainId))) return c.json({ error: 'chain not found' }, 404);
      const head = await store.getEntriesHead(chainId);
      if (!head) return c.json({ error: 'chain not found' }, 404);
      const latest = await store.getLatestCheckpoint(chainId);
      return c.json({
        collectorId: config.collectorId,
        chainId,
        entries: {
          rowCount: head.rowCount,
          firstSeq: head.firstSeq,
          lastSeq: head.lastSeq,
          headHash: head.headHash,
          receipt: head.receipt,
        },
        checkpoint: latest ? { checkpoint: latest.checkpoint, receipt: latest.receipt } : null,
      });
    } catch (err) {
      return handleError(c, err);
    }
  });

  app.get('/v1/chains/:chainId/entries', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      if (!(await store.chainExists(chainId))) return c.json({ error: 'chain not found' }, 404);
      const afterSeq = parseAfterSeq(c.req.query('afterSeq'));
      const limit = parsePositiveQuery(c.req.query('limit'), Math.min(100, config.readLimit), config.readLimit);
      if (afterSeq === null || limit === null) return c.json({ error: 'invalid pagination parameters' }, 422);
      const page = await store.listEntries(chainId, afterSeq, limit);
      const last = page.entries[page.entries.length - 1];
      return c.json({
        chainId,
        entries: page.entries,
        hasMore: page.hasMore,
        nextAfterSeq: last?.seq ?? afterSeq,
      });
    } catch (err) {
      return handleError(c, err);
    }
  });

  app.get('/v1/chains/:chainId/checkpoints', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      if (!(await store.chainExists(chainId))) return c.json({ error: 'chain not found' }, 404);
      const afterSeq = parseAfterSeq(c.req.query('afterSeq'));
      const limit = parsePositiveQuery(c.req.query('limit'), Math.min(100, config.readLimit), config.readLimit);
      if (afterSeq === null || limit === null) return c.json({ error: 'invalid pagination parameters' }, 422);
      const page = await store.listCheckpoints(chainId, afterSeq, limit);
      const last = page.checkpoints[page.checkpoints.length - 1];
      return c.json({
        chainId,
        checkpoints: page.checkpoints,
        hasMore: page.hasMore,
        nextAfterSeq: last?.checkpointSeq ?? afterSeq,
      });
    } catch (err) {
      return handleError(c, err);
    }
  });

  app.get('/v1/chains/:chainId/export', async (c) => {
    try {
      const chain = resolveChain(c.req.param('chainId'));
      if (!chain.chainId) return c.json({ error: chain.error }, chain.status as 404 | 422);
      const chainId = chain.chainId;
      if (!(await store.chainExists(chainId))) return c.json({ error: 'chain not found' }, 404);
      const entries = await store.listAllEntries(chainId, config.exportMaxRows);
      const checkpoints = await store.listAllCheckpoints(chainId, config.exportMaxRows);
      const receipts = await store.listAllReceipts(chainId, config.exportMaxRows * 2 + 10);
      const latest = checkpoints[checkpoints.length - 1] ?? null;
      const signer = resolveChainSigner(config, chainId);
      return c.json({
        format: 'aperture-audit-chain-v1',
        genesis: GENESIS,
        chainId,
        collector: {
          id: config.collectorId,
          keyFingerprint: config.collectorKeyFingerprint,
          serverKeyFingerprint: config.serverKeyFingerprint,
          serverKeyFingerprints: config.serverPublicKeys.map((k) => k.fingerprint),
          signerKind: signer?.kind ?? null,
          signerKeyFingerprint: latest?.keyFingerprint ?? signer?.fingerprint ?? null,
          storage: store.backend,
        },
        entries,
        checkpoint: latest,
        checkpoints,
        receipts,
        exportedAt: new Date().toISOString(),
      });
    } catch (err) {
      return handleError(c, err);
    }
  });

  return app;
}
