/**
 * Ingest API — receives ML-KEM sealed batches from sensors.
 *
 * POST /api/v1/ingest/batch
 *   Authorization: Bearer <sensor token>
 *   Content-Type: application/octet-stream
 *   X-Aperture-Batch-Id: <id>
 *   body: seal-v1 blob (APR1 | ML-KEM-1024 | AES-256-GCM)
 *
 * Fail-closed: no ingest private key configured ⇒ 503 (never accept
 * plaintext). Dedup-by-design: batch ids are remembered; replays ack
 * without re-processing.
 */
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { open } from '../crypto/seal.js';
import { IngestBatchSchema } from '../schema/events.js';
import type { IngestBatch } from '../schema/events.js';

export interface IngestOptions {
  /** 64-byte ML-KEM-1024 decapsulation seed (vault-provided at boot). */
  ingestPrivateSeed: Uint8Array | undefined;
  /** Bearer tokens accepted from sensors. */
  tokens: Set<string>;
  /** Sink for validated batches (Phase 1: in-memory; DB lands next). */
  onBatch?: (batch: IngestBatch) => void | Promise<void>;
  /** Per-batch action cap (default 50_000, max 1_000_000). */
  maxActions?: number;
  /** Per-batch turn cap (default 50_000, max 1_000_000). */
  maxTurns?: number;
}

export function ingestRoutes(opts: IngestOptions): Hono {
  const app = new Hono();
  const seenBatches = new Map<string, number>(); // batchId → session count

  // Hard wire limit: a sealed batch of 500 sessions fits well under 32MB;
  // anything larger is rejected before buffering (memory-exhaustion guard).
  app.post('/api/v1/ingest/batch', bodyLimit({ maxSize: 32 * 1024 * 1024 }), async (c) => {
    if (!opts.ingestPrivateSeed) {
      return c.json({ error: 'ingest key not configured — fail closed' }, 503);
    }
    const auth = c.req.header('Authorization') ?? '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!opts.tokens.has(token)) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    const batchId = c.req.header('X-Aperture-Batch-Id') ?? '';
    if (batchId === '') {
      return c.json({ error: 'X-Aperture-Batch-Id required' }, 400);
    }
    // Dedup: a replayed batch acks without re-processing.
    const prior = seenBatches.get(batchId);
    if (prior !== undefined) {
      return c.json({ acked: true, batchId, deduped: true, sessions: prior });
    }

    const sealed = new Uint8Array(await c.req.arrayBuffer());
    let plain: Uint8Array;
    try {
      plain = open(opts.ingestPrivateSeed, sealed);
    } catch {
      return c.json({ error: 'seal open failed' }, 400);
    }
    let raw: unknown;
    try {
      raw = JSON.parse(new TextDecoder().decode(plain));
    } catch {
      return c.json({ error: 'payload not JSON' }, 400);
    }
    const parsed = IngestBatchSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: 'schema validation failed', issues: parsed.error.issues.slice(0, 10) },
        422,
      );
    }
    if (parsed.data.batchId !== batchId) {
      return c.json({ error: 'batch id header/payload mismatch' }, 400);
    }
    const maxActions = Math.min(Math.max(Math.trunc(opts.maxActions ?? 50_000), 1), 1_000_000);
    const maxTurns = Math.min(Math.max(Math.trunc(opts.maxTurns ?? 50_000), 1), 1_000_000);
    let actionCount = 0;
    let turnCount = 0;
    for (const session of parsed.data.sessions) {
      actionCount += session.actions.length;
      turnCount += session.turns.length;
    }
    if (actionCount > maxActions) {
      return c.json({ error: `batch exceeds action limit (${maxActions})`, actions: actionCount, maxActions }, 413);
    }
    if (turnCount > maxTurns) {
      return c.json({ error: `batch exceeds turn limit (${maxTurns})`, turns: turnCount, maxTurns }, 413);
    }
    await opts.onBatch?.(parsed.data);
    seenBatches.set(batchId, parsed.data.sessions.length);
    // Bound the dedup memory (oldest entries evicted).
    if (seenBatches.size > 10_000) {
      const first = seenBatches.keys().next().value;
      if (first !== undefined) seenBatches.delete(first);
    }
    return c.json({ acked: true, batchId, sessions: parsed.data.sessions.length });
  });

  return app;
}
