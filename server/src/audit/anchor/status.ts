/**
 * Content-free audit-anchor status query for APIs/CLI: cursor/backoff state
 * plus bounded recent delivery receipts. Never returns tokens or secrets.
 */
import { asc, desc } from 'drizzle-orm';
import type { Db } from '../../db/client.js';
import { auditAnchorCursors, auditAnchorDeliveries } from '../../db/schema19.js';

export interface AnchorDeliveryView {
  id: string;
  sinkId: string;
  chainId: string;
  kind: string;
  checkpointId: string | null;
  firstSeq: number | null;
  lastSeq: number | null;
  headHash: string;
  rowCount: number;
  externalRef: string | null;
  receipt: Record<string, unknown>;
  createdAt: string;
}

export interface AnchorSinkStatus {
  sinkId: string;
  configured: boolean;
  chainId: string | null;
  lastCollectedSeq: number;
  lastCollectedHeadHash: string | null;
  lastAnchorCheckpointId: string | null;
  consecutiveFailures: number;
  lastError: string | null;
  nextAttemptAt: string | null;
  updatedAt: string | null;
  latestDeliveries: {
    entries?: AnchorDeliveryView;
    checkpoint?: AnchorDeliveryView;
  };
}

export interface AnchorStatusResult {
  sinks: AnchorSinkStatus[];
  recentDeliveries: AnchorDeliveryView[];
}

function toView(row: typeof auditAnchorDeliveries.$inferSelect): AnchorDeliveryView {
  return {
    id: row.id,
    sinkId: row.sinkId,
    chainId: row.chainId,
    kind: row.kind,
    checkpointId: row.checkpointId ?? null,
    firstSeq: row.firstSeq ?? null,
    lastSeq: row.lastSeq ?? null,
    headHash: row.headHash,
    rowCount: row.rowCount,
    externalRef: row.externalRef ?? null,
    receipt: row.receipt,
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : new Date(row.createdAt).toISOString(),
  };
}

export async function auditAnchorStatus(
  db: Db,
  configuredSinkIds: string[] = [],
  limit = 50,
): Promise<AnchorStatusResult> {
  const bounded = Math.min(Math.max(limit, 1), 200);
  const cursors = await db.select().from(auditAnchorCursors).orderBy(asc(auditAnchorCursors.sinkId));
  const deliveries = await db.select().from(auditAnchorDeliveries)
    .orderBy(desc(auditAnchorDeliveries.createdAt), desc(auditAnchorDeliveries.id))
    .limit(bounded);
  const views = deliveries.map(toView);
  const sinkIds = [...new Set([...configuredSinkIds, ...cursors.map((c) => c.sinkId)])].sort();
  const sinkStatuses: AnchorSinkStatus[] = [];
  for (const sinkId of sinkIds) {
    const cursor = cursors.find((c) => c.sinkId === sinkId);
    const entries = views.find((d) => d.sinkId === sinkId && d.kind === 'entries');
    const checkpoint = views.find((d) => d.sinkId === sinkId && d.kind === 'checkpoint');
    sinkStatuses.push({
      sinkId,
      configured: configuredSinkIds.includes(sinkId),
      chainId: cursor?.chainId ?? null,
      lastCollectedSeq: cursor?.lastCollectedSeq ?? 0,
      lastCollectedHeadHash: cursor?.lastCollectedHeadHash ?? null,
      lastAnchorCheckpointId: cursor?.lastAnchorCheckpointId ?? null,
      consecutiveFailures: cursor?.consecutiveFailures ?? 0,
      lastError: cursor?.lastError ?? null,
      nextAttemptAt: cursor?.nextAttemptAt
        ? (cursor.nextAttemptAt instanceof Date ? cursor.nextAttemptAt.toISOString() : new Date(cursor.nextAttemptAt).toISOString())
        : null,
      updatedAt: cursor?.updatedAt
        ? (cursor.updatedAt instanceof Date ? cursor.updatedAt.toISOString() : new Date(cursor.updatedAt).toISOString())
        : null,
      latestDeliveries: {
        ...(entries ? { entries } : {}),
        ...(checkpoint ? { checkpoint } : {}),
      },
    });
  }
  return { sinks: sinkStatuses, recentDeliveries: views };
}
