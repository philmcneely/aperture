/**
 * Access reviews — periodic scope attestation (plan U20).
 *
 * Each review snapshots an agent's CURRENT reach (MCP servers, egress
 * hosts, observed tool classes) so the owner attests against a frozen
 * picture, not a moving target. Attestation and revocation are human
 * decisions, audit-logged; the export registry serves the evidence.
 */
import { createHash, randomUUID } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { agents, identityEdges } from '../db/schema2.js';
import { actionEvents } from '../db/schema.js';
import { accessReviews } from '../db/schema5.js';
import { appendAudit } from '../audit/chain.js';

/** Open reviews for every agent for the given period. Idempotent per (agent, period). */
export async function openReviewCycle(db: Db, periodStart: Date, periodEnd: Date): Promise<number> {
  let created = 0;
  const rows = await db.select().from(agents).limit(1000);
  for (const a of rows) {
    const edges = await db.select().from(identityEdges).where(eq(identityEdges.fromId, a.id)).limit(500);
    const classes = await db
      .selectDistinct({ toolClass: actionEvents.toolClass })
      .from(actionEvents)
      .where(eq(actionEvents.agentId, a.agentId))
      .limit(10);
    const snapshot = {
      mcpServers: edges.filter((e) => e.kind === 'uses_mcp').map((e) => e.toId),
      hosts: edges.filter((e) => e.kind === 'touches_host').map((e) => e.toId.replace(/^host:/, '')),
      toolClasses: classes.map((c) => c.toolClass),
      sessionCount: a.sessionCount,
      actionCount: a.actionCount,
    };
    const id = 'review_' + createHash('sha256')
      .update(`${a.id}|${periodStart.toISOString()}`).digest('hex').slice(0, 32);
    const inserted = await db.insert(accessReviews).values({
      id,
      agentRowId: a.id,
      agentId: a.agentId,
      ownerEmail: a.ownerEmail,
      periodStart,
      periodEnd,
      scopeSnapshot: snapshot,
    }).onConflictDoNothing().returning({ id: accessReviews.id });
    if (inserted.length > 0) created++;
  }
  return created;
}

/** Owner attests (scope still matches the job) or revokes. Audit-logged. */
export async function attestReview(
  db: Db,
  id: string,
  decision: 'attest' | 'revoke',
  actor: string,
): Promise<{ ok: boolean; status?: string; error?: string }> {
  const [row] = await db.select().from(accessReviews).where(eq(accessReviews.id, id)).limit(1);
  if (!row) return { ok: false, error: 'not found' };
  if (row.status !== 'pending') return { ok: false, error: `review already ${row.status}` };
  const next = decision === 'attest' ? 'attested' : 'revoked';
  await db.update(accessReviews)
    .set({ status: next, attestedBy: actor, attestedAt: sql`now()` })
    .where(and(eq(accessReviews.id, id), eq(accessReviews.status, 'pending')));
  await appendAudit(db, {
    id: randomUUID(), actor, action: `review.${decision}`, target: id,
    detail: { agentId: row.agentId, owner: row.ownerEmail },
  });
  return { ok: true, status: next };
}
