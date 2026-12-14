/**
 * Approval holds — human-in-the-loop queue (plan U9).
 *
 * High-severity findings and would_block policy decisions become holds
 * routed to an owner. The decision is recorded IN THE SYSTEM OF RECORD
 * (holds row + audit log), attached to the source evidence — a chat
 * thread is not evidence. Holds expire; expiry is a decision too.
 */
import { createHash, randomUUID } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { findings } from '../db/schema2.js';
import { policyDecisions } from '../db/schema3.js';
import { holds } from '../db/schema5.js';
import { deliverAlert } from '../alerts/alerts.js';
import type { AlertSink } from '../alerts/alerts.js';
import { appendAudit } from '../audit/chain.js';

function holdId(kind: string, sourceId: string): string {
  return 'hold_' + createHash('sha256').update(`${kind}|${sourceId}`).digest('hex').slice(0, 32);
}

/** Resolve an agent's owner for STEP_UP routing (best-effort). */
async function ownerForAgent(db: Db, agentId: string): Promise<string | null> {
  const { agents } = await import('../db/schema2.js');
  const [row] = await db.select({ owner: agents.ownerEmail }).from(agents).where(eq(agents.agentId, agentId)).limit(1);
  return row?.owner && !row.owner.endsWith('@local') ? row.owner : null;
}

export interface HoldStats {
  created: number;
  deduped: number;
}

/** Create holds for new critical findings + would_block decisions. Idempotent. */
export async function createHolds(db: Db, sink?: AlertSink, ttlHours = 72): Promise<HoldStats> {
  const stats: HoldStats = { created: 0, deduped: 0 };
  const expires = new Date(Date.now() + ttlHours * 3_600_000);

  const critical = await db
    .select()
    .from(findings)
    .where(and(eq(findings.severity, 'critical'), eq(findings.status, 'open')))
    .limit(200);
  for (const f of critical) {
    const id = holdId('finding', f.id);
    const inserted = await db.insert(holds).values({
      id,
      sourceKind: 'finding',
      sourceId: f.id,
      machineId: f.machineId,
      agentId: f.agentId,
      ownerEmail: f.ownerEmail,
      title: f.title,
      context: { rule: f.rule, severity: f.severity, evidence: f.evidence },
      expiresAt: expires,
    }).onConflictDoNothing().returning({ id: holds.id });
    if (inserted.length > 0) {
      stats.created++;
      if (sink) {
        await deliverAlert(db, sink, {
          key: `hold:${id}`,
          text: `:hourglass: *Aperture approval hold* — ${f.title}\nowner: ${f.ownerEmail ?? 'unassigned'} · decide: POST /api/v1/holds/${id}/decide`,
        });
      }
    } else stats.deduped++;
  }

  const blocks = await db
    .select()
    .from(policyDecisions)
    .where(eq(policyDecisions.decision, 'would_block'))
    .limit(200);
  for (const d of blocks) {
    const id = holdId('policy_decision', d.id);
    const inserted = await db.insert(holds).values({
      id,
      sourceKind: 'policy_decision',
      sourceId: d.id,
      machineId: d.machineId,
      agentId: d.agentId,
      title: `Policy would block ${d.toolName} (${d.toolClass})`,
      context: { rule: d.rule, toolName: d.toolName, toolClass: d.toolClass, eventId: d.eventId },
      expiresAt: expires,
    }).onConflictDoNothing().returning({ id: holds.id });
    if (inserted.length > 0) stats.created++;
    else stats.deduped++;
  }

  // STEP_UP (plan E5): live enforce-mode holds reported by decision
  // endpoints. Alert on creation; approval grants the time-boxed
  // agent+class override via decideHold (same linkage as would_block).
  const stepUps = await db
    .select()
    .from(policyDecisions)
    .where(eq(policyDecisions.decision, 'hold'))
    .limit(200);
  for (const d of stepUps) {
    const id = holdId('policy_decision', d.id);
    const inserted = await db.insert(holds).values({
      id,
      sourceKind: 'policy_decision',
      sourceId: d.id,
      machineId: d.machineId,
      agentId: d.agentId,
      title: `STEP_UP: ${d.toolName} (${d.toolClass}) held on ${d.machineId}`,
      context: { rule: d.rule, toolName: d.toolName, toolClass: d.toolClass, eventId: d.eventId, stepUp: true },
      ownerEmail: await ownerForAgent(db, d.agentId),
      expiresAt: expires,
    }).onConflictDoNothing().returning({ id: holds.id });
    if (inserted.length > 0) {
      stats.created++;
      if (sink) {
        await deliverAlert(db, sink, {
          key: `hold:${id}`,
          text: `:raised_hand: *Aperture STEP_UP* — ${d.agentId} held on ${d.toolName} (${d.toolClass})\napprove/deny: dashboard → holds, or POST /api/v1/holds/${id}/decide`,
        });
      }
    } else stats.deduped++;
  }
  return stats;
}

/** Expire pending holds past their TTL (expiry is recorded, not silent). */
export async function expireHolds(db: Db): Promise<number> {
  const rows = await db
    .update(holds)
    .set({ status: 'expired', decidedBy: 'system', decidedAt: sql`now()` })
    .where(and(eq(holds.status, 'pending'), sql`${holds.expiresAt} < now()`))
    .returning({ id: holds.id });
  for (const r of rows) {
    await appendAudit(db, {
      id: randomUUID(), actor: 'system', action: 'hold.expire', target: r.id,
    });
  }
  return rows.length;
}

/** Human decision on a hold — approved/denied, audit-logged. */
export async function decideHold(
  db: Db,
  id: string,
  decision: 'approve' | 'deny',
  actor: string,
): Promise<{ ok: boolean; status?: string; error?: string }> {
  const [row] = await db.select().from(holds).where(eq(holds.id, id)).limit(1);
  if (!row) return { ok: false, error: 'not found' };
  if (row.status !== 'pending') return { ok: false, error: `hold already ${row.status}` };
  const next = decision === 'approve' ? 'approved' : 'denied';
  await db.update(holds)
    .set({ status: next, decidedBy: actor, decidedAt: sql`now()` })
    .where(and(eq(holds.id, id), eq(holds.status, 'pending')));
  await appendAudit(db, {
    id: randomUUID(), actor, action: `hold.${decision}`, target: id,
    detail: { sourceKind: row.sourceKind, sourceId: row.sourceId },
  });
  // Approval → enforcement linkage: an approved policy_decision hold
  // grants a TIME-BOXED, agent+class-scoped override (never blanket).
  if (decision === 'approve' && row.sourceKind === 'policy_decision' && row.agentId) {
    const ctx = row.context as { toolClass?: string };
    if (ctx.toolClass) {
      const { policyGrants } = await import('../db/schema6.js');
      await db.insert(policyGrants).values({
        id: `grant_${id}`,
        holdId: id,
        agentId: row.agentId,
        toolClass: ctx.toolClass,
        grantedBy: actor,
        expiresAt: new Date(Date.now() + 4 * 3_600_000), // 4h default
      }).onConflictDoUpdate({
        target: policyGrants.id,
        set: { active: true, grantedBy: actor, expiresAt: new Date(Date.now() + 4 * 3_600_000) },
      });
      await appendAudit(db, {
        id: randomUUID(), actor, action: 'grant.create', target: `grant_${id}`,
        detail: { agentId: row.agentId, toolClass: ctx.toolClass, ttlHours: 4 },
      });
    }
  }
  return { ok: true, status: next };
}
