import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, and } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { findings, agents, auditLog } from '../src/db/schema2.js';
import { policyDecisions } from '../src/db/schema3.js';
import { holds, decoys, accessReviews } from '../src/db/schema5.js';
import { createHolds, decideHold, expireHolds } from '../src/governance/holds.js';
import { mintDecoy, checkDecoyTouch, decoyFingerprint } from '../src/governance/decoys.js';
import { openReviewCycle, attestReview } from '../src/governance/reviews.js';
import { memorySink } from '../src/alerts/alerts.js';

const url = process.env['APERTURE_TEST_DB_URL'];
const machine = `m_gov_${process.pid}`;

describe.skipIf(!url)('governance: holds, decoys, reviews', () => {
  let db: Db;
  let close: () => Promise<void>;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    // Fixture-scoped cleanup (shared disposable DB).
    await db.delete(holds).where(eq(holds.machineId, machine));
    await db.delete(decoys).where(eq(decoys.machineId, machine));
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(policyDecisions).where(eq(policyDecisions.machineId, machine));
    await db.delete(agents).where(eq(agents.machineId, machine));
    await db.delete(accessReviews).where(eq(accessReviews.ownerEmail, `gov-${process.pid}@example.com`));

    await db.insert(findings).values({
      id: `f_gov_${process.pid}`, rule: 'decoy_touch', severity: 'critical',
      anchor: `gov-${process.pid}`, machineId: machine, ownerEmail: `gov-${process.pid}@example.com`,
      title: 'critical fixture', evidence: {},
    });
    await db.insert(policyDecisions).values({
      id: `evt_gov_${process.pid}`, eventId: `evt_gov_${process.pid}`,
      sessionId: 'sess_' + 'e'.repeat(32), agentId: 'opencode:build', machineId: machine,
      toolName: 'Bash', toolClass: 'dangerous', mode: 'observe', decision: 'would_block',
      rule: 'class:dangerous', ts: new Date(),
    });
  }, 30_000);

  afterAll(async () => { await close?.(); });

  it('holds: created from critical findings + would_block, idempotent, decided once', async () => {
    const sink = memorySink();
    await createHolds(db, sink);
    // Global created-count is unstable (parallel files add/dedup holds
    // concurrently); assert THIS fixture's holds exist and dedup.
    const mine = await db.select().from(holds).where(eq(holds.machineId, machine));
    expect(mine.length).toBeGreaterThanOrEqual(1);
    await createHolds(db, sink);
    const mine2 = await db.select().from(holds).where(eq(holds.machineId, machine));
    expect(mine2.length).toBe(mine.length); // idempotent for our sources

    const pending = await db.select().from(holds).where(and(eq(holds.machineId, machine), eq(holds.status, 'pending')));
    expect(pending.length).toBeGreaterThanOrEqual(1);

    const target = pending[0]!;
    const ok = await decideHold(db, target.id, 'approve', 'owner@example.com');
    expect(ok.ok).toBe(true);
    const again = await decideHold(db, target.id, 'deny', 'owner@example.com');
    expect(again.ok).toBe(false); // already decided

    const audit = await db.select().from(auditLog).where(eq(auditLog.target, target.id));
    expect(audit.some((a) => a.action === 'hold.approve' && a.actor === 'owner@example.com')).toBe(true);
  });

  it('holds: expiry is recorded, not silent', async () => {
    const pending = await db.select().from(holds).where(and(eq(holds.machineId, machine), eq(holds.status, 'pending')));
    if (pending.length > 0) {
      await db.update(holds).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(holds.id, pending[0]!.id));
      const expired = await expireHolds(db);
      expect(expired).toBeGreaterThanOrEqual(1);
      const audit = await db.select().from(auditLog).where(eq(auditLog.target, pending[0]!.id));
      expect(audit.some((a) => a.action === 'hold.expire')).toBe(true);
    }
  });

  it('decoys: mint → fingerprint match raises critical decoy_touch; value never stored', async () => {
    const minted = await mintDecoy(db, machine, '/home/x/.env', 'planter@example.com');
    expect(minted.value.startsWith('ghp_')).toBe(true);

    // The stored row must NOT contain the value.
    const [row] = await db.select().from(decoys).where(eq(decoys.id, minted.id));
    expect(JSON.stringify(row)).not.toContain(minted.value);
    expect(row?.fingerprint).toBe(decoyFingerprint(minted.value));

    const miss = await checkDecoyTouch(db, decoyFingerprint('not-a-canary'), machine, '/x');
    expect(miss.touched).toBe(false);

    const hit = await checkDecoyTouch(db, minted.fingerprint, machine, '/home/x/.env');
    expect(hit.touched).toBe(true);
    const f = await db.select().from(findings).where(eq(findings.rule, 'decoy_touch'));
    expect(f.some((r) => r.anchor === minted.id && r.severity === 'critical')).toBe(true);

    // Re-touch recurs on the same finding, never duplicates (anchor = decoy id).
    await checkDecoyTouch(db, minted.fingerprint, machine, '/home/x/.env');
    const f2 = await db.select().from(findings).where(eq(findings.rule, 'decoy_touch'));
    expect(f2.filter((r) => r.anchor === minted.id)).toHaveLength(1);
  });

  it('reviews: frozen scope snapshot, owner attestation, idempotent cycle', async () => {
    const owner = `gov-${process.pid}@example.com`;
    await db.insert(agents).values({
      id: `agent_gov_${process.pid}`, agentId: 'opencode:build', toolSlug: 'opencode',
      machineId: machine, hostname: 'fx', ownerEmail: owner, sessionCount: 3, actionCount: 42,
    });
    const start = new Date(Date.now() - 30 * 86_400_000);
    const end = new Date();
    const created = await openReviewCycle(db, start, end);
    expect(created).toBeGreaterThanOrEqual(1);
    const again = await openReviewCycle(db, start, end);
    // Global created-count is not stable: parallel test files add agents
    // concurrently. Assert THIS fixture's agent dedups (its review row
    // count stays 1 for the same period).
    const mine = await db.select().from(accessReviews).where(eq(accessReviews.ownerEmail, owner));
    expect(mine).toHaveLength(1);
    void again;

    const [review] = await db.select().from(accessReviews).where(eq(accessReviews.ownerEmail, owner));
    expect(review?.scopeSnapshot).toHaveProperty('mcpServers');
    expect(review?.scopeSnapshot).toHaveProperty('toolClasses');

    const ok = await attestReview(db, review!.id, 'attest', owner);
    expect(ok.ok).toBe(true);
    const double = await attestReview(db, review!.id, 'revoke', owner);
    expect(double.ok).toBe(false);
    const audit = await db.select().from(auditLog).where(eq(auditLog.target, review!.id));
    expect(audit.some((a) => a.action === 'review.attest' && a.actor === owner)).toBe(true);
  });
});
