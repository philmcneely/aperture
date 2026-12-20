/**
 * OTLP ingest (plan J): actor telemetry → identity graph + lineage +
 * findings. Contract tests against the documented attribute vocabulary
 * (no live runtime available — the wire format IS the contract).
 */
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { eq, like } from 'drizzle-orm';
import { openDb } from '../src/db/client.js';
import type { Db } from '../src/db/client.js';
import { otlpRoutes } from '../src/api/otlp.js';
import { agents, identityEdges, findings } from '../src/db/schema2.js';

const url = process.env['APERTURE_TEST_DB_URL'];

const sv = (s: string) => ({ stringValue: s });
const attr = (key: string, value: string) => ({ key, value: sv(value) });

function payload(records: { attributes: ReturnType<typeof attr>[] }[], tenant = `t${process.pid}`) {
  return {
    resourceLogs: [{
      resource: { attributes: [attr('aperture.tenant', tenant)] },
      scopeLogs: [{ logRecords: records.map((r) => ({ timeUnixNano: String(Date.now() * 1e6), body: sv('NEVER STORE THIS BODY'), attributes: r.attributes })) }],
    }],
  };
}

describe.skipIf(!url)('OTLP telemetry ingest', () => {
  let db: Db;
  let close: () => Promise<void>;
  const tenant = `otlptest${process.pid}`;
  const machine = `otlp:${tenant}`;

  beforeAll(async () => {
    const opened = await openDb(url!);
    db = opened.db;
    close = opened.close;
    await db.delete(findings).where(eq(findings.machineId, machine));
    await db.delete(agents).where(eq(agents.machineId, machine));
  }, 30_000);

  afterAll(async () => {
    await db.delete(findings).where(eq(findings.machineId, machine));
    const ids = (await db.select({ id: agents.id }).from(agents).where(eq(agents.machineId, machine))).map((a) => a.id);
    for (const id of ids) {
      await db.delete(identityEdges).where(like(identityEdges.fromId, id));
      await db.delete(identityEdges).where(like(identityEdges.toId, id));
    }
    await db.delete(agents).where(eq(agents.machineId, machine));
    await close?.();
  });

  const authenticate = async (h: string) => {
    if (h === 'Bearer sensor') return { userId: 's', email: 'sensor@machine', role: 'admin' as const, kind: 'sensor' as const };
    if (h === 'Bearer admin') return { userId: 'a', email: 'admin@example.com', role: 'admin' as const };
    if (h === 'Bearer analyst') return { userId: 'b', email: 'b@example.com', role: 'analyst' as const };
    return null;
  };

  function app(maxRecords?: number) {
    return otlpRoutes({
      db,
      authenticate,
      ...(maxRecords !== undefined ? { maxRecords } : {}),
    });
  }

  const send = (a: ReturnType<typeof app>, body: unknown, token = 'sensor') =>
    a.request('/api/v1/otlp/v1/logs', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });

  const post = (body: unknown, token = 'sensor') => send(app(), body, token);

  it('RBAC: sensor/admin write; analyst/viewer cannot; invalid payload 422', async () => {
    expect((await post(payload([]), 'analyst')).status).toBe(403);
    expect((await post({}, 'nobody')).status).toBe(403);
    expect((await post({ garbage: true })).status).toBe(422);
    expect((await post(payload([]), 'admin')).status).toBe(200);
  });

  it('actors become agents; parent links become spawned lineage edges', async () => {
    const res = await post(payload([
      { attributes: [attr('aperture.actor.id', 'root-1'), attr('aperture.event.kind', 'lifecycle')] },
      { attributes: [attr('aperture.actor.id', 'sub-1'), attr('aperture.actor.parent', 'root-1'), attr('aperture.actor.uid', 'uid-9'), attr('aperture.event.kind', 'lifecycle')] },
    ], tenant));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ partialSuccess: {} });
    const rows = await db.select().from(agents).where(eq(agents.machineId, machine));
    expect(rows.length).toBeGreaterThanOrEqual(2);
    expect(rows.some((r) => r.agentId === 'actor:sub-1:uid-9')).toBe(true);
    const edges = await db.select().from(identityEdges).where(eq(identityEdges.kind, 'spawned'));
    const mine = edges.filter((e) => rows.some((r) => r.id === e.fromId) && rows.some((r) => r.id === e.toId));
    expect(mine).toHaveLength(1);
    expect(mine[0]?.method).toBe('telemetry');
  });

  it('egress denial → finding; quarantine → critical finding + audit; bodies never stored', async () => {
    await post(payload([
      { attributes: [attr('aperture.actor.id', 'root-1'), attr('aperture.event.kind', 'egress'), attr('aperture.event.decision', 'deny'), attr('aperture.event.host', 'paste.rs'), attr('aperture.event.reason', 'destination blocked')] },
      { attributes: [attr('aperture.actor.id', 'sub-1'), attr('aperture.event.kind', 'quarantine'), attr('aperture.event.reason', 'compromised actor')] },
    ], tenant));
    const f = await db.select().from(findings).where(eq(findings.machineId, machine));
    const egress = f.find((x) => x.rule === 'egress_denied');
    expect(egress?.title).toContain('paste.rs');
    const quar = f.find((x) => x.rule === 'actor_quarantined');
    expect(quar?.severity).toBe('critical');
    // Privacy: log bodies must never appear anywhere in findings.
    expect(JSON.stringify(f)).not.toContain('NEVER STORE THIS BODY');
    // Recurrence dedups (same denial again).
    await post(payload([
      { attributes: [attr('aperture.actor.id', 'root-1'), attr('aperture.event.kind', 'egress'), attr('aperture.event.decision', 'deny'), attr('aperture.event.host', 'paste.rs'), attr('aperture.event.reason', 'destination blocked')] },
    ], tenant));
    const f2 = await db.select().from(findings).where(eq(findings.machineId, machine));
    expect(f2.filter((x) => x.rule === 'egress_denied')).toHaveLength(1);
  });

  it('records without actor id are skipped, not fatal', async () => {
    const res = await post(payload([
      { attributes: [attr('aperture.event.kind', 'lifecycle')] },
    ], tenant));
    expect(res.status).toBe(200);
  });

  it('caps total log records before any writes and aggregates repeated actor upserts', async () => {
    const capTenant = `otlpcap${process.pid}`;
    const capMachine = `otlp:${capTenant}`;
    const capRecords = [
      { attributes: [attr('aperture.actor.id', 'cap-root'), attr('aperture.event.kind', 'lifecycle')] },
      { attributes: [attr('aperture.actor.id', 'cap-child'), attr('aperture.actor.parent', 'cap-root'), attr('aperture.event.kind', 'lifecycle')] },
      { attributes: [attr('aperture.actor.id', 'cap-child'), attr('aperture.actor.parent', 'cap-root'), attr('aperture.event.kind', 'lifecycle')] },
    ];
    try {
      const rejected = await send(app(2), payload(capRecords, capTenant));
      expect(rejected.status).toBe(413);
      const body = (await rejected.json()) as { maxRecords: number; records: number };
      expect(body).toMatchObject({ maxRecords: 2, records: 3 });
      expect(await db.select().from(agents).where(eq(agents.machineId, capMachine))).toHaveLength(0);

      const accepted = await send(app(3), payload(capRecords, capTenant));
      expect(accepted.status).toBe(200);
      // Repeated records for the same actor/parent/edge aggregate to 2 agents + 1 edge.
      const actors = await db.select().from(agents).where(eq(agents.machineId, capMachine));
      expect(actors).toHaveLength(2);
      const ids = new Set(actors.map((a) => a.id));
      const edges = (await db.select().from(identityEdges).where(eq(identityEdges.kind, 'spawned')))
        .filter((e) => ids.has(e.fromId) && ids.has(e.toId));
      expect(edges).toHaveLength(1);
    } finally {
      await db.delete(findings).where(eq(findings.machineId, capMachine));
      const actorIds = (await db.select({ id: agents.id }).from(agents).where(eq(agents.machineId, capMachine))).map((a) => a.id);
      for (const id of actorIds) {
        await db.delete(identityEdges).where(like(identityEdges.fromId, id));
        await db.delete(identityEdges).where(like(identityEdges.toId, id));
      }
      await db.delete(agents).where(eq(agents.machineId, capMachine));
    }
  });
});
