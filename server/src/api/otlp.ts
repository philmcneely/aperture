/**
 * OTLP telemetry ingest (plan J) — server-side agent runtimes emit
 * structured lifecycle/gateway/policy telemetry; Aperture consumes it
 * as a source. Actors become agents in the identity graph, lineage
 * edges reconstruct "who made this sub-agent", egress denials and
 * quarantines become findings.
 *
 * Wire format: OTLP/HTTP JSON logs (resourceLogs → scopeLogs →
 * logRecords), the standard any OTel exporter can produce. Attribute
 * vocabulary (documented contract, stable):
 *   aperture.actor.id        — actor/agent identity (required)
 *   aperture.actor.parent    — parent actor id (lineage)
 *   aperture.actor.uid       — incarnation uid (recreated-name disambig)
 *   aperture.event.kind      — lifecycle | egress | policy | quarantine
 *   aperture.event.decision  — allow | deny (egress/policy)
 *   aperture.event.host      — egress destination host
 *   aperture.event.reason    — denial/quarantine reason
 *   aperture.tenant          — tenant/namespace grouping
 *
 * Privacy: attribute VALUES are bounded and redacted like all evidence;
 * log bodies are never stored (metadata only). Transport: bearer auth
 * (sensor token class); TLS terminates at the deployment's proxy.
 */
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import type { Db } from '../db/client.js';
import { agents, identityEdges } from '../db/schema2.js';
import { upsertFinding } from '../findings/engine.js';
import { appendAudit } from '../audit/chain.js';
import type { Principal } from '../auth/auth.js';
import { isSensor, requireRole } from '../auth/auth.js';

// OTLP/JSON subset we accept — deliberately permissive on OTel shape,
// strict on the Aperture attribute contract.
const AnyValueSchema: z.ZodType<unknown> = z.lazy(() => z.union([
  z.object({ stringValue: z.string().max(1000) }),
  z.object({ boolValue: z.boolean() }),
  z.object({ intValue: z.union([z.string(), z.number()]) }),
  z.object({ doubleValue: z.number() }),
  z.object({ arrayValue: z.object({ values: z.array(AnyValueSchema).max(50) }) }),
]));

const KeyValueSchema = z.object({ key: z.string().max(200), value: AnyValueSchema });

const LogRecordSchema = z.object({
  timeUnixNano: z.union([z.string(), z.number()]).optional(),
  severityText: z.string().max(50).optional(),
  body: AnyValueSchema.optional(), // accepted, NEVER stored
  attributes: z.array(KeyValueSchema).max(50).default([]),
});

const OtlpLogsSchema = z.object({
  resourceLogs: z.array(z.object({
    resource: z.object({ attributes: z.array(KeyValueSchema).max(50).default([]) }).optional(),
    scopeLogs: z.array(z.object({
      logRecords: z.array(LogRecordSchema).max(500).default([]),
    })).max(50).default([]),
  })).max(50),
});

function attrString(attrs: { key: string; value: unknown }[], key: string): string | undefined {
  const kv = attrs.find((a) => a.key === key);
  if (!kv) return undefined;
  const v = kv.value as { stringValue?: string; intValue?: string | number };
  if (typeof v?.stringValue === 'string') return v.stringValue;
  if (v?.intValue !== undefined) return String(v.intValue);
  return undefined;
}

function hashId(prefix: string, ...parts: string[]): string {
  return prefix + '_' + createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32);
}

export interface OtlpApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
  /** Total log-record cap per request (default 2000, max 5000). */
  maxRecords?: number;
}

export interface OtlpStats {
  records: number;
  actors: number;
  lineageEdges: number;
  findings: number;
  skipped: number;
}

export function otlpRoutes(opts: OtlpApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;

  app.post('/api/v1/otlp/v1/logs', bodyLimit({ maxSize: 4 * 1024 * 1024 }), async (c) => {
    const p = await opts.authenticate(c.req.header('Authorization') ?? '');
    // Machine telemetry: sensor tokens or human admins. Viewers/analysts
    // read, they don't write telemetry.
    if (!p || (!isSensor(p) && !requireRole(p, 'admin'))) {
      return c.json({ error: 'sensor or admin required' }, 403);
    }
    const parsed = OtlpLogsSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: 'invalid OTLP logs payload' }, 422);
    const maxRecords = Math.min(Math.max(Math.trunc(opts.maxRecords ?? 2000), 1), 5000);
    let totalRecords = 0;
    for (const rl of parsed.data.resourceLogs) {
      for (const sl of rl.scopeLogs) totalRecords += sl.logRecords.length;
    }
    if (totalRecords > maxRecords) {
      return c.json({ error: `OTLP payload exceeds ${maxRecords} log records`, records: totalRecords, maxRecords }, 413);
    }

    const stats: OtlpStats = { records: 0, actors: 0, lineageEdges: 0, findings: 0, skipped: 0 };
    // Aggregate identity writes within one request: repeated telemetry
    // for the same actor/edge does not re-issue upserts per record.
    const seenAgents = new Set<string>();
    const seenEdges = new Set<string>();

    for (const rl of parsed.data.resourceLogs) {
      const resAttrs = rl.resource?.attributes ?? [];
      const tenant = attrString(resAttrs, 'aperture.tenant') ?? 'default';
      const machine = `otlp:${tenant.slice(0, 100)}`;
      for (const sl of rl.scopeLogs) {
        for (const rec of sl.logRecords) {
          stats.records++;
          const attrs = [...rec.attributes, ...resAttrs];
          const actorId = attrString(attrs, 'aperture.actor.id');
          if (!actorId) { stats.skipped++; continue; }
          const uid = attrString(attrs, 'aperture.actor.uid');
          const agentId = `actor:${actorId.slice(0, 150)}${uid ? ':' + uid.slice(0, 40) : ''}`;
          const kind = attrString(attrs, 'aperture.event.kind') ?? 'lifecycle';

          // Actor → agent in the identity graph (once per request).
          const agentRowId = hashId('agent', machine, agentId);
          if (!seenAgents.has(agentRowId)) {
            seenAgents.add(agentRowId);
            await db.insert(agents).values({
              id: agentRowId, agentId, toolSlug: 'substrate', machineId: machine,
              hostname: tenant.slice(0, 200), ownerEmail: 'otlp@unresolved',
            }).onConflictDoUpdate({ target: agents.id, set: { lastSeenAt: new Date() } });
          }
          stats.actors++;

          // Lineage: parent → child edge ("who made this sub-agent").
          const parent = attrString(attrs, 'aperture.actor.parent');
          if (parent) {
            const parentAgentId = `actor:${parent.slice(0, 150)}`;
            const parentId = hashId('agent', machine, parentAgentId);
            if (!seenAgents.has(parentId)) {
              seenAgents.add(parentId);
              await db.insert(agents).values({
                id: parentId, agentId: parentAgentId, toolSlug: 'substrate', machineId: machine,
                hostname: tenant.slice(0, 200), ownerEmail: 'otlp@unresolved',
              }).onConflictDoNothing();
            }
            const edgeId = hashId('edge', 'spawned', parentId, agentRowId);
            if (!seenEdges.has(edgeId)) {
              seenEdges.add(edgeId);
              await db.insert(identityEdges).values({
                id: edgeId, kind: 'spawned', fromId: parentId, toId: agentRowId,
                method: 'telemetry', confidence: 'high',
              }).onConflictDoUpdate({ target: identityEdges.id, set: { lastSeenAt: new Date() } });
            }
            stats.lineageEdges++;
          }

          // Egress/policy denials and quarantines become findings.
          const decision = attrString(attrs, 'aperture.event.decision');
          const host = attrString(attrs, 'aperture.event.host');
          const reason = attrString(attrs, 'aperture.event.reason') ?? '';
          if (kind === 'quarantine') {
            await upsertFinding(db, {
              rule: 'actor_quarantined', severity: 'critical', anchor: agentRowId,
              machineId: machine, agentId,
              title: `Actor ${actorId} quarantined by runtime`,
              evidence: { actorId, reason: reason.slice(0, 300), tenant },
            });
            stats.findings++;
            await appendAudit(db, {
              id: randomUUID(), actor: 'otlp', action: 'otlp.quarantine', target: agentRowId,
              detail: { actorId: actorId.slice(0, 200), reason: reason.slice(0, 300) },
            });
          } else if ((kind === 'egress' || kind === 'policy') && decision === 'deny') {
            await upsertFinding(db, {
              rule: kind === 'egress' ? 'egress_denied' : 'policy_denied',
              severity: 'warn', anchor: hashId('deny', agentRowId, host ?? '', reason.slice(0, 100)),
              machineId: machine, agentId,
              title: `Actor ${actorId} ${kind} denial${host ? ` → ${host}` : ''}`,
              evidence: { actorId, host: host?.slice(0, 253), reason: reason.slice(0, 300), tenant },
            });
            stats.findings++;
          }
        }
      }
    }
    // OTLP/JSON response: empty partialSuccess = full acceptance.
    return c.json({ partialSuccess: {} });
  });

  return app;
}
