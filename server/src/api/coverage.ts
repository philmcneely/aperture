/**
 * Coverage API — read views over the discovery surfaces that landed
 * with the coverage arcs (app accounts, browser AI-chat usage, macOS
 * assistant usage, supply-chain fingerprints) plus the generated
 * endpoint coverage matrix joined with per-machine checkin telemetry.
 * Read-only; analyst+ for fleet-wide views.
 */
import { Hono } from 'hono';
import { desc } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { agentSkills, agentHooks, mcpServers, machines } from '../db/schema.js';
import { appAccounts } from '../db/schema8.js';
import { browserUsage, assistantUsage } from '../db/schema11.js';
import { machineCoverage } from '../db/schema15.js';
import {
  COVERAGE_NOTES,
  COVERAGE_REGISTRY,
  COVERAGE_SCHEMA_VERSION,
  COVERAGE_SUMMARY,
} from '../coverage-registry.generated.js';
import { requireRole } from '../auth/auth.js';
import type { Principal } from '../auth/auth.js';
import { intParam } from './params.js';
import { classify } from './collector.js';

export interface CoverageApiOptions {
  db: Db;
  authenticate: (bearer: string) => Promise<Principal | null>;
}

interface AgentFleet {
  detectedMachines: number;
  hookInstalledMachines: number;
  sessions: number;
  events: number;
  lastObservedAt: string | null;
  diagnostics: {
    machineId: string;
    hostname: string;
    kind: string;
    count: number;
    message?: string;
  }[];
}

export function coverageRoutes(opts: CoverageApiOptions): Hono {
  const app = new Hono();
  const { db } = opts;
  const principal = (c: { req: { header: (n: string) => string | undefined } }) =>
    opts.authenticate(c.req.header('Authorization') ?? '');

  app.get('/api/v1/coverage/accounts', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const limit = intParam(c.req.query('limit'), 200, 1, 1000);
    const rows = await db.select().from(appAccounts).orderBy(desc(appAccounts.lastSeenAt)).limit(limit);
    return c.json({ accounts: rows });
  });

  app.get('/api/v1/coverage/browser', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const limit = intParam(c.req.query('limit'), 200, 1, 1000);
    const rows = await db.select().from(browserUsage).orderBy(desc(browserUsage.lastSeenAt)).limit(limit);
    return c.json({ usage: rows });
  });

  app.get('/api/v1/coverage/assistant', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const limit = intParam(c.req.query('limit'), 200, 1, 1000);
    const rows = await db.select().from(assistantUsage).orderBy(desc(assistantUsage.lastSeenAt)).limit(limit);
    return c.json({ usage: rows });
  });

  // Supply-chain fingerprints: current + previous hashes side by side
  // so drift is visible without opening a finding.
  app.get('/api/v1/coverage/supply-chain', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const limit = intParam(c.req.query('limit'), 200, 1, 1000);
    const skills = await db.select({
      id: agentSkills.id, machineId: agentSkills.machineId, tool: agentSkills.tool,
      name: agentSkills.name, path: agentSkills.path, kind: agentSkills.kind,
      contentHash: agentSkills.contentHash, prevContentHash: agentSkills.prevContentHash,
      lastSeenAt: agentSkills.lastSeenAt,
    }).from(agentSkills).orderBy(desc(agentSkills.lastSeenAt)).limit(limit);
    const hooks = await db.select({
      id: agentHooks.id, machineId: agentHooks.machineId, tool: agentHooks.tool,
      event: agentHooks.event, source: agentHooks.source,
      contentHash: agentHooks.contentHash, prevContentHash: agentHooks.prevContentHash,
      lastSeenAt: agentHooks.lastSeenAt,
    }).from(agentHooks).orderBy(desc(agentHooks.lastSeenAt)).limit(limit);
    const mcp = await db.select({
      id: mcpServers.id, machineId: mcpServers.machineId, tool: mcpServers.tool,
      name: mcpServers.name, transport: mcpServers.transport,
      binaryPath: mcpServers.binaryPath, binaryHash: mcpServers.binaryHash,
      prevBinaryHash: mcpServers.prevBinaryHash, lastSeenAt: mcpServers.lastSeenAt,
    }).from(mcpServers).orderBy(desc(mcpServers.lastSeenAt)).limit(limit);
    return c.json({ skills, hooks, mcp });
  });

  // Generated endpoint coverage matrix + per-machine checkin telemetry.
  // Every unverified/deferred/unsupported/trust-gated label comes from the
  // registry, never inferred from product names; absence is explicit.
  app.get('/api/v1/coverage/matrix', async (c) => {
    const p = await principal(c);
    if (!p || !requireRole(p, 'analyst')) return c.json({ error: 'analyst required' }, 403);
    const [machineRows, coverageRows] = await Promise.all([
      db.select().from(machines).orderBy(machines.hostname).limit(1000),
      db.select().from(machineCoverage).limit(10_000),
    ]);
    const machineById = new Map(machineRows.map((m) => [m.machineId, m]));
    const nowMs = Date.now();
    const agents: Record<string, AgentFleet> = {};
    for (const surface of COVERAGE_REGISTRY) {
      agents[surface.agent] = {
        detectedMachines: 0,
        hookInstalledMachines: 0,
        sessions: 0,
        events: 0,
        lastObservedAt: null,
        diagnostics: [],
      };
    }
    const coverageByMachine = new Map<string, typeof coverageRows>();
    for (const row of coverageRows) {
      const list = coverageByMachine.get(row.machineId) ?? [];
      list.push(row);
      coverageByMachine.set(row.machineId, list);
      const fleet = agents[row.agent] ??= {
        detectedMachines: 0,
        hookInstalledMachines: 0,
        sessions: 0,
        events: 0,
        lastObservedAt: null,
        diagnostics: [],
      };
      if (row.detected) fleet.detectedMachines++;
      if (row.hookInstalled) fleet.hookInstalledMachines++;
      fleet.sessions += row.sessions;
      fleet.events += row.events;
      if (row.lastObservedAt) {
        const observed = row.lastObservedAt.toISOString();
        if (!fleet.lastObservedAt || observed > fleet.lastObservedAt) fleet.lastObservedAt = observed;
      }
      if (fleet.diagnostics.length < 50) {
        const hostname = machineById.get(row.machineId)?.hostname ?? row.machineId;
        for (const d of row.diagnostics ?? []) {
          if (fleet.diagnostics.length >= 50) break;
          fleet.diagnostics.push({
            machineId: row.machineId,
            hostname,
            kind: d.kind,
            count: d.count,
            ...(d.message ? { message: d.message } : {}),
          });
        }
      }
    }
    const machineViews = machineRows.map((m) => {
      const rows = coverageByMachine.get(m.machineId) ?? [];
      const lastCheckin = m.lastCheckin?.toISOString() ?? null;
      return {
        machineId: m.machineId,
        hostname: m.hostname,
        userEmail: m.userEmail,
        intervalMinutes: m.intervalMinutes,
        lastCheckin,
        health: m.lastCheckin
          ? classify(m.lastCheckin.getTime(), m.intervalMinutes, (m.sourceErrors ?? []).length > 0, nowMs, 72)
          : 'silent',
        coverage: rows
          .slice()
          .sort((a, b) => a.agent.localeCompare(b.agent))
          .map((r) => ({
            agent: r.agent,
            detected: r.detected,
            sessions: r.sessions,
            events: r.events,
            lastObservedAt: r.lastObservedAt?.toISOString() ?? null,
            hookInstalled: r.hookInstalled,
            diagnostics: r.diagnostics ?? [],
            reportedAt: r.reportedAt.toISOString(),
          })),
      };
    });
    // Include covered machines that have telemetry rows but no machines row
    // (defensive: checkin persistence normally creates both atomically).
    const reportingMachines = new Set([
      ...machineViews.filter((m) => m.coverage.length > 0).map((m) => m.machineId),
      ...coverageByMachine.keys(),
    ]);
    return c.json({
      registrySchemaVersion: COVERAGE_SCHEMA_VERSION,
      notes: COVERAGE_NOTES,
      summary: COVERAGE_SUMMARY,
      surfaces: COVERAGE_REGISTRY,
      fleet: {
        machines: machineRows.length,
        machinesReportingCoverage: reportingMachines.size,
        agents,
      },
      machines: machineViews,
    });
  });

  return app;
}
